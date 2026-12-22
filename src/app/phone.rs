//! A one-time web page for pasting the bot's token on a phone.
//!
//! The QR code holds the page's address and, after the `#`, a key. A phone
//! never sends what follows the `#`, so the key only travels by camera.
//! The page scrambles the token with it: someone listening on the Wi-Fi
//! gets noise. The key is as long as the token and used once.

use super::Shared;
use super::telegram::{Got, Handoff};
use crate::bytes::{hex, random};
use crate::{sys, telegram};
use gh0st_app::prelude::*;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;

/// A token is 46 characters. Each more makes the QR code finer, and the
/// panel is small.
const PAD: usize = 48;
const REQUEST_MAX: usize = 8 * 1024;
const CONNS_MAX: usize = 16;
const LIFE_MS: u64 = 10 * 60 * 1000;

pub struct Phone {
    hive: Shared,
    result: Handoff,
    path: String,
    pad: [u8; PAD],
    listener: Option<(Watch, TcpListener)>,
    conns: HashMap<Watch, (TcpStream, Vec<u8>)>,
    end: Option<Timer>,
}

impl Phone {
    pub fn new(hive: Shared, result: Handoff) -> Phone {
        Phone {
            hive,
            result,
            path: hex(&random::<2>()),
            pad: random(),
            listener: None,
            conns: HashMap::new(),
            end: None,
        }
    }

    /// The page's address, key and all.
    fn link(&self) -> Option<String> {
        let ip = self.hive.engine().net.ip.or_else(|| {
            // A sim on a PC has no route we read.
            self.hive
                .engine()
                .env
                .any_port
                .then_some(Ipv4Addr::LOCALHOST)
        })?;
        let port = self.listener.as_ref()?.1.local_addr().ok()?.port();
        Some(format!(
            "http://{ip}:{port}/{}#{}",
            self.path,
            base64url(&self.pad)
        ))
    }

    fn answer(&mut self, request: &[u8]) -> Answered {
        let Some(head) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
            return if request.len() < REQUEST_MAX {
                Answered::More
            } else {
                Answered::No
            };
        };
        let text = String::from_utf8_lossy(&request[..head]);
        let mut words = text.split_whitespace();
        let (method, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        if path.strip_prefix('/') != Some(&self.path) {
            return Answered::No;
        }
        match method {
            "GET" => Answered::Page,
            "POST" => {
                let length = text
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok());
                let body = &request[head + 4..];
                match length {
                    Some(n) if n <= PAD * 2 && body.len() < n => Answered::More,
                    Some(n) if n <= PAD * 2 => {
                        unscramble(&body[..n], &self.pad).map_or(Answered::No, Answered::Token)
                    }
                    _ => Answered::No,
                }
            }
            _ => Answered::No,
        }
    }

    fn read(&mut self, w: Watch, cx: &mut Cx) {
        let Some((s, got)) = self.conns.get_mut(&w) else {
            return;
        };
        let mut buf = [0u8; 2048];
        match s.read(&mut buf) {
            Ok(n) if n > 0 => got.extend(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return,
            _ => return self.close(w, cx),
        }
        let request = got.clone();
        let (status, body, token) = match self.answer(&request) {
            Answered::More => return,
            Answered::Page => ("200 OK", PAGE, None),
            Answered::Token(t) => ("200 OK", "ok", Some(t)),
            Answered::No => ("404 Not Found", "", None),
        };
        if let Some((s, _)) = self.conns.get_mut(&w) {
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
                 Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
                 Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.shutdown(Shutdown::Write);
        }
        self.close(w, cx);
        if let Some(t) = token {
            *self.result.borrow_mut() = Some(Got::Token(t));
            cx.back();
        }
    }

    fn close(&mut self, w: Watch, cx: &mut Cx) {
        if self.conns.remove(&w).is_some() {
            cx.unwatch(w);
        }
    }
}

enum Answered {
    More,
    Page,
    Token(String),
    No,
}

fn base64url(b: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = u32::from(c[0]) << 16
            | u32::from(*c.get(1).unwrap_or(&0)) << 8
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(char::from(DIGITS[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// The token from the page's hex, or None when it isn't one.
fn unscramble(hexed: &[u8], pad: &[u8]) -> Option<String> {
    if !hexed.len().is_multiple_of(2) || hexed.len() / 2 > pad.len() {
        return None;
    }
    let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let plain: Vec<u8> = hexed
        .chunks(2)
        .zip(pad)
        .map(|(h, p)| Some((digit(h[0])? << 4 | digit(h[1])?) ^ p))
        .collect::<Option<_>>()?;
    String::from_utf8(plain)
        .ok()
        .filter(|t| telegram::token_ok(t))
}

const PAGE: &str = include_str!("phone.html");

impl Page for Phone {
    fn title(&self) -> &str {
        "From your phone"
    }

    fn icon(&self) -> &str {
        "smartphone"
    }

    fn start(&mut self, cx: &mut Cx) {
        let open = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0));
        match open.and_then(|l| l.set_nonblocking(true).map(|()| l)) {
            Ok(l) => self.listener = Some((cx.watch(l.as_raw_fd()), l)),
            Err(e) => eprintln!("phone page: {e}"),
        }
        self.hive.set_qr(self.link());
        cx.keep_awake(true);
        self.end = Some(cx.after(LIFE_MS));
    }

    fn stop(&mut self, cx: &mut Cx) {
        self.hive.set_qr(None);
        cx.keep_awake(false);
    }

    fn timer(&mut self, t: Timer, cx: &mut Cx) {
        if self.end == Some(t) {
            cx.toast("The page has closed");
            cx.back();
        }
    }

    fn ready(&mut self, w: Watch, cx: &mut Cx) {
        if self.listener.as_ref().is_some_and(|l| l.0 == w) {
            while let Some(Ok((s, _))) = self.listener.as_ref().map(|l| l.1.accept()) {
                // Someone who holds connections open must not lock the phone out.
                if self.conns.len() >= CONNS_MAX {
                    for (w, _) in self.conns.drain() {
                        cx.unwatch(w);
                    }
                }
                if sys::set_nonblocking(s.as_raw_fd()).is_ok() {
                    self.conns.insert(cx.watch(s.as_raw_fd()), (s, Vec::new()));
                }
            }
        } else {
            self.read(w, cx);
        }
    }

    fn draw(&self, ui: &mut Ui) {
        match self.link() {
            Some(link) => super::qr(
                ui,
                &link,
                &[
                    ("1. Scan it", "On this Wi-Fi"),
                    ("2. Paste there", "Sent scrambled"),
                ],
            ),
            None => ui.notice(
                "wifi-off",
                Some(Tone::Warning),
                "No network",
                "Join your phone's Wi-Fi first",
                &[],
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telegram::tests::TOKEN;

    fn scramble(token: &str, pad: &[u8]) -> String {
        let b: Vec<u8> = token.bytes().zip(pad).map(|(t, p)| t ^ p).collect();
        hex(&b)
    }

    #[test]
    fn only_a_token_under_the_key_comes_through() {
        let pad: [u8; PAD] = random();
        assert_eq!(
            unscramble(scramble(TOKEN, &pad).as_bytes(), &pad).as_deref(),
            Some(TOKEN)
        );
        let other: [u8; PAD] = random();
        assert_eq!(unscramble(scramble(TOKEN, &pad).as_bytes(), &other), None);
        assert_eq!(unscramble(b"zz", &pad), None);
        assert_eq!(unscramble(b"abc", &pad), None);
    }

    #[test]
    fn the_key_reads_back_from_the_link() {
        let pad: [u8; PAD] = random();
        assert_eq!(
            crate::bytes::base64(base64url(&pad).as_bytes()).unwrap(),
            pad
        );
        assert_eq!(base64url(b"ab"), "YWI");
    }
}
