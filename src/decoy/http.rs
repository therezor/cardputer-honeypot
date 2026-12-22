//! HTTP/1 for the web decoys: whole requests in, answers out.

use super::{Decoy, Io, MESSAGE_MAX};
use crate::bytes::{base64, clean};
use crate::event::What;
use crate::when;

pub struct Request {
    pub method: String,
    /// The path without its query.
    pub path: String,
    pub body: Vec<u8>,
    /// `GET /x?y`, fit to show.
    pub line: String,
}

pub struct Response {
    pub status: &'static str,
    pub kind: &'static str,
    /// More header lines, each with its CR LF.
    pub headers: String,
    pub body: String,
}

impl Response {
    pub fn html(body: String) -> Response {
        Response {
            status: "200 OK",
            kind: "text/html; charset=utf-8",
            headers: String::new(),
            body,
        }
    }

    pub fn json(body: String) -> Response {
        Response {
            kind: "application/json",
            ..Response::html(body)
        }
    }

    pub fn status(mut self, status: &'static str) -> Response {
        self.status = status;
        self
    }
}

pub trait Site {
    fn server(&self) -> &'static str;
    /// Go's servers put Content-Type before Server, nginx after Date.
    fn type_first(&self) -> bool {
        false
    }
    fn answer(&mut self, req: &Request, io: &mut Io) -> Response;
}

pub struct Http<S> {
    site: S,
    buf: Vec<u8>,
    agent: Option<String>,
}

const HEAD_MAX: usize = 16 * 1024;

impl<S: Site> Http<S> {
    pub fn new(site: S) -> Http<S> {
        Http {
            site,
            buf: Vec::new(),
            agent: None,
        }
    }

    fn one(&mut self, io: &mut Io) -> Option<()> {
        let head = self.buf.windows(4).position(|w| w == b"\r\n\r\n");
        let Some(end) = head else {
            if self.buf.len() > HEAD_MAX {
                io.hang_up();
            }
            return None;
        };
        let mut lines = self.buf[..end].split(|&b| b == b'\n');
        let first = clean(lines.next()?);
        let mut words = first.split(' ');
        let (method, target) = (words.next()?, words.next().unwrap_or("/"));
        let (method, target) = (method.to_string(), target.to_string());
        let (mut length, mut agent, mut auth, mut last) = (0, None, None, false);
        for l in lines {
            let Some(at) = l.iter().position(|&b| b == b':') else {
                continue;
            };
            let value = l[at + 1..].trim_ascii();
            match l[..at].to_ascii_lowercase().as_slice() {
                b"content-length" => {
                    length = std::str::from_utf8(value)
                        .ok()?
                        .parse()
                        .unwrap_or(usize::MAX);
                }
                b"user-agent" => agent = Some(clean(value)),
                b"authorization" => auth = Some(value.to_vec()),
                b"connection" => last = value.eq_ignore_ascii_case(b"close"),
                _ => {}
            }
        }
        if length > MESSAGE_MAX
            || method.is_empty()
            || !method.bytes().all(|b| b.is_ascii_uppercase())
        {
            io.say("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
            io.hang_up();
            return None;
        }
        if self.buf.len() < end + 4 + length {
            return None;
        }
        let body = self.buf[end + 4..end + 4 + length].to_vec();
        let more = more(&self.buf[..end], &body);
        self.buf.drain(..end + 4 + length);

        if agent.is_some() && agent != self.agent {
            self.agent = agent;
            if let Some(name) = self.agent.clone() {
                io.saw(What::Client { name });
            }
        }
        if let Some((user, password)) = auth.as_deref().and_then(basic) {
            io.refuse(user, Some(password), None);
        }
        let path = target.split(['?', '#']).next().unwrap_or("/").to_string();
        let req = Request {
            line: format!("{method} {target}"),
            path,
            method,
            body,
        };
        let before = io.seen.len();
        let r = self.site.answer(&req, io);
        for w in &mut io.seen[before..] {
            if let What::Request { more: m, .. } | What::Attack { more: m, .. } = w {
                m.clone_from(&more);
            }
        }
        let body = if req.method == "HEAD" { "" } else { &r.body };
        let from = format!(
            "Server: {}\r\nDate: {}\r\n",
            self.site.server(),
            when::http()
        );
        let kind = format!("Content-Type: {}\r\n", r.kind);
        let (a, b) = if self.site.type_first() {
            (kind, from)
        } else {
            (from, kind)
        };
        io.say(format!(
            "HTTP/1.1 {}\r\n{a}{b}Content-Length: {}\r\n{}{}\r\n{body}",
            r.status,
            r.body.len(),
            r.headers,
            if last { "Connection: close\r\n" } else { "" },
        ));
        if last {
            io.hang_up();
            return None;
        }
        Some(())
    }
}

/// The headers after the first line, then the body, fit to show.
fn more(head: &[u8], body: &[u8]) -> String {
    let headers = head.split(|&b| b == b'\n').skip(1).take(64);
    let mut lines: Vec<String> = headers.map(clean).collect();
    if !body.is_empty() {
        lines.push(String::new());
        lines.push(clean(body));
    }
    lines.join("\n")
}

fn basic(value: &[u8]) -> Option<(String, String)> {
    let (scheme, rest) = value.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    let pair = base64(rest.trim_ascii())?;
    let at = pair.iter().position(|&b| b == b':')?;
    Some((clean(&pair[..at]), clean(&pair[at + 1..])))
}

impl<S: Site> Decoy for Http<S> {
    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.buf.extend_from_slice(data);
        while self.one(io).is_some() {}
    }
}
