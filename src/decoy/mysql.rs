//! MySQL: a login, then queries that find little.

use super::{DATABASES, Decoy, Io, MESSAGE_MAX};
use crate::bytes::{Reader, clean, hex, random};
use crate::event::What;

pub struct Mysql {
    buf: Vec<u8>,
    salt: [u8; 20],
    inside: bool,
    greeted: bool,
}

impl Default for Mysql {
    fn default() -> Mysql {
        // Printable and never NUL, as the protocol wants.
        let salt = random::<20>().map(|b| b % 90 + 33);
        Mysql {
            buf: Vec::new(),
            salt,
            inside: false,
            greeted: false,
        }
    }
}

const DATABASE: u32 = 8;
const PROTOCOL_41: u32 = 0x200;
const SSL: u32 = 0x800;
const SECURE: u32 = 0x8000;
const PLUGIN_AUTH: u32 = 0x8_0000;
const ATTRS: u32 = 0x10_0000;
const LENENC_AUTH: u32 = 0x20_0000;
const CAPS: u32 = 1 | DATABASE | PROTOCOL_41 | 0x2000 | SECURE | PLUGIN_AUTH | ATTRS | LENENC_AUTH;

fn frame(seq: u8, body: &[u8]) -> Vec<u8> {
    let n = (body.len() as u32).to_le_bytes();
    let mut p = vec![n[0], n[1], n[2], seq];
    p.extend_from_slice(body);
    p
}

/// A length-encoded number.
fn lenenc(r: &mut Reader) -> Option<usize> {
    Some(match r.u8()? {
        n @ 0..=250 => n.into(),
        0xfc => r.le16()?.into(),
        0xfd => {
            let [a, b, c] = r.array()?;
            u32::from_le_bytes([a, b, c, 0]) as usize
        }
        _ => return None,
    })
}

fn error(seq: u8, code: u16, state: &str, text: &str) -> Vec<u8> {
    let mut b = vec![0xff];
    b.extend(code.to_le_bytes());
    b.push(b'#');
    b.extend(state.as_bytes());
    b.extend(text.as_bytes());
    frame(seq, &b)
}

/// One column of text and its rows.
fn table(column: &str, rows: &[&str]) -> Vec<u8> {
    let text = |out: &mut Vec<u8>, s: &str| {
        // Every name and value here is ours and short.
        out.push(s.len().min(250) as u8);
        out.extend(&s.as_bytes()[..s.len().min(250)]);
    };
    let mut out = frame(1, &[1]);
    let mut def = Vec::new();
    for s in ["def", "", "", "", column, ""] {
        text(&mut def, s);
    }
    def.extend([12, 33, 0, 0, 1, 0, 0, 0xfd, 0, 0, 0, 0, 0]);
    out.extend(frame(2, &def));
    let eof = [0xfe, 0, 0, 2, 0];
    out.extend(frame(3, &eof));
    let mut seq = 4u8;
    for row in rows {
        let mut b = Vec::new();
        text(&mut b, row);
        out.extend(frame(seq, &b));
        seq += 1;
    }
    out.extend(frame(seq, &eof));
    out
}

const OK: [u8; 7] = [0, 0, 0, 2, 0, 0, 0];

impl Mysql {
    fn login(&mut self, seq: u8, b: &[u8], io: &mut Io) -> Option<()> {
        let mut r = Reader::new(b);
        let caps = r.le32()?;
        if caps & PROTOCOL_41 == 0 || caps & SSL != 0 {
            return None;
        }
        r.take(4 + 1 + 23)?;
        let user = clean(r.cstr()?);
        let answer = if caps & LENENC_AUTH != 0 {
            let n = lenenc(&mut r)?;
            r.take(n)?
        } else if caps & SECURE != 0 {
            let n = r.u8()?;
            r.take(n.into())?
        } else {
            r.cstr()?
        };
        // What is left is optional: a client may stop anywhere.
        if caps & DATABASE != 0
            && let Some(db) = r.cstr()
            && !db.is_empty()
        {
            io.saw(What::Database { name: clean(db) });
        }
        if caps & PLUGIN_AUTH != 0 {
            r.cstr();
        }
        if caps & ATTRS != 0 {
            self.attributes(&mut r, io);
        }
        let scrambled =
            (!answer.is_empty()).then(|| format!("{}:{}", hex(&self.salt), hex(answer)));
        let used = if answer.is_empty() { "NO" } else { "YES" };
        self.inside = if answer.is_empty() {
            // No password at all: the hole a scanner hopes for.
            io.login(user.clone(), String::new())
        } else {
            io.login_scrambled(user.clone(), scrambled)
        };
        if self.inside {
            io.say(frame(seq, &OK));
            return Some(());
        }
        let text = format!("Access denied for user '{user}' (using password: {used})");
        io.say(error(seq, 1045, "28000", &text));
        None
    }

    /// The client's name and version, which it volunteers.
    fn attributes(&self, r: &mut Reader, io: &mut Io) -> Option<()> {
        let n = lenenc(r)?;
        let mut a = Reader::new(r.take(n)?);
        let mut name = Vec::new();
        for _ in 0..32 {
            let Some(n) = lenenc(&mut a) else { break };
            let key = a.take(n)?;
            let n = lenenc(&mut a)?;
            let value = a.take(n)?;
            if matches!(
                key,
                b"_client_name" | b"_client_version" | b"program_name" | b"_os"
            ) {
                name.push(clean(value));
            }
        }
        if !name.is_empty() {
            io.saw(What::Client {
                name: clean(name.join(" ").as_bytes()),
            });
        }
        Some(())
    }

    fn command(&mut self, b: &[u8], io: &mut Io) {
        let Some((&verb, rest)) = b.split_first() else {
            return io.hang_up();
        };
        match verb {
            1 => io.hang_up(),
            2 => {
                io.saw(What::Database { name: clean(rest) });
                io.say(frame(1, &OK));
            }
            3 => {
                let text = clean(rest);
                let q = text.to_ascii_lowercase();
                // The client's own first questions say nothing about them.
                let chatter = q.starts_with("select @@") || q.starts_with("set ");
                if !chatter {
                    io.saw(What::Query { text });
                }
                io.say(
                    if q.starts_with("show databases") || q.starts_with("show schemas") {
                        table("Database", DATABASES)
                    } else if q.contains("@@version_comment") {
                        table("@@version_comment", &["(Debian)"])
                    } else if q.contains("version()") {
                        table("version()", &["5.7.44-log"])
                    } else if q.contains("user()") {
                        table("user()", &["root@localhost"])
                    } else if q.starts_with("show") {
                        table("Name", &[])
                    } else if q.starts_with("select") {
                        error(1, 1142, "42000", "SELECT command denied to user")
                    } else {
                        frame(1, &OK)
                    },
                );
            }
            _ => io.say(frame(1, &OK)),
        }
    }
}

impl Decoy for Mysql {
    fn open(&mut self, io: &mut Io) {
        let caps = CAPS.to_le_bytes();
        let mut b = vec![10];
        b.extend(b"5.7.44-log\0");
        b.extend((u32::from(random::<1>()[0]) + 40).to_le_bytes());
        b.extend(&self.salt[..8]);
        b.extend([0, caps[0], caps[1], 33, 2, 0, caps[2], caps[3], 21]);
        b.extend([0; 10]);
        b.extend(&self.salt[8..]);
        b.extend(b"\0mysql_native_password\0");
        io.say(frame(0, &b));
    }

    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.buf.extend_from_slice(data);
        while !io.close && self.buf.len() >= 4 {
            let n = u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], 0]) as usize;
            if n > MESSAGE_MAX {
                return io.hang_up();
            }
            if self.buf.len() < 4 + n {
                return;
            }
            let p: Vec<u8> = self.buf.drain(..4 + n).collect();
            if self.inside {
                self.command(&p[4..], io);
            } else if self.greeted || self.login(p[3].wrapping_add(1), &p[4..], io).is_none() {
                io.hang_up();
            }
            self.greeted = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::Talk;
    use super::*;

    fn hello(password: &[u8]) -> Vec<u8> {
        let mut b = (PROTOCOL_41 | SECURE | DATABASE | PLUGIN_AUTH | ATTRS)
            .to_le_bytes()
            .to_vec();
        b.extend([0; 28]);
        b.extend(b"root\0");
        b.push(password.len() as u8);
        b.extend(password);
        b.extend(b"shop\0mysql_native_password\0");
        b.extend(b"\x14\x0c_client_name\x06hydra1");
        frame(1, &b)
    }

    #[test]
    fn logs_the_name_the_scramble_and_the_database() {
        let (mut t, greeting) = Talk::new(Kind::Mysql);
        assert!(greeting.windows(6).any(|w| w == b"5.7.44"));
        assert!(
            t.text(hello(&[7; 20]))
                .contains("Access denied for user 'root'")
        );
        assert!(t.closed);
        assert_eq!(
            t.seen[0],
            What::Database {
                name: "shop".into()
            }
        );
        assert_eq!(
            t.seen[1],
            What::Client {
                name: "hydra1".into()
            }
        );
        let What::Login {
            user,
            scrambled: Some(s),
            password: None,
            ..
        } = &t.seen[2]
        else {
            panic!("{:?}", t.seen)
        };
        assert!(user == "root" && s.ends_with(&"07".repeat(20)));
    }

    #[test]
    fn lets_the_third_in_and_lists_the_bait() {
        let (mut t, _) = Talk::new(Kind::Mysql);
        t.tries = 2;
        assert_eq!(t.say(hello(&[]))[4], 0);
        let r = t.text(frame(0, b"\x03SHOW DATABASES"));
        assert!(r.contains("payroll"));
        t.say(frame(0, b"\x03select @@version_comment limit 1"));
        assert_eq!(
            t.seen.last(),
            Some(&What::Query {
                text: "SHOW DATABASES".into()
            })
        );
        t.say(frame(0, b"\x01"));
        assert!(t.closed);
    }
}
