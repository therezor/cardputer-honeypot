//! PostgreSQL: asks for the password in the clear, then takes queries.

use super::{DATABASES, Decoy, Io, MESSAGE_MAX};
use crate::bytes::{Reader, clean};
use crate::event::What;

#[derive(Default)]
enum Stage {
    #[default]
    Start,
    Password(String),
    Inside,
}

#[derive(Default)]
pub struct Postgres {
    buf: Vec<u8>,
    stage: Stage,
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![kind];
    m.extend((body.len() as u32 + 4).to_be_bytes());
    m.extend(body);
    m
}

fn error(severity: &str, code: &str, text: &str) -> Vec<u8> {
    message(
        b'E',
        format!("S{severity}\0V{severity}\0C{code}\0M{text}\0\0").as_bytes(),
    )
}

fn table(column: &str, rows: &[&str]) -> Vec<u8> {
    let mut d = vec![0, 1];
    d.extend(column.as_bytes());
    d.push(0);
    // No table, text type 25, any length, text format.
    d.extend([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0,
    ]);
    let mut out = message(b'T', &d);
    for row in rows {
        let mut b = vec![0, 1];
        b.extend((row.len() as u32).to_be_bytes());
        b.extend(row.as_bytes());
        out.extend(message(b'D', &b));
    }
    out.extend(message(b'C', format!("SELECT {}\0", rows.len()).as_bytes()));
    out
}

impl Postgres {
    /// The packet with no type byte: SSL, or who and what for.
    fn start(&mut self, b: &[u8], io: &mut Io) -> Option<()> {
        let mut r = Reader::new(b);
        match r.be32()? {
            // SSLRequest and GSSENCRequest: not here, go on in the clear.
            80877103 | 80877104 => {
                io.say("N");
                return Some(());
            }
            v if v >> 16 == 3 => {}
            _ => return None,
        }
        let mut user = String::new();
        for _ in 0..32 {
            let key = r.cstr()?;
            if key.is_empty() {
                break;
            }
            let value = clean(r.cstr()?);
            match key {
                b"user" => user = value,
                b"database" => io.saw(What::Database { name: value }),
                b"application_name" => io.saw(What::Client { name: value }),
                _ => {}
            }
        }
        io.say(message(b'R', &[0, 0, 0, 3]));
        self.stage = Stage::Password(user);
        Some(())
    }

    fn typed(&mut self, kind: u8, b: &[u8], io: &mut Io) -> Option<()> {
        let ready = message(b'Z', b"I");
        match (&self.stage, kind) {
            (Stage::Password(user), b'p') => {
                let user = user.clone();
                let password = clean(b.strip_suffix(&[0]).unwrap_or(b));
                if !io.login(user.clone(), password) {
                    let text = format!("password authentication failed for user \"{user}\"");
                    io.say(error("FATAL", "28P01", &text));
                    return None;
                }
                io.say(message(b'R', &[0; 4]));
                io.say(message(b'S', b"server_version\x0013.14\0"));
                io.say(message(b'S', b"client_encoding\0UTF8\0"));
                io.say(ready);
                self.stage = Stage::Inside;
            }
            (Stage::Inside, b'Q') => {
                let text = clean(b.strip_suffix(&[0]).unwrap_or(b));
                let q = text.to_ascii_lowercase();
                io.saw(What::Query { text });
                io.say(if q.contains("pg_database") {
                    table("datname", DATABASES)
                } else if q.contains("version()") {
                    table("version", &["PostgreSQL 13.14 on x86_64-pc-linux-gnu"])
                } else if q.starts_with("select") || q.starts_with("copy") {
                    error("ERROR", "42501", "permission denied")
                } else {
                    message(b'C', b"OK\0")
                });
                io.say(ready);
            }
            (Stage::Inside, b'X') => return None,
            // The extended protocol: errors until the client syncs.
            (Stage::Inside, b'P') => {
                let mut r = Reader::new(b);
                r.cstr()?;
                io.saw(What::Query {
                    text: clean(r.cstr()?),
                });
                io.say(error("ERROR", "42501", "permission denied"));
            }
            (Stage::Inside, b'S') => io.say(ready),
            (Stage::Inside, _) => {}
            _ => return None,
        }
        Some(())
    }
}

impl Decoy for Postgres {
    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.buf.extend_from_slice(data);
        loop {
            let skip = usize::from(!matches!(self.stage, Stage::Start));
            let Some(n) = self.buf.get(skip..skip + 4) else {
                return;
            };
            let n = u32::from_be_bytes([n[0], n[1], n[2], n[3]]) as usize;
            if !(4..=MESSAGE_MAX).contains(&n) {
                return io.hang_up();
            }
            if self.buf.len() < skip + n {
                return;
            }
            let p: Vec<u8> = self.buf.drain(..skip + n).collect();
            let went = if skip == 0 {
                self.start(&p[4..], io)
            } else {
                self.typed(p[0], &p[5..], io)
            };
            if went.is_none() {
                return io.hang_up();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::{Talk, login};
    use super::*;

    fn startup() -> Vec<u8> {
        let mut b = vec![0, 3, 0, 0];
        b.extend(b"user\0postgres\0database\0shop\0\0");
        let mut m = (b.len() as u32 + 4).to_be_bytes().to_vec();
        m.extend(b);
        m
    }

    #[test]
    fn gets_the_password_in_the_clear() {
        let (mut t, _) = Talk::new(Kind::Postgres);
        assert_eq!(t.say([0, 0, 0, 8, 4, 210, 22, 47]), b"N");
        assert_eq!(t.say(startup()), [b'R', 0, 0, 0, 8, 0, 0, 0, 3]);
        assert!(
            t.text(message(b'p', b"hunter2\0"))
                .contains("authentication failed")
        );
        assert!(t.closed);
        assert_eq!(
            t.seen,
            [
                What::Database {
                    name: "shop".into()
                },
                login("postgres", "hunter2", false)
            ]
        );
    }

    #[test]
    fn answers_queries_once_inside() {
        let (mut t, _) = Talk::new(Kind::Postgres);
        t.tries = 5;
        t.say(startup());
        assert!(
            t.say(message(b'p', b"x\0"))
                .ends_with(&[b'Z', 0, 0, 0, 5, b'I'])
        );
        assert!(
            t.text(message(b'Q', b"SELECT datname FROM pg_database\0"))
                .contains("payroll")
        );
        t.say(message(b'X', b""));
        assert!(t.closed);
    }
}
