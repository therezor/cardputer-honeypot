//! MongoDB: BSON in, BSON out. It lists its databases to anyone, as the
//! open ones held to ransom do, and gives no document away.

use super::{DATABASES, Decoy, Io, MESSAGE_MAX};
use crate::bytes::{Reader, clean};
use crate::event::What;

#[derive(Default)]
pub struct Mongo {
    buf: Vec<u8>,
    named: bool,
}

const OP_REPLY: u32 = 1;
const OP_QUERY: u32 = 2004;
const OP_MSG: u32 = 2013;

/// The few BSON values a command is read for.
#[derive(Debug, PartialEq)]
enum Value<'a> {
    Text(&'a [u8]),
    Doc(&'a [u8]),
    Bytes(&'a [u8]),
    Other,
}

/// The next field of a document, or None at its end or at nonsense.
fn field<'a>(r: &mut Reader<'a>) -> Option<(&'a [u8], Value<'a>)> {
    let kind = r.u8()?;
    if kind == 0 {
        return None;
    }
    let name = r.cstr()?;
    let sized = |r: &mut Reader<'a>| {
        let n = r.le32()? as usize;
        r.take(n)
    };
    let value = match kind {
        2 | 13 | 14 => {
            let s = sized(r)?;
            Value::Text(s.strip_suffix(&[0]).unwrap_or(s))
        }
        3 | 4 => {
            let n = r.le32()? as usize;
            Value::Doc(r.take(n.checked_sub(4)?)?)
        }
        5 => {
            let n = r.le32()? as usize;
            r.u8()?;
            Value::Bytes(r.take(n)?)
        }
        1 | 9 | 17 | 18 => {
            r.take(8)?;
            Value::Other
        }
        16 => {
            r.take(4)?;
            Value::Other
        }
        8 => {
            r.take(1)?;
            Value::Other
        }
        7 => {
            r.take(12)?;
            Value::Other
        }
        19 => {
            r.take(16)?;
            Value::Other
        }
        6 | 10 | 127 | 255 => Value::Other,
        11 => {
            r.cstr()?;
            r.cstr()?;
            Value::Other
        }
        _ => return None,
    };
    Some((name, value))
}

/// Fields kept from one document.
const FIELDS_MAX: usize = 64;

fn fields(doc: &[u8]) -> Vec<(&[u8], Value<'_>)> {
    let mut r = Reader::new(doc);
    std::iter::from_fn(|| field(&mut r))
        .take(FIELDS_MAX)
        .collect()
}

/// Builds a document.
#[derive(Default)]
struct Doc(Vec<u8>);

impl Doc {
    fn head(&mut self, kind: u8, name: &str) {
        self.0.push(kind);
        self.0.extend(name.as_bytes());
        self.0.push(0);
    }

    fn int(mut self, name: &str, v: i32) -> Doc {
        self.head(16, name);
        self.0.extend(v.to_le_bytes());
        self
    }

    fn double(mut self, name: &str, v: f64) -> Doc {
        self.head(1, name);
        self.0.extend(v.to_le_bytes());
        self
    }

    fn yes(mut self, name: &str) -> Doc {
        self.head(8, name);
        self.0.push(1);
        self
    }

    fn text(mut self, name: &str, v: &str) -> Doc {
        self.head(2, name);
        self.0.extend((v.len() as u32 + 1).to_le_bytes());
        self.0.extend(v.as_bytes());
        self.0.push(0);
        self
    }

    fn list(mut self, name: &str, docs: Vec<Doc>) -> Doc {
        self.head(4, name);
        let mut inner = Doc::default();
        for (i, d) in docs.into_iter().enumerate() {
            inner.head(3, &i.to_string());
            inner.0.extend(d.bytes());
        }
        self.0.extend(inner.bytes());
        self
    }

    fn bytes(self) -> Vec<u8> {
        let mut b = (self.0.len() as u32 + 5).to_le_bytes().to_vec();
        b.extend(self.0);
        b.push(0);
        b
    }
}

fn hello() -> Doc {
    Doc::default()
        .yes("ismaster")
        .yes("isWritablePrimary")
        .int("maxBsonObjectSize", 16 * 1024 * 1024)
        .int("maxMessageSizeBytes", 48_000_000)
        .int("maxWriteBatchSize", 100_000)
        .int("minWireVersion", 0)
        .int("maxWireVersion", 9)
        .double("ok", 1.0)
}

impl Mongo {
    /// Answers a command: a document whose first field names it.
    fn command(&mut self, doc: &[u8], io: &mut Io) -> Option<Doc> {
        let all = fields(doc);
        let (name, value) = all.first()?;
        let name = clean(name);
        let known = |b: &[u8]| b.first().is_some_and(u8::is_ascii_alphabetic);
        if !known(name.as_bytes()) {
            return None;
        }
        let refused = || {
            Doc::default()
                .double("ok", 0.0)
                .text("errmsg", &format!("command {name} requires authentication"))
                .int("code", 13)
                .text("codeName", "Unauthorized")
        };
        Some(match name.to_ascii_lowercase().as_str() {
            "ismaster" | "hello" => {
                self.client(&all, io);
                hello()
            }
            "ping" | "endsessions" => Doc::default().double("ok", 1.0),
            "buildinfo" => Doc::default().text("version", "4.4.29").double("ok", 1.0),
            "saslstart" => {
                // SCRAM opens with "n,,n=USER,r=NONCE".
                let user = all.iter().find_map(|(k, v)| match v {
                    Value::Bytes(b) if *k == b"payload" => b
                        .split(|&c| c == b',')
                        .find_map(|p| p.strip_prefix(b"n="))
                        .map(clean),
                    _ => None,
                });
                io.refuse(user.unwrap_or_default(), None, None);
                Doc::default()
                    .double("ok", 0.0)
                    .text("errmsg", "Authentication failed.")
                    .int("code", 18)
                    .text("codeName", "AuthenticationFailed")
            }
            "listdatabases" => {
                io.saw(What::Query { text: name.clone() });
                let dbs = DATABASES.iter().map(|d| {
                    Doc::default()
                        .text("name", d)
                        .double("sizeOnDisk", 32_505_856.0)
                });
                Doc::default()
                    .list("databases", dbs.collect())
                    .double("ok", 1.0)
            }
            _ => {
                let of = match value {
                    Value::Text(t) => format!("{name} {}", clean(t)),
                    _ => name.clone(),
                };
                io.saw(What::Query { text: of });
                refused()
            }
        })
    }

    /// The driver and the program, from the first hello.
    fn client(&mut self, all: &[(&[u8], Value)], io: &mut Io) {
        if std::mem::replace(&mut self.named, true) {
            return;
        }
        let mut names = Vec::new();
        for (k, v) in all {
            let Value::Doc(client) = v else { continue };
            if *k != b"client" {
                continue;
            }
            for (_, part) in fields(client) {
                let Value::Doc(part) = part else { continue };
                for (k, v) in fields(part) {
                    if let (b"name", Value::Text(t)) = (k, v) {
                        names.push(clean(t));
                    }
                }
            }
        }
        if !names.is_empty() {
            io.saw(What::Client {
                name: clean(names.join(" ").as_bytes()),
            });
        }
    }

    fn message(&mut self, m: &[u8], io: &mut Io) -> Option<()> {
        let mut r = Reader::new(m);
        let id = r.le32()?;
        r.le32()?;
        let op = r.le32()?;
        let doc = |r: &mut Reader| {
            let n = r.le32()? as usize;
            r.take(n.checked_sub(4)?).map(<[u8]>::to_vec)
        };
        let mut body = Vec::new();
        let back = match op {
            OP_QUERY => {
                r.le32()?;
                r.cstr()?;
                r.take(8)?;
                let d = doc(&mut r)?;
                body.extend([8, 0, 0, 0]);
                body.extend([0; 12]);
                body.extend(1u32.to_le_bytes());
                body.extend(self.command(&d, io)?.bytes());
                OP_REPLY
            }
            OP_MSG => {
                r.le32()?;
                // Section 0 is the command itself.
                if r.u8()? != 0 {
                    return None;
                }
                let d = doc(&mut r)?;
                body.extend([0; 5]);
                body.extend(self.command(&d, io)?.bytes());
                OP_MSG
            }
            _ => return None,
        };
        io.say((body.len() as u32 + 16).to_le_bytes());
        io.say(1u32.to_le_bytes());
        io.say(id.to_le_bytes());
        io.say(back.to_le_bytes());
        io.say(body);
        Some(())
    }
}

impl Decoy for Mongo {
    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.buf.extend_from_slice(data);
        while self.buf.len() >= 4 {
            let b = &self.buf;
            let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
            if !(16..=MESSAGE_MAX).contains(&n) {
                return io.hang_up();
            }
            if self.buf.len() < n {
                return;
            }
            let m: Vec<u8> = self.buf.drain(..n).collect();
            if self.message(&m[4..], io).is_none() {
                return io.hang_up();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::Talk;
    use super::*;

    fn msg(d: Doc) -> Vec<u8> {
        let mut b = vec![0; 5];
        b.extend(d.bytes());
        let mut m = (b.len() as u32 + 16).to_le_bytes().to_vec();
        m.extend(7u32.to_le_bytes());
        m.extend([0; 4]);
        m.extend(OP_MSG.to_le_bytes());
        m.extend(b);
        m
    }

    #[test]
    fn lists_the_bait_and_reads_the_user() {
        let (mut t, _) = Talk::new(Kind::Mongo);
        assert!(
            t.text(msg(Doc::default().int("hello", 1)))
                .contains("maxWireVersion")
        );
        assert!(t.seen.is_empty());
        assert!(
            t.text(msg(Doc::default().int("listDatabases", 1)))
                .contains("payroll")
        );
        let mut d = Doc::default().int("saslStart", 1);
        d.head(5, "payload");
        let p = b"n,,n=admin,r=abc";
        d.0.extend((p.len() as u32).to_le_bytes());
        d.0.push(0);
        d.0.extend(p);
        assert!(t.text(msg(d)).contains("Authentication failed"));
        assert!(matches!(&t.seen[1], What::Login { user, .. } if user == "admin"));
        t.say(msg(Doc::default().text("find", "customers")));
        assert_eq!(
            t.seen[2],
            What::Query {
                text: "find customers".into()
            }
        );
    }

    #[test]
    fn a_document_shorter_than_it_says_hangs_up() {
        let (mut t, _) = Talk::new(Kind::Mongo);
        let mut m = msg(Doc::default().int("hello", 1));
        m[21] = 0xff;
        t.say(m);
        assert!(t.closed);
    }
}
