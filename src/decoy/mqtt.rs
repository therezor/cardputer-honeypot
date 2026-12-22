//! MQTT 3.1.1 and 5: smart-home gear logs in here in the clear.

use super::{Decoy, Io, MESSAGE_MAX};
use crate::bytes::{Reader, clean};
use crate::event::What;

#[derive(Default)]
pub struct Mqtt {
    buf: Vec<u8>,
    inside: bool,
}

/// The packet's length and how many bytes said it. Err when it can't be.
fn length(b: &[u8]) -> Result<Option<(usize, usize)>, ()> {
    let mut n = 0;
    for (i, &v) in b.iter().take(4).enumerate() {
        n |= usize::from(v & 0x7f) << (7 * i);
        if v & 0x80 == 0 {
            return if n <= MESSAGE_MAX {
                Ok(Some((n, i + 1)))
            } else {
                Err(())
            };
        }
    }
    if b.len() >= 4 { Err(()) } else { Ok(None) }
}

impl Mqtt {
    fn connect(&mut self, b: &[u8], io: &mut Io) -> Option<()> {
        let mut r = Reader::new(b);
        let protocol = r.be16_bytes()?;
        if protocol != b"MQTT" && protocol != b"MQIsdp" {
            return None;
        }
        let version = r.u8()?;
        let flags = r.u8()?;
        r.be16()?;
        if version == 5 {
            let n = r.u8()?;
            r.take(n.into())?;
        }
        let client = r.be16_bytes()?;
        if !client.is_empty() {
            io.saw(What::Client {
                name: clean(client),
            });
        }
        if flags & 4 != 0 {
            if version == 5 {
                let n = r.u8()?;
                r.take(n.into())?;
            }
            r.be16_bytes()?;
            r.be16_bytes()?;
        }
        let user = if flags & 0x80 != 0 {
            r.be16_bytes()?
        } else {
            b""
        };
        let password = if flags & 0x40 != 0 {
            r.be16_bytes()?
        } else {
            b""
        };
        self.inside = if user.is_empty() && password.is_empty() {
            false
        } else {
            io.login(clean(user), clean(password))
        };
        // Not authorised, in each version's own number.
        let code = match (self.inside, version) {
            (true, _) => 0,
            (false, 5) => 0x87,
            (false, _) => 5,
        };
        if version == 5 {
            io.say([0x20, 3, 0, code, 0]);
        } else {
            io.say([0x20, 2, 0, code]);
        }
        self.inside.then_some(())
    }

    fn packet(&mut self, head: u8, b: &[u8], io: &mut Io) -> Option<()> {
        match head >> 4 {
            1 => self.connect(b, io),
            _ if !self.inside => None,
            3 => {
                let topic = Reader::new(b).be16_bytes()?;
                io.saw(What::Command {
                    line: format!("publish {}", clean(topic)),
                });
                Some(())
            }
            8 => {
                let mut r = Reader::new(b);
                let id = r.be16()?.to_be_bytes();
                let topic = r.be16_bytes()?;
                io.saw(What::Command {
                    line: format!("subscribe {}", clean(topic)),
                });
                io.say([0x90, 3, id[0], id[1], 0]);
                Some(())
            }
            12 => {
                io.say([0xd0, 0]);
                Some(())
            }
            _ => None,
        }
    }
}

impl Decoy for Mqtt {
    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.buf.extend_from_slice(data);
        while self.buf.len() >= 2 {
            match length(&self.buf[1..]) {
                Err(()) => return io.hang_up(),
                Ok(None) => return,
                Ok(Some((n, said))) => {
                    let whole = 1 + said + n;
                    if self.buf.len() < whole {
                        return;
                    }
                    let p: Vec<u8> = self.buf.drain(..whole).collect();
                    if self.packet(p[0], &p[1 + said..], io).is_none() {
                        return io.hang_up();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::{Talk, login};
    use super::What;

    const CONNECT: &[u8] = b"\x10\x18\0\x04MQTT\x04\xc2\0\x3c\0\x02id\0\x02me\0\x04pass";

    #[test]
    fn reads_the_login_then_what_they_listen_to() {
        let (mut t, _) = Talk::new(Kind::Mqtt);
        assert_eq!(t.say(CONNECT), [0x20, 2, 0, 5]);
        assert!(t.closed);
        assert_eq!(
            t.seen,
            [
                What::Client { name: "id".into() },
                login("me", "pass", false)
            ]
        );

        let (mut t, _) = Talk::new(Kind::Mqtt);
        t.tries = 2;
        assert_eq!(t.say(CONNECT), [0x20, 2, 0, 0]);
        assert_eq!(t.say(b"\x82\x06\0\x09\0\x01#\0"), [0x90, 3, 0, 9, 0]);
        assert_eq!(
            t.seen[2],
            What::Command {
                line: "subscribe #".into()
            }
        );
    }
}
