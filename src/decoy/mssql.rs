//! SQL Server: TDS up to the login, which scrambles the password in a way
//! anyone can undo.

use super::{Decoy, Io, MESSAGE_MAX};
use crate::bytes::{Reader, clean_utf16, utf16};
use crate::event::What;

#[derive(Default)]
pub struct Mssql {
    buf: Vec<u8>,
    /// A message's packets so far.
    message: Vec<u8>,
}

fn packet(body: &[u8]) -> Vec<u8> {
    let mut p = vec![4, 1];
    p.extend((body.len() as u16 + 8).to_be_bytes());
    p.extend([0, 0, 1, 0]);
    p.extend(body);
    p
}

fn login(b: &[u8], io: &mut Io) -> Option<()> {
    // Offsets into the message and lengths in characters, from byte 36.
    let field = |i: usize| {
        let mut r = Reader::new(b.get(36 + i * 4..)?);
        let (at, chars) = (usize::from(r.le16()?), usize::from(r.le16()?));
        b.get(at..at + chars * 2)
    };
    let machine = clean_utf16(field(0)?);
    let user = clean_utf16(field(1)?);
    let hidden: Vec<u8> = field(2)?
        .iter()
        .map(|b| (b ^ 0xa5).rotate_left(4))
        .collect();
    let app = clean_utf16(field(3)?);
    // Server name, an unused one and the driver come before the language.
    if let Some(db) = field(8).map(clean_utf16).filter(|d| !d.is_empty()) {
        io.saw(What::Database { name: db });
    }
    io.saw(What::Client {
        name: format!("{app} on {machine}"),
    });
    io.refuse(user.clone(), Some(clean_utf16(&hidden)), None);

    let text = utf16(&format!("Login failed for user '{user}'."));
    let server = utf16(&io.host.name);
    let mut e = Vec::new();
    e.extend(18456u32.to_le_bytes());
    e.extend([1, 14]);
    e.extend((text.len() as u16 / 2).to_le_bytes());
    e.extend(&text);
    e.push((server.len() / 2) as u8);
    e.extend(&server);
    e.extend([0, 1, 0, 0, 0]);
    let mut b = vec![0xaa];
    b.extend((e.len() as u16).to_le_bytes());
    b.extend(e);
    b.extend([0xfd, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    io.say(packet(&b));
    None
}

impl Decoy for Mssql {
    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.buf.extend_from_slice(data);
        while self.buf.len() >= 8 {
            let n = usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]]));
            if n < 8 || self.message.len() + n > MESSAGE_MAX {
                return io.hang_up();
            }
            if self.buf.len() < n {
                return;
            }
            let p: Vec<u8> = self.buf.drain(..n).collect();
            self.message.extend(&p[8..]);
            // Status bit 1 marks a message's last packet.
            if p[1] & 1 == 0 {
                continue;
            }
            let m = std::mem::take(&mut self.message);
            match p[0] {
                // PRELOGIN: version 15.0.2000, and no encryption here.
                0x12 => io.say(packet(&[
                    0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 15, 0, 0x07, 0xd0, 0, 0, 2,
                ])),
                0x10 => {
                    login(&m, io);
                    return io.hang_up();
                }
                _ => return io.hang_up(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::{Talk, login};
    use super::*;

    #[test]
    fn unscrambles_the_password() {
        let (mut t, _) = Talk::new(Kind::Mssql);
        assert_eq!(t.say([0x12, 1, 0, 9, 0, 0, 0, 0, 0xff])[0], 4);
        let mut head = vec![0u8; 36 + 9 * 4];
        let mut tail = Vec::new();
        let start = head.len();
        for (i, s) in ["PC7", "sa", "P@ss", "sqlcmd", "", "", "", "", "shop"]
            .iter()
            .enumerate()
        {
            let mut v = utf16(s);
            if i == 2 {
                v.iter_mut().for_each(|b| *b = b.rotate_left(4) ^ 0xa5);
            }
            let at = (start + tail.len()) as u16;
            head[36 + i * 4..][..2].copy_from_slice(&at.to_le_bytes());
            head[38 + i * 4..][..2].copy_from_slice(&(s.len() as u16).to_le_bytes());
            tail.extend(v);
        }
        head.extend(tail);
        let mut p = vec![0x10, 1];
        p.extend((head.len() as u16 + 8).to_be_bytes());
        p.extend([0; 4]);
        p.extend(head);
        t.say(p);
        assert!(t.closed);
        assert_eq!(
            t.seen,
            [
                What::Database {
                    name: "shop".into()
                },
                What::Client {
                    name: "sqlcmd on PC7".into()
                },
                login("sa", "P@ss", false),
            ]
        );
    }
}
