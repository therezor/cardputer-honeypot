//! Remote Desktop: the first packet, which often names the user. What
//! follows is TLS, so the decoy ends there.

use super::{Decoy, Io, MESSAGE_MAX};
use crate::bytes::{Lines, clean};
use crate::event::What;

#[derive(Default)]
pub struct Rdp {
    buf: Lines,
    len: Option<usize>,
}

impl Decoy for Rdp {
    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.buf.push(data);
        // TPKT: version 3, a zero, the whole packet's length.
        if self.len.is_none() {
            let Some(h) = self.buf.take(4) else { return };
            let len = usize::from(u16::from_be_bytes([h[2], h[3]]));
            if h[0] != 3 || !(11..=MESSAGE_MAX).contains(&len) {
                return io.hang_up();
            }
            self.len = Some(len - 4);
        }
        let Some(p) = self.len.and_then(|n| self.buf.take(n)) else {
            return;
        };
        // X.224 connection request.
        if p[1] & 0xf0 != 0xe0 {
            return io.hang_up();
        }
        let cookie = b"Cookie: mstshash=";
        match p.windows(cookie.len()).position(|w| w == cookie) {
            Some(at) => {
                let rest = &p[at + cookie.len()..];
                let end = rest.iter().position(|&b| b == b'\r').unwrap_or(rest.len());
                io.refuse(clean(&rest[..end]), None, None);
            }
            None => io.saw(What::Client {
                name: "Remote Desktop client".into(),
            }),
        }
        // Confirmed, then a refusal: the server wants TLS we don't have.
        io.say([
            3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 3, 0, 8, 0, 2, 0, 0, 0,
        ]);
        io.hang_up();
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::Talk;
    use super::What;

    #[test]
    fn reads_the_user_from_the_cookie() {
        let (mut t, _) = Talk::new(Kind::Rdp);
        let mut p = vec![3, 0, 0, 0, 38, 0xe0, 0, 0, 0, 0, 0];
        p.extend(b"Cookie: mstshash=administr\r\n");
        p[3] = p.len() as u8;
        assert!(t.say(&p[..9]).is_empty());
        assert_eq!(t.say(&p[9..]).len(), 19);
        assert!(matches!(&t.seen[0], What::Login { user, .. } if user == "administr"));
        assert!(t.closed);
    }
}
