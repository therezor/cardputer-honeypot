//! Windows file sharing (SMB 2.1) as far as the login. Windows sends its
//! own name and the user's; the password only ever comes scrambled.

use super::{Decoy, Io, MESSAGE_MAX};
use crate::bytes::{Reader, clean_utf16, hex, random, utf16};
use crate::event::What;

pub struct Smb {
    buf: Vec<u8>,
    challenge: [u8; 8],
    named: bool,
}

impl Default for Smb {
    fn default() -> Smb {
        Smb {
            buf: Vec::new(),
            challenge: random(),
            named: false,
        }
    }
}

const MORE_PROCESSING: u32 = 0xc000_0016;
const LOGON_FAILURE: u32 = 0xc000_006d;
const NEGOTIATE: u16 = 0;
const SESSION_SETUP: u16 = 1;

/// DER: a tag, its length and its content.
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = body.len();
    match n {
        0..=127 => v.push(n as u8),
        128..=255 => v.extend([0x81, n as u8]),
        _ => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend(body);
    v
}

const SPNEGO: &[u8] = &[6, 6, 0x2b, 6, 1, 5, 5, 2];
const NTLMSSP: &[u8] = &[6, 10, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10];

/// "NTLM is the only way in", as the server's opening offer.
fn offer() -> Vec<u8> {
    let types = der(0xa0, &der(0x30, NTLMSSP));
    let init = der(0xa0, &der(0x30, &types));
    der(0x60, &[SPNEGO, &init].concat())
}

fn header(command: u16, status: u32, id: [u8; 8], session: u64) -> Vec<u8> {
    let mut h = b"\xfeSMB\x40\0\0\0".to_vec();
    h.extend(status.to_le_bytes());
    h.extend(command.to_le_bytes());
    // One credit back, and "this is a response".
    h.extend([1, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    h.extend(id);
    h.extend([0; 8]);
    h.extend(session.to_le_bytes());
    h.extend([0; 16]);
    h
}

fn framed(m: &[u8]) -> Vec<u8> {
    let mut f = (m.len() as u32).to_be_bytes().to_vec();
    f.extend(m);
    f
}

fn negotiated(dialect: u16, id: [u8; 8]) -> Vec<u8> {
    let token = offer();
    let mut m = header(NEGOTIATE, 0, id, 0);
    m.extend([65, 0, 1, 0]);
    m.extend(dialect.to_le_bytes());
    m.extend([0, 0]);
    m.extend([0x5a; 16]);
    m.extend([0; 4]);
    for _ in 0..3 {
        m.extend(65536u32.to_le_bytes());
    }
    m.extend([0; 16]);
    m.extend(128u16.to_le_bytes());
    m.extend((token.len() as u16).to_le_bytes());
    m.extend([0; 4]);
    m.extend(token);
    framed(&m)
}

fn session(status: u32, id: [u8; 8], token: &[u8]) -> Vec<u8> {
    let mut m = header(SESSION_SETUP, status, id, 0x4001);
    m.extend([9, 0, 0, 0, 72, 0]);
    m.extend((token.len() as u16).to_le_bytes());
    m.extend(token);
    framed(&m)
}

impl Smb {
    /// NTLM's second message, wrapped as SPNEGO wants it.
    fn challenge(&self, name: &str) -> Vec<u8> {
        let name = utf16(name);
        let n = name.len() as u16;
        let mut info = Vec::new();
        // The domain and the computer, then both as DNS names.
        for kind in [2u16, 1, 4, 3] {
            info.extend(kind.to_le_bytes());
            info.extend(n.to_le_bytes());
            info.extend(&name);
        }
        info.extend([0; 4]);
        let mut m = b"NTLMSSP\0\x02\0\0\0".to_vec();
        m.extend(n.to_le_bytes());
        m.extend(n.to_le_bytes());
        m.extend(56u32.to_le_bytes());
        // Unicode, NTLM, target info, extended session security.
        m.extend(0x628a_8215u32.to_le_bytes());
        m.extend(self.challenge);
        m.extend([0; 8]);
        m.extend((info.len() as u16).to_le_bytes());
        m.extend((info.len() as u16).to_le_bytes());
        m.extend((56 + u32::from(n)).to_le_bytes());
        m.extend([10, 0, 0x63, 0x45, 0, 0, 0, 15]);
        m.extend(&name);
        m.extend(info);
        let state = der(0xa0, &[10, 1, 1]);
        let mech = der(0xa1, NTLMSSP);
        let token = der(0xa2, &der(4, &m));
        der(0xa1, &der(0x30, &[state, mech, token].concat()))
    }

    /// NTLM's third message: who, from where, and the scrambled password.
    fn login(&self, m: &[u8], io: &mut Io) -> Option<()> {
        let field = |at: usize| {
            let mut r = Reader::new(m.get(at..)?);
            let n = usize::from(r.le16()?);
            r.le16()?;
            let from = r.le32()? as usize;
            m.get(from..from.checked_add(n)?)
        };
        let answer = field(20)?;
        let domain = clean_utf16(field(28)?);
        let user = clean_utf16(field(36)?);
        let machine = clean_utf16(field(44)?);
        if !machine.is_empty() || !domain.is_empty() {
            let from = [machine.as_str(), domain.as_str()];
            let from: Vec<&str> = from.into_iter().filter(|s| !s.is_empty()).collect();
            io.saw(What::Client {
                name: from.join(", domain "),
            });
        }
        let scrambled = (answer.len() >= 24).then(|| {
            format!(
                "{}:{}",
                hex(&self.challenge),
                hex(&answer[..answer.len().min(512)])
            )
        });
        io.refuse(user, None, scrambled);
        Some(())
    }

    fn message(&mut self, m: &[u8], io: &mut Io) -> Option<()> {
        if m.starts_with(b"\xffSMB") {
            // An old hello. One that also speaks SMB 2 is told to say so.
            if m.get(4) != Some(&0x72) || !m.windows(5).any(|w| w == b"SMB 2") {
                self.old(io);
                return None;
            }
            io.say(negotiated(0x02ff, [0; 8]));
            return Some(());
        }
        if !m.starts_with(b"\xfeSMB") {
            return None;
        }
        let mut r = Reader::new(m.get(12..)?);
        let command = r.le16()?;
        r.take(10)?;
        let id: [u8; 8] = r.array()?;
        let body = m.get(64..)?;
        match command {
            NEGOTIATE => {
                let mut r = Reader::new(body);
                r.le16()?;
                let n = r.le16()?;
                r.take(32)?;
                let offered: Vec<u16> = (0..n.min(16)).map_while(|_| r.le16()).collect();
                // 3.x wants signing we don't do; every client still has 2.1.
                let dialect = [0x0210, 0x0202].into_iter().find(|d| offered.contains(d))?;
                io.say(negotiated(dialect, id));
                Some(())
            }
            SESSION_SETUP => {
                let at = body.windows(8).position(|w| w == b"NTLMSSP\0")?;
                let ntlm = &body[at..];
                match ntlm.get(8)? {
                    1 => {
                        io.say(session(MORE_PROCESSING, id, &self.challenge(&io.host.name)));
                        Some(())
                    }
                    3 => {
                        self.login(ntlm, io)?;
                        io.say(session(LOGON_FAILURE, id, &[]));
                        Some(())
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn old(&mut self, io: &mut Io) {
        if !std::mem::replace(&mut self.named, true) {
            io.saw(What::Attack {
                line: "SMB 1 only, as old worms speak".into(),
            });
        }
    }
}

impl Decoy for Smb {
    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.buf.extend_from_slice(data);
        while self.buf.len() >= 4 {
            let b = &self.buf;
            let n = u32::from_be_bytes([0, b[1], b[2], b[3]]) as usize;
            if b[0] != 0 || n > MESSAGE_MAX {
                return io.hang_up();
            }
            if self.buf.len() < 4 + n {
                return;
            }
            let m: Vec<u8> = self.buf.drain(..4 + n).collect();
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

    fn ask(command: u16, body: &[u8]) -> Vec<u8> {
        let mut m = header(command, 0, [1; 8], 0);
        m.extend(body);
        framed(&m)
    }

    #[test]
    fn a_login_gives_the_user_and_the_machine() {
        let (mut t, _) = Talk::new(Kind::Smb);
        let mut n = vec![36, 0, 2, 0];
        n.extend([0; 32]);
        n.extend([2, 2, 0x10, 2]);
        let r = t.say(ask(NEGOTIATE, &n));
        assert_eq!(&r[4..8], b"\xfeSMB");
        assert_eq!(&r[72..74], [0x10, 2]);

        let mut one = vec![0; 24];
        one.extend(b"NTLMSSP\0\x01\0\0\0");
        let r = t.say(ask(SESSION_SETUP, &one));
        assert_eq!(&r[12..16], MORE_PROCESSING.to_le_bytes());
        let name = utf16("NAS-BACKUP");
        assert!(r.windows(name.len()).any(|w| w == name));

        let mut three = b"NTLMSSP\0\x03\0\0\0".to_vec();
        let mut tail: Vec<u8> = Vec::new();
        for v in [
            vec![],
            vec![9; 24],
            utf16("HOME"),
            utf16("anna"),
            utf16("PC-ANNA"),
        ] {
            let n = (v.len() as u16).to_le_bytes();
            three.extend([n[0], n[1], n[0], n[1]]);
            three.extend((52 + tail.len() as u32).to_le_bytes());
            tail.extend(v);
        }
        three.extend(tail);
        let r = t.say(ask(SESSION_SETUP, &three));
        assert_eq!(&r[12..16], LOGON_FAILURE.to_le_bytes());
        assert_eq!(
            t.seen[0],
            What::Client {
                name: "PC-ANNA, domain HOME".into()
            }
        );
        assert!(
            matches!(&t.seen[1], What::Login { user, scrambled: Some(_), .. } if user == "anna")
        );
    }

    #[test]
    fn an_old_worm_is_an_attack() {
        let (mut t, _) = Talk::new(Kind::Smb);
        t.say(framed(b"\xffSMBr\0\0\0\0\x18\x01\x28NT LM 0.12\0"));
        assert!(t.closed);
        assert!(matches!(t.seen[0], What::Attack { .. }));
    }

    #[test]
    fn der_lengths_grow() {
        assert_eq!(der(4, &[0; 5])[..2], [4, 5]);
        assert_eq!(der(4, &[0; 200])[..3], [4, 0x81, 200]);
        assert_eq!(der(4, &[0; 300])[..4], [4, 0x82, 1, 44]);
    }
}
