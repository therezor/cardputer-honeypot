//! VNC: a password challenge that is never met. VNC has no user names.

use super::{Decoy, Io};
use crate::bytes::{Lines, clean, hex, random};
use crate::event::What;

#[derive(Default)]
enum Stage {
    #[default]
    Version,
    Security,
    Answer([u8; 16]),
}

#[derive(Default)]
pub struct Vnc {
    stage: Stage,
    buf: Lines,
}

impl Decoy for Vnc {
    fn open(&mut self, io: &mut Io) {
        io.say("RFB 003.008\n");
    }

    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.buf.push(data);
        loop {
            match &self.stage {
                Stage::Version => {
                    let Some(v) = self.buf.take(12) else { return };
                    if !v.starts_with(b"RFB ") {
                        return io.hang_up();
                    }
                    io.saw(What::Client { name: clean(&v) });
                    // One way in: a VNC password.
                    io.say([1, 2]);
                    self.stage = Stage::Security;
                }
                Stage::Security => {
                    let Some(v) = self.buf.take(1) else { return };
                    if v != [2] {
                        return io.hang_up();
                    }
                    let challenge = random();
                    io.say(challenge);
                    self.stage = Stage::Answer(challenge);
                }
                Stage::Answer(challenge) => {
                    let Some(v) = self.buf.take(16) else { return };
                    let scrambled = format!("{}:{}", hex(challenge), hex(&v));
                    io.refuse("VNC".into(), None, Some(scrambled));
                    let why = b"Authentication failed";
                    io.say([0, 0, 0, 1, 0, 0, 0, why.len() as u8]);
                    io.say(why);
                    return io.hang_up();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::Talk;
    use super::What;

    #[test]
    fn keeps_the_answer_to_its_challenge() {
        let (mut t, hello) = Talk::new(Kind::Vnc);
        assert_eq!(hello, b"RFB 003.008\n");
        assert_eq!(t.say("RFB 003.008\n"), [1, 2]);
        assert_eq!(t.say([2]).len(), 16);
        assert!(t.text([7u8; 16]).ends_with("Authentication failed"));
        assert!(t.closed);
        assert!(
            matches!(&t.seen[1], What::Login { scrambled: Some(s), .. } if s.ends_with(&"07".repeat(16)))
        );
    }
}
