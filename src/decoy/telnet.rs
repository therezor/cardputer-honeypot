//! Telnet: a login prompt, then the fake shell.

use super::shell::{Session, Turn};
use super::{Decoy, Io, Look};
use crate::bytes::clean;
use crate::event::What;

const IAC: u8 = 255;
const SB: u8 = 250;
const SE: u8 = 240;

#[derive(Default)]
enum Stage {
    #[default]
    User,
    Password(String),
    Shell(Box<Session>),
}

#[derive(Default)]
pub struct Telnet {
    stage: Stage,
    line: Vec<u8>,
    options: Options,
    /// A CR came last: the LF or NUL after it is part of the same Enter.
    cr: bool,
}

/// Strips Telnet's own commands out of what was typed.
#[derive(Default)]
enum Options {
    #[default]
    Text,
    Iac,
    /// WILL, WONT, DO or DONT: one byte to go.
    One,
    Sub,
    SubIac,
}

impl Options {
    fn text(&mut self, b: u8) -> Option<u8> {
        let (next, out) = match (&self, b) {
            (Options::Text, IAC) => (Options::Iac, None),
            (Options::Text, b) => (Options::Text, Some(b)),
            (Options::Iac, IAC) => (Options::Text, Some(IAC)),
            (Options::Iac, SB) => (Options::Sub, None),
            (Options::Iac, 251..=254) => (Options::One, None),
            (Options::Iac | Options::One, _) => (Options::Text, None),
            (Options::Sub, IAC) => (Options::SubIac, None),
            (Options::SubIac, SE) => (Options::Text, None),
            (Options::Sub | Options::SubIac, _) => (Options::Sub, None),
        };
        *self = next;
        out
    }
}

const LINE_MAX: usize = 1024;

impl Telnet {
    fn enter(&mut self, io: &mut Io) {
        let line = clean(&std::mem::take(&mut self.line));
        match &mut self.stage {
            Stage::User if line.is_empty() => io.say(format!("\r\n{} login: ", io.host.name)),
            // A scanner's greeting in another protocol, not a name.
            Stage::User if line.contains([' ', ':']) => {
                io.saw(What::Request { line });
                io.say(format!("\r\n{} login: ", io.host.name));
            }
            Stage::User => {
                io.say("\r\nPassword: ");
                self.stage = Stage::Password(line);
            }
            Stage::Password(user) => {
                let user = std::mem::take(user);
                if io.login(user.clone(), line) {
                    let s = Session::new(&user, io.host);
                    io.say(format!("\r\n{}{}", s.welcome(), s.prompt()));
                    self.stage = Stage::Shell(Box::new(s));
                } else {
                    io.say(format!("\r\nLogin incorrect\r\n{} login: ", io.host.name));
                    self.stage = Stage::User;
                }
            }
            Stage::Shell(s) => {
                io.say("\r\n");
                match s.run(&line, io) {
                    Turn::Prompt => io.say(s.prompt()),
                    Turn::Exit => io.hang_up(),
                }
            }
        }
    }
}

impl Decoy for Telnet {
    fn open(&mut self, io: &mut Io) {
        // BusyBox's own hello, as nmap knows it. We echo, and suppress
        // go-ahead: a client then sends each key.
        io.say([IAC, 253, 1, IAC, 253, 31, IAC, 251, 1, IAC, 251, 3]);
        io.say(match io.host.look {
            Look::Nas | Look::Camera => "\r\r\n",
            Look::Server => "\r\r\nDebian GNU/Linux 12\r\r\n",
        });
        io.say(format!("{} login: ", io.host.name));
    }

    fn input(&mut self, data: &[u8], io: &mut Io) {
        for &b in data {
            let Some(b) = self.options.text(b) else {
                continue;
            };
            let after_cr = std::mem::replace(&mut self.cr, b == b'\r');
            match b {
                b'\n' | 0 if after_cr => {}
                b'\r' | b'\n' => self.enter(io),
                8 | 127 => {
                    if self.line.pop().is_some() && !matches!(self.stage, Stage::Password(_)) {
                        io.say("\x08 \x08");
                    }
                }
                // Ctrl+C and Ctrl+D.
                3 => {
                    self.line.clear();
                    io.say("^C");
                    self.enter(io);
                }
                4 if self.line.is_empty() => io.hang_up(),
                b if b >= b' ' && self.line.len() < LINE_MAX => {
                    self.line.push(b);
                    if !matches!(self.stage, Stage::Password(_)) {
                        io.say([b]);
                    }
                }
                _ => {}
            }
            if io.close {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{Talk, login};
    use super::super::{Kind, What};

    #[test]
    fn the_third_password_opens_a_shell() {
        let (mut t, hello) = Talk::new(Kind::Telnet);
        assert!(hello.ends_with(b"NAS-BACKUP login: "));
        for p in ["admin", "1234"] {
            assert!(t.text("root\r\n").ends_with("Password: "));
            assert!(t.text(format!("{p}\r\0")).contains("Login incorrect"));
        }
        t.say("root\r\n");
        assert!(t.text("toor\r\n").ends_with("# "));
        assert!(t.text("uname -a\r\n").contains("Linux NAS-BACKUP"));
        assert_eq!(
            t.seen,
            [
                login("root", "admin", false),
                login("root", "1234", false),
                login("root", "toor", true),
                What::Command {
                    line: "uname -a".into()
                },
            ]
        );
        t.say("exit\n");
        assert!(t.closed);
    }

    #[test]
    fn a_scanner_speaking_another_protocol_is_no_login() {
        let (mut t, _) = Talk::new(Kind::Telnet);
        for line in ["GET / HTTP/1.0", "Via: SIP/2.0/TCP nm"] {
            assert!(t.text(format!("{line}\r\n")).ends_with("login: "));
            assert_eq!(t.seen.pop(), Some(What::Request { line: line.into() }));
        }
    }

    #[test]
    fn a_password_is_never_echoed_and_options_are_not_typed() {
        let (mut t, _) = Talk::new(Kind::Telnet);
        assert_eq!(
            t.text(b"\xff\xfd\x01ro\xff\xfa\x18\x00x\xff\xf0ot\r"),
            "root\r\nPassword: "
        );
        assert_eq!(t.text("sec"), "");
        t.say("ret\r\n");
        assert_eq!(t.seen, [login("root", "secret", false)]);
    }
}
