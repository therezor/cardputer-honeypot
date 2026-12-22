//! SSH on the `sunset` library: every password is read, the third gets in,
//! and the fake shell takes it from there.

use super::shell::{Session, Turn};
use super::{Decoy, Io};
use crate::bytes::clean;
use crate::event::What;
use std::rc::Rc;
use sunset::{ChanData, ChanHandle, Error, Event, Runner, ServEvent, Server, SignKey};

/// The decoy's own host key. Kept, so it looks like one server over time.
#[derive(Clone)]
pub struct HostKey(Rc<SignKey>);

impl HostKey {
    /// From 32 stored bytes.
    pub fn from_seed(seed: [u8; 32]) -> HostKey {
        HostKey(Rc::new(SignKey::Ed25519((&seed).into())))
    }

    #[cfg(test)]
    pub fn fixed() -> HostKey {
        HostKey::from_seed([7; 32])
    }
}

enum Shell {
    None,
    /// Typing at a prompt.
    Prompt {
        session: Box<Session>,
        line: Vec<u8>,
    },
}

pub struct Ssh {
    runner: Runner<'static, Server>,
    key: HostKey,
    /// Bytes the library had no room for yet.
    waiting: Vec<u8>,
    /// The client's first line, until it is whole.
    hello: Option<Vec<u8>>,
    user: String,
    chan: Option<ChanHandle>,
    shell: Shell,
    /// Text for the channel, as fast as its window lets it out.
    typed: Vec<u8>,
    /// Say what is in `typed`, then hang up.
    leaving: bool,
}

/// Turns of the library for one input: far more than a real one takes.
const TURNS_MAX: usize = 2000;
const LINE_MAX: usize = 1024;
/// What a stranger who never reads their channel can make us hold.
const TYPED_MAX: usize = 64 * 1024;

/// What an event asks of us, once it no longer borrows the runner.
enum Do {
    Nothing,
    Idle,
    Shell,
    Exec(String),
    Close,
}

impl Ssh {
    pub fn new(key: HostKey) -> Ssh {
        Ssh {
            runner: Runner::new_server_owned(),
            key,
            waiting: Vec::new(),
            hello: Some(Vec::new()),
            user: String::new(),
            chan: None,
            shell: Shell::None,
            typed: Vec::new(),
            leaving: false,
        }
    }

    /// One step of the protocol.
    fn step(&mut self, io: &mut Io) -> Result<Do, Error> {
        Ok(match self.runner.progress()? {
            Event::Serv(e) => match e {
                ServEvent::Hostkeys(h) => {
                    h.hostkeys(&[&self.key.0])?;
                    Do::Nothing
                }
                ServEvent::FirstAuth(mut a) => {
                    // Only passwords: a key tells us nothing they typed.
                    a.set_auth_methods(true, false)?;
                    a.reject()?;
                    Do::Nothing
                }
                ServEvent::PasswordAuth(a) => {
                    self.user = clean(a.raw_username()?.0);
                    let password = clean(a.raw_password()?.0);
                    if io.login(self.user.clone(), password) {
                        a.allow()?;
                    } else {
                        a.reject()?;
                    }
                    Do::Nothing
                }
                ServEvent::PubkeyAuth(a) => {
                    io.saw(What::Key {
                        user: clean(a.raw_username()?.0),
                    });
                    a.reject()?;
                    Do::Nothing
                }
                ServEvent::OpenSession(s) => {
                    if self.chan.is_none() {
                        self.chan = Some(s.accept()?);
                    }
                    // A second one is refused as it drops.
                    Do::Nothing
                }
                ServEvent::SessionPty(p) => {
                    p.succeed()?;
                    Do::Nothing
                }
                ServEvent::SessionShell(s) => {
                    s.succeed()?;
                    Do::Shell
                }
                ServEvent::SessionExec(x) => {
                    let line = clean(x.raw_command()?.0);
                    x.succeed()?;
                    Do::Exec(line)
                }
                ServEvent::SessionSubsystem(x) => {
                    io.saw(What::Command {
                        line: clean(x.raw_command()?.0),
                    });
                    x.fail()?;
                    Do::Nothing
                }
                ServEvent::SessionEnv(e) => {
                    e.fail()?;
                    Do::Nothing
                }
                ServEvent::Defunct => Do::Close,
                ServEvent::Authenticated | ServEvent::PollAgain => Do::Nothing,
            },
            Event::Progressed => Do::Nothing,
            Event::None => Do::Idle,
            Event::Cli(_) => Do::Close,
        })
    }

    fn act(&mut self, what: Do, io: &mut Io) -> bool {
        match what {
            Do::Nothing => {}
            Do::Idle => return false,
            Do::Close => io.hang_up(),
            Do::Shell => {
                let session = Box::new(Session::new(&self.user, io.host));
                let hello = format!("{}{}", session.welcome(), session.prompt());
                self.typed.extend(hello.as_bytes());
                self.shell = Shell::Prompt {
                    session,
                    line: Vec::new(),
                };
            }
            Do::Exec(line) => {
                let mut s = Session::new(&self.user, io.host);
                let out = shell_out(&mut s, &line, io).1;
                self.typed.extend(out);
                self.leaving = true;
            }
        }
        true
    }

    /// Moves channel text both ways. Says whether anything moved.
    fn channel(&mut self, io: &mut Io) -> Result<bool, Error> {
        let Some(chan) = &self.chan else {
            return Ok(false);
        };
        let mut moved = false;
        let mut buf = [0u8; 1024];
        let n = match self.runner.read_channel(chan, ChanData::Normal, &mut buf) {
            Ok(n) => n,
            Err(Error::ChannelEOF) => {
                self.leaving = true;
                0
            }
            Err(e) => return Err(e),
        };
        if n > 0 {
            moved = true;
            self.keys(&buf[..n], io);
        }
        if !self.typed.is_empty()
            && let Some(chan) = &self.chan
        {
            let n = self
                .runner
                .write_channel(chan, ChanData::Normal, &self.typed)?;
            self.typed.drain(..n);
            moved |= n > 0;
        }
        Ok(moved)
    }

    fn keys(&mut self, b: &[u8], io: &mut Io) {
        let Shell::Prompt { session, line } = &mut self.shell else {
            return;
        };
        for &b in b {
            match b {
                b'\r' | b'\n' => {
                    let typed = clean(&std::mem::take(line));
                    self.typed.extend(b"\r\n");
                    let (turn, out) = shell_out(session, &typed, io);
                    self.typed.extend(out);
                    match turn {
                        Turn::Prompt => self.typed.extend(session.prompt().as_bytes()),
                        Turn::Exit => self.leaving = true,
                    }
                }
                3 => {
                    line.clear();
                    self.typed
                        .extend(format!("^C\r\n{}", session.prompt()).as_bytes());
                }
                4 if line.is_empty() => self.leaving = true,
                8 | 127 => {
                    if line.pop().is_some() {
                        self.typed.extend(b"\x08 \x08");
                    }
                }
                b if b >= b' ' && line.len() < LINE_MAX => {
                    line.push(b);
                    self.typed.push(b);
                }
                _ => {}
            }
            if self.leaving || self.typed.len() > TYPED_MAX {
                return;
            }
        }
    }

    fn drain(&mut self, io: &mut Io) {
        let out = self.runner.output_buf();
        let n = out.len();
        io.say(out);
        self.runner.consume_output(n);
    }

    fn turn(&mut self, io: &mut Io) -> Result<(), Error> {
        for _ in 0..TURNS_MAX {
            let mut moved = false;
            if !self.waiting.is_empty() && self.runner.is_input_ready() {
                let n = self.runner.input(&self.waiting)?;
                self.waiting.drain(..n);
                moved |= n > 0;
            }
            let what = self.step(io)?;
            moved |= self.act(what, io);
            moved |= self.channel(io)?;
            self.drain(io);
            if io.close || self.typed.len() > TYPED_MAX {
                io.hang_up();
                return Ok(());
            }
            if self.leaving && self.typed.is_empty() {
                io.hang_up();
                return Ok(());
            }
            if !moved {
                return Ok(());
            }
        }
        io.hang_up();
        Ok(())
    }

    /// The client's version line, which names its library.
    fn greet(&mut self, data: &[u8], io: &mut Io) {
        let Some(mut line) = self.hello.take() else {
            return;
        };
        line.extend(data.iter().take(255));
        match line.iter().position(|&b| b == b'\n') {
            Some(at) => {
                let name = clean(&line[..at]);
                io.saw(What::Client {
                    name: name.strip_prefix("SSH-2.0-").unwrap_or(&name).to_string(),
                });
            }
            None if line.len() < 255 => self.hello = Some(line),
            None => {}
        }
    }
}

/// Runs a line at the fake shell and gives its answer apart from `io.out`,
/// which carries the encrypted stream.
fn shell_out(s: &mut Session, line: &str, io: &mut Io) -> (Turn, Vec<u8>) {
    let wire = std::mem::take(&mut io.out);
    let turn = s.run(line, io);
    (turn, std::mem::replace(&mut io.out, wire))
}

impl Decoy for Ssh {
    fn open(&mut self, io: &mut Io) {
        if self.turn(io).is_err() {
            io.hang_up();
        }
    }

    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.greet(data, io);
        self.waiting.extend_from_slice(data);
        // An error is a stranger who doesn't speak SSH, or stopped.
        if self.turn(io).is_err() || self.waiting.len() > super::MESSAGE_MAX {
            io.hang_up();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::{Talk, login};
    use super::*;
    use sunset::{CliEvent, Client};

    /// The library's own client guesses against the decoy. The shell past
    /// the login is `tests/clients.rs`'s, with the real `ssh`.
    #[test]
    fn a_client_guesses_its_way_in() {
        let (mut t, mut wire) = Talk::new(Kind::Ssh);
        assert!(wire.starts_with(b"SSH-2.0-OpenSSH_9.2p1 Debian"));
        let mut c = Runner::<'static, Client>::new_client_owned();
        let mut passwords = vec!["letmein", "1234", "admin"];
        let mut inside = false;
        for _ in 0..200 {
            if !wire.is_empty() && c.is_input_ready() {
                let n = c.input(&wire).unwrap();
                wire.drain(..n);
            }
            match c.progress().unwrap() {
                Event::Cli(CliEvent::Hostkey(h)) => h.accept().unwrap(),
                Event::Cli(CliEvent::Username(u)) => u.username("root").unwrap(),
                Event::Cli(CliEvent::Password(p)) => {
                    p.password(passwords.pop().unwrap()).unwrap();
                }
                Event::Cli(CliEvent::Pubkey(p)) => p.skip().unwrap(),
                Event::Cli(CliEvent::Authenticated) => inside = true,
                _ => {}
            }
            let out = c.output_buf().to_vec();
            c.consume_output(out.len());
            if !out.is_empty() {
                wire.extend(t.say(out));
            }
        }
        assert!(inside);
        assert!(matches!(&t.seen[0], What::Client { .. }));
        assert_eq!(
            t.seen[1..],
            [
                login("root", "admin", false),
                login("root", "1234", false),
                login("root", "letmein", true),
            ]
        );
    }

    #[test]
    fn something_else_on_the_port_hangs_up() {
        let (mut t, _) = Talk::new(Kind::Ssh);
        t.say(b"SSH-2.0-x\r\n");
        t.say([0xff; 64]);
        assert!(t.closed);
    }
}
