//! Redis: open to anyone, as the ones worms look for are.

use super::{Decoy, Io, MESSAGE_MAX};
use crate::bytes::{Lines, clean};
use crate::event::What;

#[derive(Default)]
pub struct Redis {
    lines: Lines,
    /// Arguments still to come in the array being read.
    want: usize,
    /// The next argument's length, once its `$n` line is in.
    len: Option<usize>,
    args: Vec<Vec<u8>>,
}

const ARGS_MAX: usize = 64;

impl Redis {
    fn run(&mut self, io: &mut Io) {
        let args = std::mem::take(&mut self.args);
        let words: Vec<String> = args.iter().map(|a| clean(a)).collect();
        let Some(verb) = words.first().map(|w| w.to_ascii_uppercase()) else {
            return;
        };
        let bulk = |s: &str| format!("${}\r\n{s}\r\n", s.len());
        match verb.as_str() {
            "PING" => return io.say("+PONG\r\n"),
            "COMMAND" => return io.say("*0\r\n"),
            "CLIENT" | "HELLO" => {
                if let Some(at) = words
                    .iter()
                    .position(|w| w.eq_ignore_ascii_case("lib-name"))
                    && let Some(name) = words.get(at + 1)
                {
                    io.saw(What::Client { name: name.clone() });
                }
                return io.say(if verb == "HELLO" {
                    "-NOPROTO unsupported protocol version\r\n"
                } else {
                    "+OK\r\n"
                });
            }
            "QUIT" => {
                io.say("+OK\r\n");
                return io.hang_up();
            }
            "INFO" => {
                let info = "# Server\r\nredis_version:6.0.16\r\nos:Linux 6.1.0-28-amd64 x86_64\r\ntcp_port:6379\r\n# Replication\r\nrole:master\r\n# Keyspace\r\ndb0:keys=3,expires=0,avg_ttl=0\r\n";
                return io.say(bulk(info));
            }
            "AUTH" => {
                let (user, password) = match &words[1..] {
                    [p] => ("default", p.clone()),
                    [u, p, ..] => (u.as_str(), p.clone()),
                    [] => ("default", String::new()),
                };
                io.login(user.into(), password);
                return io.say("+OK\r\n");
            }
            _ => {}
        }
        io.saw(What::Command {
            line: clean(words.join(" ").as_bytes()),
        });
        io.say(match verb.as_str() {
            "KEYS" => "*3\r\n$7\r\nbackups\r\n$9\r\ncustomers\r\n$7\r\npayroll\r\n".into(),
            "SCAN" => {
                "*2\r\n$1\r\n0\r\n*3\r\n$7\r\nbackups\r\n$9\r\ncustomers\r\n$7\r\npayroll\r\n"
                    .into()
            }
            "DBSIZE" => ":3\r\n".into(),
            "GET" => "$-1\r\n".into(),
            "CONFIG" if words.get(1).is_some_and(|w| w.eq_ignore_ascii_case("get")) => {
                format!("*2\r\n{}{}", bulk("dir"), bulk("/var/lib/redis"))
            }
            "DEL" | "EXISTS" | "EXPIRE" => ":1\r\n".into(),
            "EVAL" | "MODULE" => "-ERR operation not permitted\r\n".into(),
            _ => "+OK\r\n".to_string(),
        });
    }
}

impl Decoy for Redis {
    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.lines.push(data);
        while !io.close {
            if let Some(n) = self.len {
                // The value and its CR LF.
                let Some(mut v) = self.lines.take(n + 2) else {
                    return;
                };
                v.truncate(n);
                self.args.push(v);
                self.len = None;
                self.want -= 1;
                if self.want == 0 {
                    self.run(io);
                }
                continue;
            }
            let Some(line) = self.lines.line() else {
                return;
            };
            let number = |b: &[u8]| std::str::from_utf8(b).ok()?.parse::<usize>().ok();
            match line.first() {
                Some(b'$') if self.want > 0 => match number(&line[1..]) {
                    Some(n) if n <= MESSAGE_MAX => self.len = Some(n),
                    _ => {
                        io.say("-ERR Protocol error: invalid bulk length\r\n");
                        io.hang_up();
                    }
                },
                _ if self.want > 0 => {
                    io.say("-ERR Protocol error: expected '$'\r\n");
                    io.hang_up();
                }
                Some(b'*') => match number(&line[1..]) {
                    Some(n) if n <= ARGS_MAX => self.want = n,
                    _ => {
                        io.say("-ERR Protocol error: invalid multibulk length\r\n");
                        io.hang_up();
                    }
                },
                _ => {
                    self.args = line
                        .split(|b| b.is_ascii_whitespace())
                        .filter(|w| !w.is_empty())
                        .take(ARGS_MAX)
                        .map(<[u8]>::to_vec)
                        .collect();
                    self.run(io);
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

    #[test]
    fn a_ping_is_quiet_and_a_worm_is_logged() {
        let (mut t, _) = Talk::new(Kind::Redis);
        assert_eq!(t.text("PING\r\n"), "+PONG\r\n");
        assert!(t.text("*1\r\n$4\r\nINFO\r\n").contains("redis_version"));
        assert_eq!(t.seen, []);
        t.say("*4\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$3\r\ndir\r\n$16\r\n/var/spool/cr");
        assert_eq!(t.text("on/\r\n"), "+OK\r\n");
        t.say("AUTH hunter2\r\n");
        assert_eq!(
            t.seen,
            [
                What::Command {
                    line: "CONFIG SET dir /var/spool/cron/".into()
                },
                login("default", "hunter2", false),
            ]
        );
    }

    #[test]
    fn a_huge_length_hangs_up() {
        let (mut t, _) = Talk::new(Kind::Redis);
        t.say("*1\r\n$99999999999\r\n");
        assert!(t.closed);
    }
}
