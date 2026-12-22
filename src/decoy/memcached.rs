//! Memcached's text protocol: stats and an empty cache.

use super::{Decoy, Io, MESSAGE_MAX};
use crate::bytes::{Lines, clean};
use crate::event::What;

#[derive(Default)]
pub struct Memcached {
    lines: Lines,
    /// A `set`'s value is on its way: this many bytes and CR LF.
    value: Option<usize>,
}

impl Decoy for Memcached {
    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.lines.push(data);
        loop {
            if let Some(n) = self.value {
                if self.lines.take(n + 2).is_none() {
                    return;
                }
                self.value = None;
                io.say("STORED\r\n");
            }
            let Some(line) = self.lines.line() else {
                return;
            };
            let line = clean(&line);
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.first().copied().unwrap_or_default() {
                "" => io.say("ERROR\r\n"),
                "version" => io.say("VERSION 1.6.18\r\n"),
                "quit" => return io.hang_up(),
                "stats" => {
                    io.saw(What::Command { line: line.clone() });
                    io.say("STAT pid 611\r\nSTAT uptime 3551204\r\nSTAT version 1.6.18\r\nSTAT curr_items 3\r\nEND\r\n");
                }
                verb => {
                    io.saw(What::Command { line: line.clone() });
                    match verb {
                        "set" | "add" | "replace" | "append" | "prepend" | "cas" => {
                            match words.get(4).and_then(|w| w.parse().ok()) {
                                Some(n) if n <= MESSAGE_MAX => self.value = Some(n),
                                _ => {
                                    io.say("CLIENT_ERROR bad data chunk\r\n");
                                    return io.hang_up();
                                }
                            }
                        }
                        "get" | "gets" => io.say("END\r\n"),
                        "delete" => io.say("NOT_FOUND\r\n"),
                        "flush_all" => io.say("OK\r\n"),
                        _ => io.say("ERROR\r\n"),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Kind;
    use super::super::testing::Talk;

    #[test]
    fn stores_nothing_and_says_it_did() {
        let (mut t, _) = Talk::new(Kind::Memcached);
        assert!(t.text("stats\r\n").contains("curr_items 3"));
        assert_eq!(t.text("set k 0 0 5\r\nhel"), "");
        assert_eq!(t.text("lo\r\nget k\r\n"), "STORED\r\nEND\r\n");
        assert_eq!(t.seen.len(), 3);
    }
}
