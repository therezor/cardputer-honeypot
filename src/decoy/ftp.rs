//! FTP: logins, then the control channel alone. A listing over a second
//! connection never opens; `STAT` shows the bait folders.

use super::{Decoy, Io};
use crate::bytes::{Lines, clean};
use crate::event::What;

#[derive(Default)]
pub struct Ftp {
    lines: Lines,
    user: String,
    inside: bool,
}

impl Decoy for Ftp {
    fn open(&mut self, io: &mut Io) {
        io.say(format!("220 ProFTPD 1.3.8 Server ({})\r\n", io.host.name));
    }

    fn input(&mut self, data: &[u8], io: &mut Io) {
        self.lines.push(data);
        while let Some(line) = self.lines.line() {
            let line = clean(&line);
            let (verb, rest) = line.split_once(' ').unwrap_or((&line, ""));
            match verb.to_ascii_uppercase().as_str() {
                "USER" => {
                    self.user = rest.into();
                    io.say(format!("331 Password required for {rest}\r\n"));
                }
                "PASS" => {
                    self.inside = io.login(self.user.clone(), rest.into());
                    io.say(match self.inside {
                        true => format!("230 User {} logged in\r\n", self.user),
                        false => "530 Login incorrect.\r\n".into(),
                    });
                }
                "QUIT" => {
                    io.say("221 Goodbye.\r\n");
                    return io.hang_up();
                }
                "SYST" => io.say("215 UNIX Type: L8\r\n"),
                "FEAT" => io.say("211-Features:\r\n UTF8\r\n211 End\r\n"),
                "AUTH" => io.say("530 Please login with USER and PASS\r\n"),
                "NOOP" => io.say("200 NOOP ok.\r\n"),
                _ if !self.inside => io.say("530 Please login with USER and PASS\r\n"),
                verb => {
                    io.saw(What::Command { line: line.clone() });
                    io.say(match verb {
                        "PWD" => "257 \"/\" is the current directory\r\n",
                        "CWD" | "CDUP" => "250 Directory successfully changed.\r\n",
                        "TYPE" | "MODE" | "STRU" | "OPTS" => "200 OK.\r\n",
                        "STAT" => "213-Status follows:\r\ndrwxr-x---    2 0  0  4096 Dec 14 09:12 backups\r\ndrwxr-x---    3 0  0  4096 Dec 14 09:12 customers\r\ndrwxr-x---    2 0  0  4096 Dec 14 09:12 payroll\r\n213 End of status\r\n",
                        "PASV" | "EPSV" | "PORT" | "EPRT" | "LIST" | "NLST" | "MLSD" | "RETR" => {
                            "425 Can't open data connection.\r\n"
                        }
                        "STOR" | "APPE" | "DELE" | "MKD" | "RMD" | "RNFR" | "SITE" => {
                            "550 Permission denied.\r\n"
                        }
                        _ => "500 Unknown command.\r\n",
                    });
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
    fn logs_logins_then_commands() {
        let (mut t, hello) = Talk::new(Kind::Ftp);
        assert!(hello.ends_with(b"(NAS-BACKUP)\r\n"));
        assert!(t.text("STOR x\r\n").starts_with("530"));
        t.say("USER admin\r\nPASS a\r\nPASS b\r\n");
        assert!(t.text("PASS c\r\n").starts_with("230"));
        assert!(t.text("STAT /\r\n").contains("payroll"));
        assert_eq!(t.seen[2], login("admin", "c", true));
        assert_eq!(
            t.seen[3],
            What::Command {
                line: "STAT /".into()
            }
        );
        t.say("QUIT\r\n");
        assert!(t.closed);
    }
}
