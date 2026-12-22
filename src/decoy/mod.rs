//! The decoys: services that look real and only listen.
//!
//! Each is a state machine from bytes to bytes with no socket of its own,
//! so a test can say anything to it. None runs, opens or fetches what a
//! stranger names.

mod docker;
mod elastic;
mod ftp;
mod http;
mod memcached;
mod mongo;
mod mqtt;
mod mssql;
mod mysql;
mod postgres;
mod rdp;
mod redis;
pub mod shell;
mod smb;
pub mod ssh;
mod telnet;
mod vnc;
mod web;

use crate::event::What;

/// The machine the decoys pretend to be.
#[derive(Clone, Debug)]
pub struct Host {
    /// The bait name, such as `NAS-BACKUP`.
    pub name: String,
    pub look: Look,
}

/// Which login page the web decoy shows, and what the shell calls itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Nas,
    Server,
    Camera,
}

/// The third try gets in, where there is something to see inside: an
/// intruder who gets a prompt shows what they came for.
const REFUSALS: u32 = 2;

/// One turn of a decoy: what it says, saw, and whether it hangs up.
pub struct Io<'a> {
    pub host: &'a Host,
    /// Logins this stranger has failed at this decoy, on any connection.
    pub tries: &'a mut u32,
    pub out: Vec<u8>,
    pub seen: Vec<What>,
    pub close: bool,
}

impl<'a> Io<'a> {
    pub fn new(host: &'a Host, tries: &'a mut u32) -> Io<'a> {
        Io {
            host,
            tries,
            out: Vec::new(),
            seen: Vec::new(),
            close: false,
        }
    }

    pub fn say(&mut self, b: impl AsRef<[u8]>) {
        self.out.extend_from_slice(b.as_ref());
    }

    pub fn saw(&mut self, what: What) {
        self.seen.push(what);
    }

    pub fn hang_up(&mut self) {
        self.close = true;
    }

    /// Logs a login and says whether to let them in.
    pub fn login(&mut self, user: String, password: String) -> bool {
        let inside = *self.tries >= REFUSALS;
        *self.tries = self.tries.saturating_add(1);
        self.saw(What::Login {
            user,
            password: Some(password),
            scrambled: None,
            inside,
        });
        inside
    }

    /// As [`login`](Io::login), for a protocol that hides the password.
    pub fn login_scrambled(&mut self, user: String, scrambled: Option<String>) -> bool {
        let inside = *self.tries >= REFUSALS;
        *self.tries = self.tries.saturating_add(1);
        self.saw(What::Login {
            user,
            password: None,
            scrambled,
            inside,
        });
        inside
    }

    /// A login that always fails: there is nothing to show inside.
    pub fn refuse(&mut self, user: String, password: Option<String>, scrambled: Option<String>) {
        self.saw(What::Login {
            user,
            password,
            scrambled,
            inside: false,
        });
    }
}

pub trait Decoy {
    /// The connection opened. Most services speak first or not at all.
    fn open(&mut self, _: &mut Io) {}

    fn input(&mut self, data: &[u8], io: &mut Io);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Ftp,
    Ssh,
    Telnet,
    Web,
    Smb,
    Mssql,
    Mqtt,
    Docker,
    Mysql,
    Rdp,
    Postgres,
    Vnc,
    Redis,
    WebAlt,
    Elastic,
    Memcached,
    Mongo,
}

impl Kind {
    /// In port order.
    pub const ALL: [Kind; 17] = [
        Kind::Ftp,
        Kind::Ssh,
        Kind::Telnet,
        Kind::Web,
        Kind::Smb,
        Kind::Mssql,
        Kind::Mqtt,
        Kind::Docker,
        Kind::Mysql,
        Kind::Rdp,
        Kind::Postgres,
        Kind::Vnc,
        Kind::Redis,
        Kind::WebAlt,
        Kind::Elastic,
        Kind::Memcached,
        Kind::Mongo,
    ];

    pub fn port(self) -> u16 {
        match self {
            Kind::Ftp => 21,
            Kind::Ssh => 22,
            Kind::Telnet => 23,
            Kind::Web => 80,
            Kind::Smb => 445,
            Kind::Mssql => 1433,
            Kind::Mqtt => 1883,
            Kind::Docker => 2375,
            Kind::Mysql => 3306,
            Kind::Rdp => 3389,
            Kind::Postgres => 5432,
            Kind::Vnc => 5900,
            Kind::Redis => 6379,
            Kind::WebAlt => 8080,
            Kind::Elastic => 9200,
            Kind::Memcached => 11211,
            Kind::Mongo => 27017,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Ftp => "FTP",
            Kind::Ssh => "SSH",
            Kind::Telnet => "Telnet",
            Kind::Web => "Web",
            Kind::Smb => "File sharing",
            Kind::Mssql => "SQL Server",
            Kind::Mqtt => "MQTT",
            Kind::Docker => "Docker",
            Kind::Mysql => "MySQL",
            Kind::Rdp => "Remote Desktop",
            Kind::Postgres => "PostgreSQL",
            Kind::Vnc => "VNC",
            Kind::Redis => "Redis",
            Kind::WebAlt => "Web 8080",
            Kind::Elastic => "Elasticsearch",
            Kind::Memcached => "Memcached",
            Kind::Mongo => "MongoDB",
        }
    }

    /// Its name in the settings file: never changes.
    pub fn key(self) -> &'static str {
        match self {
            Kind::Ftp => "ftp",
            Kind::Ssh => "ssh",
            Kind::Telnet => "telnet",
            Kind::Web => "web",
            Kind::Smb => "smb",
            Kind::Mssql => "mssql",
            Kind::Mqtt => "mqtt",
            Kind::Docker => "docker",
            Kind::Mysql => "mysql",
            Kind::Rdp => "rdp",
            Kind::Postgres => "postgres",
            Kind::Vnc => "vnc",
            Kind::Redis => "redis",
            Kind::WebAlt => "web_alt",
            Kind::Elastic => "elastic",
            Kind::Memcached => "memcached",
            Kind::Mongo => "mongo",
        }
    }

    pub fn at_port(port: u16) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.port() == port)
    }

    pub fn decoy(self, ssh_key: &ssh::HostKey) -> Box<dyn Decoy> {
        match self {
            Kind::Ftp => Box::new(ftp::Ftp::default()),
            Kind::Ssh => Box::new(ssh::Ssh::new(ssh_key.clone())),
            Kind::Telnet => Box::new(telnet::Telnet::default()),
            Kind::Web | Kind::WebAlt => Box::new(http::Http::new(web::Login)),
            Kind::Smb => Box::new(smb::Smb::default()),
            Kind::Mssql => Box::new(mssql::Mssql::default()),
            Kind::Mqtt => Box::new(mqtt::Mqtt::default()),
            Kind::Docker => Box::new(http::Http::new(docker::Docker)),
            Kind::Mysql => Box::new(mysql::Mysql::default()),
            Kind::Rdp => Box::new(rdp::Rdp::default()),
            Kind::Postgres => Box::new(postgres::Postgres::default()),
            Kind::Vnc => Box::new(vnc::Vnc::default()),
            Kind::Redis => Box::new(redis::Redis::default()),
            Kind::Elastic => Box::new(http::Http::new(elastic::Elastic)),
            Kind::Memcached => Box::new(memcached::Memcached::default()),
            Kind::Mongo => Box::new(mongo::Mongo::default()),
        }
    }
}

/// The databases every database decoy lists.
pub const DATABASES: &[&str] = &["backups", "customers", "payroll"];

/// A buffer of whole messages is dropped past this: no client of ours needs
/// a longer one, and a stranger can't grow it.
const MESSAGE_MAX: usize = 64 * 1024;

#[cfg(test)]
pub mod testing {
    use super::*;

    /// A stranger at one decoy, who remembers what they saw.
    pub struct Talk {
        host: Host,
        decoy: Box<dyn Decoy>,
        pub tries: u32,
        pub seen: Vec<What>,
        pub closed: bool,
    }

    impl Talk {
        pub fn new(kind: Kind) -> (Talk, Vec<u8>) {
            let mut t = Talk {
                host: Host {
                    name: "NAS-BACKUP".into(),
                    look: Look::Nas,
                },
                decoy: kind.decoy(&ssh::HostKey::fixed()),
                tries: 0,
                seen: Vec::new(),
                closed: false,
            };
            let hello = t.turn(|d, io| d.open(io));
            (t, hello)
        }

        fn turn(&mut self, f: impl FnOnce(&mut dyn Decoy, &mut Io)) -> Vec<u8> {
            let mut io = Io::new(&self.host, &mut self.tries);
            f(&mut *self.decoy, &mut io);
            self.seen.append(&mut io.seen);
            self.closed |= io.close;
            io.out
        }

        pub fn say(&mut self, b: impl AsRef<[u8]>) -> Vec<u8> {
            self.turn(|d, io| d.input(b.as_ref(), io))
        }

        pub fn text(&mut self, b: impl AsRef<[u8]>) -> String {
            String::from_utf8_lossy(&self.say(b)).into_owned()
        }
    }

    pub fn login(user: &str, password: &str, inside: bool) -> What {
        What::Login {
            user: user.into(),
            password: Some(password.into()),
            scrambled: None,
            inside,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Talk;
    use super::*;

    #[test]
    fn every_decoy_has_its_own_port_and_key() {
        let mut ports: Vec<u16> = Kind::ALL.iter().map(|k| k.port()).collect();
        assert!(ports.is_sorted());
        ports.dedup();
        assert_eq!(ports.len(), Kind::ALL.len());
        let mut keys: Vec<_> = Kind::ALL.iter().map(|k| k.key()).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), Kind::ALL.len());
    }

    /// Small, fast and the same on every run.
    pub struct Rng(pub u64);

    impl Rng {
        pub fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        pub fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    /// What a real client opens with, so the fuzzer gets past the door.
    const SEEDS: &[(Kind, &[u8])] = &[
        (Kind::Telnet, b"\xff\xfd\x01root\r\n1234\r\nls\r\n"),
        (Kind::Ftp, b"USER a\r\nPASS b\r\nPASS b\r\nPASS c\r\nLIST\r\nSTAT\r\n"),
        (Kind::Web, b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 15\r\n\r\nuser=a&pass=b%4"),
        (Kind::Docker, b"POST /v1.41/containers/create HTTP/1.1\r\nContent-Length: 17\r\n\r\n{\"Image\":\"xmrig\"}"),
        (Kind::Elastic, b"GET /_cat/indices HTTP/1.1\r\nAuthorization: Basic YTpi\r\n\r\n"),
        (Kind::Redis, b"*2\r\n$4\r\nAUTH\r\n$3\r\nabc\r\nCONFIG SET dir /root\r\n*1\r\n$4\r\nINFO\r\n"),
        (Kind::Mysql, b"\x40\x00\x00\x01\x8d\xa6\xff\x01\x00\x00\x00\x01\x21\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0root\0\x14aaaaaaaaaaaaaaaaaaaashop\0"),
        (Kind::Postgres, b"\0\0\0\x08\x04\xd2\x16\x2f\0\0\0\x1b\0\x03\0\0user\0bob\0database\0\0p\0\0\0\x07ab\0Q\0\0\0\x0eselect 1;\0"),
        (Kind::Mssql, b"\x12\x01\0\x15\0\0\0\0\0\0\x06\0\x01\xff\0\0\0\0\0\0\0\x10\x01\0\x20\0\0\0\0aaaaaaaaaaaaaaaaaaaaaaaa"),
        (Kind::Mongo, b"\x3a\0\0\0\x01\0\0\0\0\0\0\0\xd4\x07\0\0\0\0\0\0admin.$cmd\0\0\0\0\0\xff\xff\xff\xff\x13\0\0\0\x10isMaster\0\x01\0\0\0\0"),
        (Kind::Mqtt, b"\x10\x18\0\x04MQTT\x04\xc2\0\x3c\0\x02id\0\x02me\0\x04pass\x82\x06\0\x01\0\x01#\0"),
        (Kind::Memcached, b"stats\r\nset a 0 0 3\r\nabc\r\nget a\r\n"),
        (Kind::Vnc, b"RFB 003.008\n\x020123456789abcdef"),
        (Kind::Rdp, b"\x03\0\0\x2b\x26\xe0\0\0\0\0\0Cookie: mstshash=admin\r\n\x01\0\x08\0\x03\0\0\0"),
        (Kind::Smb, b"\0\0\0\x2f\xffSMBr\0\0\0\0\x18\x53\xc8\0\0\0\0\0\0\0\0\0\0\0\0\xff\xff\xff\xfe\0\0\0\0\0\x0c\0\x02SMB 2.???\0"),
        (Kind::Ssh, b"SSH-2.0-libssh_0.9\r\n\0\0\0\x0c\x0a\x14aaaaaaaaaaaaaaaaaaaaaaaa"),
    ];

    /// Mutated openings, in pieces of any size. The decoys may answer
    /// anything; they may not panic, hang or answer without bound.
    #[test]
    fn hostile_input_never_breaks_a_decoy() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for &(kind, seed) in SEEDS {
            // SSH's key exchange is slow in a debug build.
            let rounds = if kind == Kind::Ssh { 60 } else { 1500 };
            for _ in 0..rounds {
                let mut b = seed.to_vec();
                for _ in 0..rng.below(6) {
                    let at = rng.below(b.len());
                    match rng.below(5) {
                        0 => b[at] = rng.next() as u8,
                        1 => b[at] = [0, 0x7f, 0x80, 0xff][rng.below(4)],
                        2 => b.truncate(at.max(1)),
                        3 => {
                            let again = b[at..].to_vec();
                            b.extend(again);
                        }
                        _ => b.insert(at, rng.next() as u8),
                    }
                }
                let (mut t, _) = Talk::new(kind);
                t.tries = rng.below(4) as u32;
                let mut left = &b[..];
                while !left.is_empty() && !t.closed {
                    let (now, later) = left.split_at(1 + rng.below(left.len()));
                    let said = t.say(now);
                    assert!(said.len() < 256 * 1024, "{kind:?} said {}", said.len());
                    left = later;
                }
            }
        }
    }

    #[test]
    fn a_flood_of_one_byte_stays_bounded() {
        for kind in Kind::ALL {
            for byte in [0u8, b'A', 0xff, b'\n'] {
                let (mut t, _) = Talk::new(kind);
                for _ in 0..40 {
                    if t.closed {
                        break;
                    }
                    t.say([byte; 8192]);
                }
                let kept: usize = t.seen.iter().map(|w| format!("{w:?}").len()).sum();
                assert!(kept < 64 * 1024 * 1024, "{kind:?} kept {kept}");
            }
        }
    }
}
