//! What a stranger did, as the log keeps it.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum What {
    /// Connected. What came after, if anything, is in events of its own.
    Visit,
    /// The program at the other end, by its own word.
    Client {
        name: String,
    },
    Login {
        user: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        /// What a protocol sends in place of the password.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scrambled: Option<String>,
        /// The decoy let them in.
        #[serde(default)]
        inside: bool,
    },
    /// Offered an SSH key.
    Key {
        user: String,
    },
    /// Typed at the fake shell, or sent to a service that takes commands.
    Command {
        line: String,
    },
    Query {
        text: String,
    },
    Database {
        name: String,
    },
    /// A web request that only looks.
    Request {
        line: String,
    },
    /// A web request for something only an attacker asks for.
    Attack {
        line: String,
    },
    /// Asked for ports nobody listens on, too few to be a scan.
    Probe {
        ports: Vec<u16>,
    },
    /// `ports` stops at a few hundred; `count` doesn't.
    Scan {
        ports: Vec<u16>,
        count: u32,
        tool: Option<String>,
    },
    Sweep {
        addresses: u32,
    },
    Impostor {
        router: String,
        was: String,
        now: String,
    },
    /// Too fast to keep: this many more events came and weren't.
    Skipped {
        count: u32,
    },
    /// Every byte a connection sent, one character a byte, U+0000 to U+00FF.
    Raw {
        data: String,
    },
}

/// How much an event says about whoever caused it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Weight {
    /// Could be a neighbour's phone looking for a printer.
    #[default]
    Look,
    /// Nothing innocent does this.
    Alarm,
}

impl What {
    pub fn weight(&self) -> Weight {
        match self {
            What::Visit
            | What::Client { .. }
            | What::Request { .. }
            | What::Probe { .. }
            | What::Skipped { .. }
            | What::Raw { .. } => Weight::Look,
            // Windows and macOS try these by themselves on a click.
            What::Login {
                user,
                password: None,
                ..
            } if matches!(user.to_lowercase().as_str(), "" | "guest" | "anonymous") => Weight::Look,
            _ => Weight::Alarm,
        }
    }

    pub fn raw(bytes: &[u8]) -> What {
        What::Raw {
            data: bytes.iter().map(|&b| char::from(b)).collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Seconds since 1970.
    pub at: u64,
    /// The port it came in on, 0 for none.
    #[serde(default)]
    pub port: u16,
    #[serde(flatten)]
    pub what: What,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_survive_the_log() {
        for what in [
            What::Visit,
            What::raw(&[0, 10, 0xff, b'a']),
            What::Login {
                user: "root".into(),
                password: Some("1234".into()),
                scrambled: None,
                inside: true,
            },
            What::Scan {
                ports: vec![22, 80],
                count: 2,
                tool: None,
            },
        ] {
            let e = Event {
                at: 5,
                port: 22,
                what,
            };
            let s = serde_json::to_string(&e).unwrap();
            assert!(!s.contains('\n'));
            assert_eq!(serde_json::from_str::<Event>(&s).unwrap(), e);
        }
    }

    #[test]
    fn a_click_in_the_file_manager_is_a_look() {
        let login = |user: &str, password: Option<&str>| What::Login {
            user: user.into(),
            password: password.map(Into::into),
            scrambled: None,
            inside: false,
        };
        assert_eq!(login("Guest", None).weight(), Weight::Look);
        assert_eq!(login("anonymous", Some("x")).weight(), Weight::Alarm);
        assert_eq!(login("admin", None).weight(), Weight::Alarm);
    }
}
