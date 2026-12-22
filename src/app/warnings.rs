//! What keeps the honeypot from seeing all it could, in the user's words.

use super::Shared;
use crate::engine::{Problem, State};
use crate::words;

pub struct Warning {
    pub title: String,
    pub note: &'static str,
    pub more: &'static str,
}

fn warning(p: &Problem) -> Option<Warning> {
    let w = |title: &str, note, more| {
        Some(Warning {
            title: title.into(),
            note,
            more,
        })
    };
    match p {
        // The user's own choice, and Settings says so.
        Problem::SshIsReal => None,
        Problem::NoHelper => w(
            "Scans go unseen",
            "Some decoys are closed too",
            "The app's helper isn't running. Restart the device, or install Honeypot again.",
        ),
        Problem::NoNetwork => w(
            "No network",
            "Join Wi-Fi to watch it",
            "Join one in Settings. If you have, turn on Network in Settings, Apps, Honeypot.",
        ),
        Problem::Taken(kinds) => {
            let ports: Vec<u16> = kinds.iter().map(|k| k.port()).collect();
            Some(Warning {
                title: format!("No decoy for {}", words::services(&ports)),
                note: "Another program has the port",
                more: "Another program on this device already answers there. The other decoys work.",
            })
        }
        Problem::SshStayed => w(
            "Your SSH is still on",
            "So there is no SSH decoy",
            "It didn't stop. Start again, and give your password when asked.",
        ),
        Problem::SshStillOff => w(
            "Your SSH is still off",
            "Turn it on in the OS Settings",
            "Turn SSH on in the device's Settings, or restart the device.",
        ),
        Problem::NameTaken => w(
            "The bait name is taken",
            "Another device here has it",
            "The decoys still use it, but the network won't list it. Pick another name.",
        ),
        Problem::Telegram(why) => w(
            "Telegram stopped",
            why,
            "Connect the bot again under Telegram alerts.",
        ),
    }
}

impl Shared {
    pub(super) fn warnings(&self) -> Vec<Warning> {
        let e = self.engine();
        let mut v: Vec<Warning> = e.problems().iter().filter_map(warning).collect();
        if self.0.wifi_sleeps.get() && e.state == State::On {
            v.push(Warning {
                title: "Wi-Fi sleeps in the dark".into(),
                note: "Nothing is watched then",
                more: "The device's Settings turn it off in the dark. Set that to Never to keep watching.",
            });
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dialog holds three lines of about 28 letters.
    #[test]
    fn every_warning_fits_its_dialog() {
        for p in [
            Problem::NoHelper,
            Problem::NoNetwork,
            Problem::Taken(vec![crate::decoy::Kind::Web]),
            Problem::SshStayed,
            Problem::SshStillOff,
            Problem::NameTaken,
            Problem::Telegram("Blocked"),
        ] {
            let w = warning(&p).unwrap();
            assert!(w.more.len() <= 84, "{}", w.more);
        }
    }
}
