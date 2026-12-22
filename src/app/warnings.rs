//! What keeps the honeypot from seeing all it could, in the user's words.

use super::Shared;
use crate::engine::{Problem, State};
use crate::words;

pub struct Warning {
    pub title: String,
    pub more: &'static str,
}

fn warning(p: &Problem) -> Option<Warning> {
    let w = |title: &str, more| {
        Some(Warning {
            title: title.into(),
            more,
        })
    };
    match p {
        // The user's own choice.
        Problem::SshIsReal => None,
        Problem::NoHelper => w(
            "Scans go unseen",
            "Restart the device, or install Honeypot again.",
        ),
        Problem::NoNetwork => w("No network", "Join Wi-Fi in the device's Settings."),
        Problem::Taken(kinds) => {
            let ports: Vec<u16> = kinds.iter().map(|k| k.port()).collect();
            Some(Warning {
                title: format!("No fake {}", words::services(&ports)),
                more: "Another program has its port. The rest works.",
            })
        }
        Problem::SshStayed => w(
            "Your SSH is still on",
            "Start again and give your password.",
        ),
        Problem::SshStillOff => w(
            "Your SSH is still off",
            "Turn it on in the device's Settings.",
        ),
        Problem::NameTaken => w("The name is taken", "Another device has it. Pick another."),
        Problem::Telegram(why) => w("Telegram stopped", why),
    }
}

impl Shared {
    pub(super) fn warnings(&self) -> Vec<Warning> {
        let e = self.engine();
        let mut v: Vec<Warning> = e.problems().iter().filter_map(warning).collect();
        if self.0.wifi_sleeps.get() && e.state == State::On {
            v.push(Warning {
                title: "Wi-Fi sleeps in the dark".into(),
                more: "Keep it on in the device's Settings.",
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
