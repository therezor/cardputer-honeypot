//! What keeps the honeypot from seeing all it could, in the user's words.

use super::Shared;
use crate::engine::{Problem, State};
use crate::words;
use gh0st_app::prelude::*;

#[derive(Clone)]
pub struct Warning {
    pub title: String,
    pub more: &'static str,
    /// Another name cures it, so Enter asks for one.
    pub rename: bool,
    pub grade: Grade,
}

/// How loudly to say it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grade {
    /// The rest works, so only Settings says it.
    Minor,
    /// The first page says it too.
    Major,
    /// Nothing at all is seen.
    Blind,
}

/// One warning in full. Enter and Esc both close it.
pub struct Read(pub Warning);

impl Page for Read {
    fn title(&self) -> &str {
        "Warning"
    }

    fn context(&self) -> Option<&str> {
        Some("Settings")
    }

    fn icon(&self) -> &str {
        "triangle-alert"
    }

    fn key(&mut self, key: Key, cx: &mut Cx) {
        if key == Key::Enter {
            cx.back();
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let w = &self.0;
        let tone = Some(Tone::Warning);
        ui.notice(self.icon(), tone, &w.title, w.more, &[("Enter", "ok")]);
    }
}

fn warning(p: &Problem) -> Option<Warning> {
    let w = |title: &str, more| {
        Some(Warning {
            title: title.into(),
            more,
            rename: matches!(p, Problem::NameTaken),
            grade: match p {
                Problem::NoNetwork => Grade::Blind,
                _ => Grade::Major,
            },
        })
    };
    match p {
        // The user's own choice.
        Problem::SshIsReal => None,
        Problem::NoHelper => w(
            "Can't see port scans",
            "Restart the device, or install Honeypot again.",
        ),
        Problem::NoNetwork => w(
            "No network",
            "Honeypot can't watch. Join Wi-Fi in the device's Settings.",
        ),
        Problem::Taken(kinds) => {
            let ports: Vec<u16> = kinds.iter().map(|k| k.port()).collect();
            Some(Warning {
                title: format!("Can't fake {}", words::services(&ports)),
                more: "Another program on this device uses its port. The other fake services work.",
                rename: false,
                grade: Grade::Minor,
            })
        }
        Problem::SshStayed => w(
            "Your SSH is still on",
            "So Fake SSH is not. Stop, start again and give your password.",
        ),
        Problem::SshStillOff => w(
            "Your SSH is still off",
            "Turn it back on in the device's Settings.",
        ),
        Problem::NameTaken => w("The fake name is taken", "Another device has this name"),
        Problem::Telegram(why) => w("Telegram stopped", why),
    }
}

const WIFI_SLEEPS: &str = "Honeypot can't watch then. The device's Settings can keep it on.";

impl Shared {
    pub(super) fn warnings(&self) -> Vec<Warning> {
        let e = self.engine();
        let mut v: Vec<Warning> = e.problems().iter().filter_map(warning).collect();
        if self.0.wifi_sleeps.get() && e.state == State::On {
            v.push(Warning {
                title: "Wi-Fi turns off in the dark".into(),
                more: WIFI_SLEEPS,
                rename: false,
                grade: Grade::Major,
            });
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A page holds three lines of about 28 letters.
    #[test]
    fn every_warning_fits_its_page() {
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
        assert!(WIFI_SLEEPS.len() <= 84);
    }
}
