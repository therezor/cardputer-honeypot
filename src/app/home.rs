//! The first page: whether it watches, and who has come by.

use super::attacker::Attacker;
use super::disguise::Disguises;
use super::settings::Settings;
use super::telegram::Alerts;
use super::{Shared, Wish, first_run};
use crate::book::Person;
use crate::engine::{Problem, State};
use crate::telegram::{Account, SECRET, SECRET_LABEL};
use crate::{when, words};
use gh0st_app::prelude::*;
use gh0st_app::secret::{Keyring, Lookup};

const POWER: u32 = 1;
const DISGUISE: u32 = 2;
const ALERTS: u32 = 3;
const SETTINGS: u32 = 4;

/// It was on when the app closed, so it starts with it.
const ON: &str = "honeypot.on";
/// First run is done.
const READY: &str = "honeypot.ready";

pub struct Home {
    hive: Shared,
    list: List,
    keyring: Option<Keyring>,
    keyring_watch: Option<Watch>,
    prompt: Option<String>,
    bell: Option<Watch>,
    /// The OS turns Wi-Fi off in the dark, which would blind us.
    wifi_sleeps: bool,
}

impl Home {
    pub fn new(hive: Shared) -> Home {
        Home {
            hive,
            list: List::stopping(),
            keyring: None,
            keyring_watch: None,
            prompt: None,
            bell: None,
            wifi_sleeps: false,
        }
    }

    fn warnings(&self) -> Vec<Warning> {
        let e = self.hive.engine();
        let mut v: Vec<Warning> = e.problems().iter().filter_map(warning).collect();
        if self.wifi_sleeps && e.state == State::On {
            v.push(Warning {
                title: "Wi-Fi sleeps in the dark".into(),
                note: "Nothing is watched then",
                more: "Settings turns Wi-Fi off a while after the screen goes dark. Set that to Never to keep watching.",
            });
        }
        v
    }

    fn power(&mut self, cx: &mut Cx) {
        let mut e = self.hive.engine_mut();
        let on = e.state == State::Off;
        if on {
            e.start(cx)
        } else {
            e.stop(cx)
        }
        cx.settings().set_bool(ON, on);
    }

    /// The list: who is suspicious, what stands in the way, then the rest.
    fn items(&self) -> Vec<Item> {
        let e = self.hive.engine();
        let (bad, rest): (Vec<_>, Vec<_>) = e
            .book
            .by_interest()
            .into_iter()
            .partition(|p| p.suspicious());
        let person = |p: &Person| Item::Person(p.clone());
        bad.into_iter()
            .map(person)
            .chain(self.warnings().into_iter().map(Item::Warning))
            .chain(rest.into_iter().map(person))
            .collect()
    }

    fn open(&mut self, i: usize, cx: &mut Cx) {
        match self.items().into_iter().nth(i) {
            Some(Item::Person(p)) => cx.push(Attacker::new(self.hive.clone(), p.key)),
            Some(Item::Warning(w)) => cx.ask(0, Dialog::confirm(&w.title, w.more).yes("OK")),
            None if self.hive.engine().state == State::Off => self.power(cx),
            None => {}
        }
    }

    fn read_config(&mut self, cx: &mut Cx) {
        self.wifi_sleeps = cx.settings().get_int("gh0st.dark.wifi_off").is_some();
    }

    // The keyring holds the Telegram account.

    fn read_account(&mut self, cx: &mut Cx) {
        let kr = self.keyring.get_or_insert_with(Keyring::connect);
        let account = match kr.lookup(SECRET) {
            Lookup::Found(s) => s.as_str().and_then(Account::from_secret),
            Lookup::Locked(items) => {
                self.prompt = kr.unlock(&items).ok().flatten();
                if self.keyring_watch.is_none() {
                    self.keyring_watch = kr.fd().map(|fd| cx.watch(fd));
                }
                return;
            }
            _ => return,
        };
        self.hive.engine_mut().connect(account, cx);
    }

    fn keyring_ready(&mut self, cx: &mut Cx) {
        let Some(kr) = &mut self.keyring else { return };
        let Some(path) = self.prompt.clone() else {
            kr.changed();
            return;
        };
        if let Some(dismissed) = kr.ended(&path) {
            self.prompt = None;
            if !dismissed {
                self.read_account(cx);
            }
            cx.redraw();
        }
    }

    fn keep_account(&mut self, account: Option<Account>, cx: &mut Cx) {
        let kr = self.keyring.get_or_insert_with(Keyring::connect);
        // Deleting asks the user; writing over it doesn't.
        let mut secret = account
            .as_ref()
            .map_or("off".into(), Account::to_secret)
            .into_bytes();
        if let Err(e) = kr.store(SECRET_LABEL, SECRET, &secret, true) {
            eprintln!("keyring: {e}");
            if account.is_some() {
                cx.toast_tone(Tone::Warning, "Kept until you close the app");
            }
        }
        gh0st_app::secret::wipe(&mut secret);
        self.hive.engine_mut().connect(account, cx);
    }

    fn grant(&mut self, w: Wish, cx: &mut Cx) {
        if let Wish::Account(a) = w {
            return self.keep_account(a, cx);
        }
        let mut e = self.hive.engine_mut();
        match w {
            Wish::Start => {
                e.start(cx);
                cx.settings().set_bool(ON, true);
                cx.settings().set_bool(READY, true);
            }
            Wish::Setup(s) => {
                if s != e.setup {
                    s.save(cx);
                    e.setup = s;
                    e.restart(cx);
                }
            }
            Wish::TestAlert => e.test_alert(cx),
            Wish::Trust(key, on) => e.trust(&key, on, cx),
            Wish::Name(key, name) => e.rename(&key, &name),
            Wish::Delete(key) => e.delete(&key, cx),
            Wish::Clear => {
                let all: Vec<String> = e.book.people().iter().map(|p| p.key.clone()).collect();
                for key in all {
                    e.delete(&key, cx);
                }
            }
            Wish::Packets(all) => all.iter().for_each(|p| e.packet(cx, None, p)),
            Wish::Account(_) => {}
        }
        e.arm(cx);
        cx.redraw();
    }
}

enum Item {
    Person(Person),
    Warning(Warning),
}

struct Warning {
    title: String,
    note: &'static str,
    more: &'static str,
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
            "The part of the app that opens low ports isn't running. Restart the device, or install Honeypot again.",
        ),
        Problem::NoNetwork => w(
            "No network",
            "Join Wi-Fi to watch it",
            "Join a network in Settings. If you are on one, check that Settings, Apps, Honeypot has Network on.",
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
            "It didn't stop. Start the honeypot again and give your password when asked, or turn this off in Settings.",
        ),
        Problem::SshStillOff => w(
            "Your SSH is still off",
            "Turn it on in Settings",
            "It didn't start again. Turn SSH on in the device's Settings, or restart the device.",
        ),
        Problem::NameTaken => w(
            "The bait name is taken",
            "Another device here has it",
            "The decoys still use it, but the network won't list it. Pick another name under Disguise.",
        ),
        Problem::Telegram(why) => w(
            "Telegram stopped",
            why,
            "Connect the bot again under Alerts.",
        ),
    }
}

/// The icon for a person: what they are, or what they did.
pub fn face(p: &Person) -> &'static str {
    if p.trusted {
        "check"
    } else if p.outside {
        "globe"
    } else if p.suspicious() {
        "triangle-alert"
    } else {
        "eye"
    }
}

impl Page for Home {
    fn title(&self) -> &str {
        "Honeypot"
    }

    fn icon(&self) -> &str {
        "shield"
    }

    fn about(&self) -> &str {
        "Honeypot poses as weak devices on your network. Nobody at home has a reason to log in to them, so whoever does is worth a look. It keeps watching behind other apps and in the dark. Closing it stops it."
    }

    fn status(&self) -> Option<(&str, Tone)> {
        match self.hive.engine().state {
            State::Off => None,
            State::Starting => Some(("Starting", Tone::Info)),
            State::On => Some(("Watching", Tone::Ok)),
        }
    }

    fn start(&mut self, cx: &mut Cx) {
        self.hive.engine_mut().load(cx);
        self.bell = Some(cx.watch(self.hive.bell()));
        self.read_config(cx);
        self.read_account(cx);
        if !cx.settings().get_bool(READY).unwrap_or(false) {
            cx.push(first_run(self.hive.clone()));
        } else if cx.settings().get_bool(ON).unwrap_or(true) {
            self.hive.engine_mut().start(cx);
        }
    }

    fn stop(&mut self, _: &mut Cx) {
        self.hive.engine_mut().shut_down();
    }

    fn front(&mut self, front: bool, cx: &mut Cx) {
        if front {
            self.read_config(cx);
        }
    }

    fn network_changed(&mut self, cx: &mut Cx) {
        self.hive.engine_mut().network_changed(cx);
    }

    fn ready(&mut self, w: Watch, cx: &mut Cx) {
        if Some(w) == self.bell {
            for wish in self.hive.wishes() {
                self.grant(wish, cx);
            }
        } else if Some(w) == self.keyring_watch {
            self.keyring_ready(cx);
        } else {
            self.hive.engine_mut().ready(w, cx);
        }
    }

    fn timer(&mut self, t: Timer, cx: &mut Cx) {
        self.hive.engine_mut().timer(t, cx);
    }

    fn job(&mut self, j: Job, e: JobEvent, cx: &mut Cx) {
        self.hive.engine_mut().job(j, e, cx);
    }

    fn commands(&self, c: &mut Commands) {
        let off = self.hive.engine().state == State::Off;
        c.add(if off {
            Command::action(POWER, "Start watching")
                .keys("w")
                .chip(5, "play", "Start")
        } else {
            Command::action(POWER, "Stop watching")
                .keys("w")
                .chip(5, "square", "Stop")
        });
        c.add(
            Command::action(DISGUISE, "Disguise")
                .keys("d")
                .chip(6, "eye-off", "Disguise")
                .opens(),
        );
        c.add(
            Command::action(ALERTS, "Telegram alerts")
                .keys("a")
                .chip(7, "bell", "Alerts")
                .opens(),
        );
        c.add(
            Command::action(SETTINGS, "Honeypot settings")
                .keys("s")
                .opens(),
        );
    }

    fn command(&mut self, id: u32, _: Step, cx: &mut Cx) {
        let hive = self.hive.clone();
        match id {
            POWER => self.power(cx),
            DISGUISE => cx.push(Disguises::new(hive)),
            ALERTS => cx.push(Alerts::new(hive)),
            SETTINGS => cx.push(Settings::new(hive)),
            _ => {}
        }
    }

    fn key(&mut self, key: Key, cx: &mut Cx) {
        match self.list.key(key) {
            Some(Action::Open(i)) => self.open(i, cx),
            None if key == Key::Enter => self.open(0, cx),
            _ => {}
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let e = self.hive.engine();
        let items = self.items();
        let place = match e.net.ip {
            Some(ip) => format!("{} on {ip}", e.setup.name),
            None => e.setup.name.clone(),
        };
        if items.is_empty() {
            let what = format!(
                "{place}\n{}",
                words::count(e.open_decoys().len() as u32, "decoy", "decoys")
            );
            return match e.state {
                State::Off => ui.notice(
                    "shield",
                    None,
                    "Not watching",
                    &format!("{} is ready", e.setup.name),
                    &[("Enter", "start")],
                ),
                State::Starting => ui.notice("shield", Some(Tone::Info), "Starting", &place, &[]),
                State::On => {
                    ui.notice("shield", Some(Tone::Ok), "Watching. Nobody yet", &what, &[])
                }
            };
        }
        let word = match (e.suspicious() as u32, e.state) {
            (0, State::On) => "Nobody suspicious".into(),
            (0, _) => "Not watching".into(),
            (n, _) => words::count(n, "suspicious device", "suspicious devices"),
        };
        ui.header(&Header::new(&word).meta(&place));
        let now = e.now().wall;
        let text: Vec<(String, String, String)> = items
            .iter()
            .map(|i| match i {
                Item::Person(p) => (p.title(), when::short(p.last, now), words::short(p)),
                Item::Warning(w) => (w.title.clone(), String::new(), w.note.into()),
            })
            .collect();
        let rows: Vec<Row> = items
            .iter()
            .zip(&text)
            .map(|(item, (title, time, note))| match item {
                Item::Person(p) if p.suspicious() => {
                    Row::info(title, time).note(note).icon(face(p)).danger()
                }
                Item::Person(p) => Row::info(title, time).note(note).icon(face(p)).dim(),
                Item::Warning(_) => Row::link(title).note(note).icon("info"),
            })
            .collect();
        ui.list(&self.list, &rows);
    }
}
