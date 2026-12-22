//! Everything the user sets: the name, the services, Telegram, SSH.

use super::disguise::Disguises;
use super::telegram::Alerts;
use super::warnings::{Read, Warning};
use super::{Shared, Wish};
use crate::bait::{NAME_MAX, name_ok};
use gh0st_app::prelude::*;

const ASK_NAME: u32 = 1;
const ASK_SSH: u32 = 2;

#[derive(Clone, Copy, PartialEq)]
enum Item {
    Warning(usize),
    Name,
    Services,
    Telegram,
    Ssh,
    Router,
}

pub struct Settings {
    hive: Shared,
    list: List,
    /// As the page opened: a row must not slide in under the user's Enter.
    warnings: Vec<Warning>,
}

impl Settings {
    pub fn new(hive: Shared) -> Settings {
        Settings {
            warnings: hive.warnings(),
            hive,
            list: List::new(),
        }
    }

    fn items(&self) -> Vec<Item> {
        let mut v: Vec<Item> = (0..self.warnings.len()).map(Item::Warning).collect();
        v.extend([
            Item::Name,
            Item::Services,
            Item::Ssh,
            Item::Router,
            Item::Telegram,
        ]);
        v
    }

    fn change(&self, f: impl FnOnce(&mut crate::setup::Setup)) {
        let mut s = self.hive.engine().setup.clone();
        f(&mut s);
        self.hive.wish(Wish::Setup(s));
    }

    fn ask_name(cx: &mut Cx, value: &str, error: Option<&str>) {
        let d = Dialog::text("Fake name", "NAS-BACKUP")
            .value(value)
            .yes("save");
        let d = match error {
            Some(e) => d.error(e),
            None => d,
        };
        cx.ask(ASK_NAME, d);
    }
}

impl Page for Settings {
    fn title(&self) -> &str {
        "Settings"
    }

    fn icon(&self) -> &str {
        "settings"
    }

    fn about(&self) -> &str {
        "Fake name: what other devices see this one as. Fake services: what it pretends to run. Fake SSH: your own SSH stops while Honeypot is watching, and comes back after. Fake name in router: your router lists it too. Telegram alerts: a message to your phone about each suspect."
    }

    fn key(&mut self, key: Key, cx: &mut Cx) {
        let (i, open) = match self.list.key(key) {
            Some(Action::Open(i)) => (i, true),
            Some(Action::Change(i, _)) => (i, false),
            _ => return,
        };
        let Some(&item) = self.items().get(i) else {
            return;
        };
        let setup = self.hive.engine().setup.clone();
        match item {
            Item::Ssh if setup.replace_ssh => self.change(|s| s.replace_ssh = false),
            Item::Ssh => cx.ask(
                ASK_SSH,
                Dialog::confirm(
                    "Turn on Fake SSH?",
                    "Your own SSH stops while Honeypot is watching.",
                )
                .yes("turn on"),
            ),
            Item::Router => self.change(|s| s.tell_router = !s.tell_router),
            _ if !open => {}
            Item::Warning(i) => match self.warnings.get(i) {
                Some(w) if w.rename => Settings::ask_name(cx, &setup.name, Some(w.more)),
                Some(w) => cx.push(Read(w.clone())),
                None => {}
            },
            Item::Name => Settings::ask_name(cx, &setup.name, None),
            Item::Services => cx.push(Disguises::new(self.hive.clone())),
            Item::Telegram => cx.push(Alerts::new(self.hive.clone())),
        }
    }

    fn answer(&mut self, id: u32, a: Answer, cx: &mut Cx) {
        let Answer::Yes(text) = a else { return };
        match id {
            ASK_SSH => self.change(|s| s.replace_ssh = true),
            ASK_NAME => {
                let name = text.trim().to_uppercase();
                if name_ok(&name) {
                    self.change(|s| s.name = name);
                } else if name.len() > NAME_MAX {
                    Settings::ask_name(cx, &text, Some("Too long: 15 at most"));
                } else {
                    let why = "Only letters, digits and hyphens";
                    Settings::ask_name(cx, &text, Some(why));
                }
            }
            _ => {}
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let e = self.hive.engine();
        let bot = if e.account.is_some() { "On" } else { "Off" };
        let rows: Vec<Row> = self
            .items()
            .into_iter()
            .map(|item| match item {
                Item::Warning(i) => Row::link(&self.warnings[i].title).icon("triangle-alert"),
                Item::Name => Row::link("Fake name").value(&e.setup.name).icon("tag"),
                Item::Services => Row::link("Fake services")
                    .value(e.setup.disguise.name())
                    .icon("server"),
                Item::Telegram => Row::link("Telegram alerts").value(bot).icon("bell"),
                Item::Ssh => Row::toggle("Fake SSH", e.setup.replace_ssh).icon("square-terminal"),
                Item::Router => {
                    Row::toggle("Fake name in router", e.setup.tell_router).icon("wifi")
                }
            })
            .collect();
        ui.list(&self.list, &rows);
    }
}
