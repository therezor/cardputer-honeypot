//! Everything the user sets: the name, the services, Telegram, SSH.

use super::disguise::Disguises;
use super::telegram::Alerts;
use super::warnings::Warning;
use super::{Shared, Wish};
use crate::bait::{NAME_MAX, name_ok};
use crate::engine::{Problem, State};
use gh0st_app::prelude::*;

const ASK_NAME: u32 = 1;
const ASK_SSH: u32 = 2;
const ASK_READ: u32 = 3;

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
            Item::Telegram,
            Item::Ssh,
            Item::Router,
        ]);
        v
    }

    fn change(&self, f: impl FnOnce(&mut crate::setup::Setup)) {
        let mut s = self.hive.engine().setup.clone();
        f(&mut s);
        self.hive.wish(Wish::Setup(s));
    }

    fn ask_name(cx: &mut Cx, value: &str, error: Option<&str>) {
        let d = Dialog::text("Bait name", "NAS-BACKUP")
            .value(value)
            .yes("save");
        let d = match error {
            Some(e) => d.error(e),
            None => d.line("What intruders see on the network"),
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
                    "Replace your SSH?",
                    "No new SSH login can reach this device while the honeypot runs. Yours is back after.",
                )
                .yes("replace"),
            ),
            Item::Router => self.change(|s| s.tell_router = !s.tell_router),
            _ if !open => {}
            Item::Warning(i) => {
                if let Some(w) = self.warnings.get(i) {
                    cx.ask(ASK_READ, Dialog::confirm(&w.title, w.more).yes("ok"));
                }
            }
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
        let ssh = match (e.setup.replace_ssh, e.state) {
            (true, State::Off) => "It stops when the honeypot starts",
            (true, _) => "Yours comes back when you stop",
            _ if e.problems().contains(&Problem::SshIsReal) => "Now port 22 is your own SSH",
            _ => "Your SSH works as normal",
        };
        let bot = if e.account.is_some() { "On" } else { "Off" };
        let rows: Vec<Row> = self
            .items()
            .into_iter()
            .map(|item| match item {
                Item::Warning(i) => Row::link(&self.warnings[i].title)
                    .note(self.warnings[i].note)
                    .icon("triangle-alert"),
                Item::Name => Row::link("Name").value(&e.setup.name).icon("tag"),
                Item::Services => Row::link("Services")
                    .value(e.setup.disguise.name())
                    .icon(e.setup.disguise.icon()),
                Item::Telegram => Row::link("Telegram alerts").value(bot).icon("bell"),
                Item::Ssh => Row::toggle("Replace SSH with a decoy", e.setup.replace_ssh)
                    .icon("square-terminal")
                    .note(ssh),
                Item::Router => Row::toggle("Tell the router the name", e.setup.tell_router)
                    .icon("wifi")
                    .note("Renews the address at start"),
            })
            .collect();
        ui.list(&self.list, &rows);
    }
}
