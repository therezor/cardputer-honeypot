//! Everyone who touched a decoy, the ones worth a look first.

use super::attacker::Attacker;
use super::export::Export;
use super::{Shared, Wish};
use crate::book::Person;
use crate::{when, words};
use gh0st_app::prelude::*;

const EXPORT: u32 = 1;
const CLEAR: u32 = 2;

const ASK_CLEAR: u32 = 1;

pub struct Log {
    hive: Shared,
    list: List,
}

impl Log {
    pub fn new(hive: Shared) -> Log {
        Log {
            hive,
            list: List::new(),
        }
    }

    fn empty(&self) -> bool {
        self.hive.engine().book.people().is_empty()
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

impl Page for Log {
    fn title(&self) -> &str {
        "Log"
    }

    fn icon(&self) -> &str {
        "list"
    }

    fn commands(&self, c: &mut Commands) {
        let any = !self.empty();
        c.add(
            Command::action(EXPORT, "Export the log")
                .keys("e")
                .chip(6, "download", "Export")
                .enabled(any)
                .opens(),
        );
        c.add(Command::action(CLEAR, "Clear the log").enabled(any).opens());
    }

    fn command(&mut self, id: u32, _: Step, cx: &mut Cx) {
        match id {
            EXPORT => cx.push(Export::new(self.hive.clone(), None)),
            CLEAR => cx.ask(
                ASK_CLEAR,
                Dialog::confirm(
                    "Clear the log?",
                    "Every device and what it did. Your names for them go too.",
                )
                .danger()
                .hold()
                .yes("clear"),
            ),
            _ => {}
        }
    }

    fn answer(&mut self, id: u32, a: Answer, cx: &mut Cx) {
        if let (ASK_CLEAR, Answer::Yes(_)) = (id, a) {
            self.hive.wish(Wish::Clear);
            cx.toast("Cleared");
        }
    }

    fn key(&mut self, key: Key, cx: &mut Cx) {
        let Some(Action::Open(i)) = self.list.key(key) else {
            return;
        };
        let key = {
            let e = self.hive.engine();
            e.book.by_interest().get(i).map(|p| p.key.clone())
        };
        if let Some(key) = key {
            cx.push(Attacker::new(self.hive.clone(), key));
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let e = self.hive.engine();
        let people = e.book.by_interest();
        if people.is_empty() {
            return ui.message("list", "Nobody touched a decoy yet");
        }
        let text: Vec<_> = people
            .iter()
            .map(|p| {
                (
                    p.title(),
                    words::short(p),
                    when::short(p.last, e.now().wall),
                )
            })
            .collect();
        let rows: Vec<Row> = people
            .iter()
            .zip(&text)
            .map(|(p, (title, note, time))| {
                let row = Row::link(title).value(time).note(note).icon(face(p));
                if p.suspicious() { row } else { row.dim() }
            })
            .collect();
        ui.list(&self.list, &rows);
    }
}
