//! Everyone who touched a decoy, the ones worth a look first.

use super::attacker::Attacker;
use super::export::Export;
use super::{Shared, Wish};
use crate::book::Person;
use crate::{when, words};
use gh0st_app::Pick;
use gh0st_app::prelude::*;
use std::path::PathBuf;

const EXPORT: u32 = 1;
const SEND: u32 = 2;
const CLEAR: u32 = 3;

const ASK_CLEAR: u32 = 1;

pub struct Log {
    hive: Shared,
    list: List,
    export: Export,
}

impl Log {
    pub fn new(hive: Shared) -> Log {
        Log {
            export: Export::new(hive.clone()),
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
        if self.empty() {
            return;
        }
        c.add(
            Command::action(EXPORT, "Export to a file")
                .chip(5, "download", "Export")
                .opens(),
        );
        if self.hive.engine().account.is_some() {
            c.add(
                Command::action(SEND, "Send to Telegram")
                    .chip(6, "smartphone", "Send")
                    .opens(),
            );
        }
        c.add(Command::action(CLEAR, "Clear").opens());
    }

    fn bars(&self) -> Bars {
        let clear = Chip::new("trash-2", "Clear").danger().runs(CLEAR);
        if self.empty() {
            Bars::top()
        } else {
            Bars::top().chip(7, clear)
        }
    }

    fn command(&mut self, id: u32, _: Step, cx: &mut Cx) {
        match id {
            EXPORT => self.export.save(cx),
            SEND => self.export.send(cx),
            CLEAR => cx.ask(
                ASK_CLEAR,
                Dialog::confirm("Clear the whole log?", "Every device and event goes.")
                    .danger()
                    .yes("clear"),
            ),
            _ => {}
        }
    }

    fn answer(&mut self, id: u32, a: Answer, cx: &mut Cx) {
        if self.export.answer(id, &a, cx) {
            return;
        }
        if let (ASK_CLEAR, Answer::Yes(_)) = (id, a) {
            self.hive.wish(Wish::Clear);
            cx.toast("Log cleared");
        }
    }

    fn picked(&mut self, pick: Pick, paths: Option<Vec<PathBuf>>, cx: &mut Cx) {
        self.export.picked(pick, paths, cx);
    }

    fn job(&mut self, job: Job, e: JobEvent, cx: &mut Cx) {
        self.export.job(job, e, cx);
    }

    fn stop(&mut self, _: &mut Cx) {
        self.export.stop();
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
            return ui.message("list", "Nothing logged yet");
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
                // Red is a suspect and grey a passer-by, as on the radar.
                if p.suspicious() {
                    row.danger()
                } else {
                    row.dim()
                }
            })
            .collect();
        ui.list(&self.list, &rows);
    }
}
