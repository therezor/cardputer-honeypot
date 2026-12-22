//! The app's own switches.

use super::export::Export;
use super::{Shared, Wish};
use crate::engine::{Problem, State};
use gh0st_app::Pick;
use gh0st_app::prelude::*;
use std::path::PathBuf;

const ASK_SSH: u32 = 1;
const ASK_CLEAR: u32 = 2;

pub struct Settings {
    hive: Shared,
    list: List,
    export: Export,
}

impl Settings {
    pub fn new(hive: Shared) -> Settings {
        Settings {
            export: Export::new(hive.clone(), None),
            hive,
            list: List::new(),
        }
    }

    fn ssh(&self, on: bool) {
        let mut s = self.hive.engine().setup.clone();
        s.replace_ssh = on;
        self.hive.wish(Wish::Setup(s));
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
        let Some(Action::Open(i) | Action::Change(i, _)) = self.list.key(key) else {
            return;
        };
        let setup = self.hive.engine().setup.clone();
        match i {
            0 if setup.replace_ssh => self.ssh(false),
            0 => cx.ask(
                ASK_SSH,
                Dialog::confirm(
                    "Replace your SSH?",
                    "No new SSH login can reach this device while the honeypot runs. Yours is back after.",
                )
                .yes("replace"),
            ),
            1 => {
                let mut s = setup;
                s.tell_router = !s.tell_router;
                self.hive.wish(Wish::Setup(s));
            }
            2 => self.export.save(cx),
            3 => self.export.send(cx),
            4 => cx.ask(
                ASK_CLEAR,
                Dialog::confirm("Clear the log?", "Every device and what it did. Your names for them go too.")
                    .danger()
                    .hold()
                    .yes("clear"),
            ),
            _ => {}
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

    fn answer(&mut self, id: u32, a: Answer, cx: &mut Cx) {
        if self.export.answer(id, &a, cx) {
            return;
        }
        match (id, a) {
            (ASK_SSH, Answer::Yes(_)) => self.ssh(true),
            (ASK_CLEAR, Answer::Yes(_)) => {
                self.hive.wish(Wish::Clear);
                cx.toast("Cleared");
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
        let empty = e.book.people().is_empty();
        let on_log = |r: Row<'static>| if empty { r.disabled("Empty") } else { r };
        let send = Row::link("Send it to Telegram").icon("smartphone");
        ui.list(
            &self.list,
            &[
                Row::toggle("Replace SSH with a decoy", e.setup.replace_ssh)
                    .icon("square-terminal")
                    .note(ssh),
                Row::toggle("Tell the router the name", e.setup.tell_router)
                    .icon("wifi")
                    .note("Reconnects Wi-Fi at start"),
                on_log(Row::link("Save the whole log").icon("file-text")),
                if e.account.is_none() {
                    send.disabled("No bot")
                } else {
                    on_log(send)
                },
                on_log(Row::link("Clear the log").icon("trash-2").danger()),
            ],
        );
    }
}
