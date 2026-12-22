//! Reports as a file or to Telegram, for one device or all of them.

use super::Shared;
use crate::telegram::{self, Reply};
use crate::{when, words};
use gh0st_app::prelude::*;
use gh0st_app::{Pick, PickSpec};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

/// The most events a report holds of one device.
const EVENTS_MAX: usize = 20_000;

/// Dialog ids, clear of the pages' own.
const ASK_SAVE: u32 = 100;
const ASK_SEND: u32 = 101;

pub struct Export {
    hive: Shared,
    /// One device's key, or everyone.
    who: Option<String>,
    saving: Option<Pick>,
    sending: Option<(Job, String)>,
}

impl Export {
    pub fn new(hive: Shared, who: Option<String>) -> Export {
        Export {
            hive,
            who,
            saving: None,
            sending: None,
        }
    }

    fn ask(&self, id: u32, verb: &str, cx: &mut Cx) {
        let title = match self.who {
            Some(_) => format!("{verb} the report?"),
            None => format!("{verb} the whole log?"),
        };
        let d = Dialog::confirm(&title, "It has every password they tried. One may be real.");
        cx.ask(id, d.yes(&verb.to_lowercase()));
    }

    pub fn save(&self, cx: &mut Cx) {
        self.ask(ASK_SAVE, "Save", cx);
    }

    pub fn send(&self, cx: &mut Cx) {
        self.ask(ASK_SEND, "Send", cx);
    }

    fn write(&self, path: &Path) -> std::io::Result<()> {
        let e = self.hive.engine();
        let mut out = BufWriter::new(std::fs::File::create(path)?);
        for p in e.book.by_interest() {
            if self.who.as_ref().is_none_or(|k| *k == p.key) {
                let events = e.book.timeline(&p.key, EVENTS_MAX);
                writeln!(out, "{}", words::report(p, &events, when::full))?;
            }
        }
        out.flush()
    }

    fn copy(&self) -> PathBuf {
        self.hive.engine().dir().join("report.txt")
    }

    /// True when the answer was to one of its dialogs.
    pub fn answer(&mut self, id: u32, a: &Answer, cx: &mut Cx) -> bool {
        let yes = matches!(a, Answer::Yes(_));
        match id {
            ASK_SAVE if yes => {
                let name = self.who.as_deref().unwrap_or("log");
                let spec = PickSpec::save(&format!("honeypot-{name}.txt"));
                self.saving = Some(cx.pick(spec.filter("Text", &["text/plain"])));
            }
            ASK_SEND if yes => self.upload(cx),
            ASK_SAVE | ASK_SEND => {}
            _ => return false,
        }
        true
    }

    pub fn picked(&mut self, pick: Pick, paths: Option<Vec<PathBuf>>, cx: &mut Cx) {
        if self.saving != Some(pick) {
            return;
        }
        self.saving = None;
        let Some(path) = paths.and_then(|p| p.into_iter().next()) else {
            return;
        };
        match self.write(&path) {
            Ok(()) => cx.toast_tone(Tone::Ok, "Saved"),
            Err(e) => cx.toast_tone(Tone::Critical, &format!("Not saved: {e}")),
        }
    }

    fn upload(&mut self, cx: &mut Cx) {
        let path = self.copy();
        if let Err(e) = self.write(&path) {
            return cx.toast_tone(Tone::Critical, &format!("Not sent: {e}"));
        }
        let e = self.hive.engine();
        let Some(account) = &e.account else { return };
        let config = telegram::send_document(account, &path.to_string_lossy(), "Honeypot report");
        let job = cx.spawn_with_input(&[&e.env.curl, "--config", "-"], config.as_bytes());
        self.sending = Some((job, String::new()));
        cx.busy("Sending the report");
    }

    pub fn job(&mut self, job: Job, e: JobEvent, cx: &mut Cx) {
        let Some((_, out)) = self.sending.as_mut().filter(|(j, _)| *j == job) else {
            return;
        };
        match e {
            JobEvent::Line(l) => {
                out.push_str(&l);
                out.push('\n');
            }
            JobEvent::Done(_) => {
                cx.idle();
                let reply = Reply::read(out);
                self.sending = None;
                let _ = std::fs::remove_file(self.copy());
                match reply {
                    Reply::Ok(_) => cx.toast_tone(Tone::Ok, "Sent"),
                    Reply::Offline => cx.toast_tone(Tone::Critical, "Telegram is out of reach"),
                    _ => cx.toast_tone(Tone::Critical, "Telegram refused it"),
                }
            }
            _ => {}
        }
    }

    /// The page closes: a copy with passwords must not stay behind.
    pub fn stop(&mut self) {
        if self.sending.take().is_some() {
            let _ = std::fs::remove_file(self.copy());
        }
    }
}
