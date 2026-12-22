//! The whole log as a file, or to Telegram.

use super::Shared;
use crate::telegram::{self, Reply};
use crate::{when, words};
use gh0st_app::prelude::*;
use gh0st_app::{Pick, PickSpec};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

/// The most events a report holds of one device.
const EVENTS_MAX: usize = 20_000;

/// The dialog's id, clear of the page's own.
const ASK_SEND: u32 = 100;

pub struct Export {
    hive: Shared,
    saving: Option<Pick>,
    sending: Option<(Job, String)>,
}

impl Export {
    pub fn new(hive: Shared) -> Export {
        Export {
            hive,
            saving: None,
            sending: None,
        }
    }

    pub fn save(&mut self, cx: &mut Cx) {
        let spec = PickSpec::save("honeypot-log.txt");
        self.saving = Some(cx.pick(spec.filter("Text", &["text/plain"])));
    }

    pub fn send(&self, cx: &mut Cx) {
        let d = Dialog::confirm(
            "Send the log to Telegram?",
            "It holds every password that was tried.",
        );
        cx.ask(ASK_SEND, d.yes("send"));
    }

    /// True when the answer was to its dialog.
    pub fn answer(&mut self, id: u32, a: &Answer, cx: &mut Cx) -> bool {
        if id == ASK_SEND && matches!(a, Answer::Yes(_)) && self.sending.is_none() {
            self.upload(cx);
        }
        id == ASK_SEND
    }

    fn write(&self, path: &Path) -> std::io::Result<()> {
        let e = self.hive.engine();
        let mut out = BufWriter::new(std::fs::File::create(path)?);
        for p in e.book.by_interest() {
            let events = e.book.timeline(&p.key, EVENTS_MAX);
            writeln!(out, "{}", words::report(p, &events, when::full))?;
        }
        out.flush()
    }

    fn copy(&self) -> PathBuf {
        self.hive.engine().dir().join("report.txt")
    }

    fn upload(&mut self, cx: &mut Cx) {
        let path = self.copy();
        if let Err(e) = self.write(&path) {
            return cx.toast_tone(Tone::Critical, &format!("Not sent: {e}"));
        }
        let e = self.hive.engine();
        let Some(account) = &e.account else { return };
        let config = telegram::send_document(account, &path.to_string_lossy(), "Honeypot log");
        let job = cx.spawn_with_input(&[&e.env.curl, "--config", "-"], config.as_bytes());
        self.sending = Some((job, String::new()));
        cx.busy("Sending the log");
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
            Ok(()) => cx.toast_tone(Tone::Ok, "Log saved"),
            Err(e) => cx.toast_tone(Tone::Critical, &format!("Not saved: {e}")),
        }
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
                    Reply::Ok(_) => cx.toast_tone(Tone::Ok, "Log sent"),
                    Reply::Offline => cx.toast_tone(Tone::Critical, "Telegram is out of reach"),
                    _ => cx.toast_tone(Tone::Critical, "Telegram refused the file"),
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
