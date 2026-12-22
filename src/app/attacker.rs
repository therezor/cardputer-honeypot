//! One device: what it did in plain words, then every event.

use super::export::Export;
use super::home::face;
use super::{Shared, Wish};
use crate::book::Person;
use crate::event::{Event, What};
use crate::{when, words};
use gh0st_app::Pick;
use gh0st_app::prelude::*;
use std::path::PathBuf;

const TRUST: u32 = 1;
const NAME: u32 = 2;
const LOG: u32 = 3;
const SAVE: u32 = 4;
const SEND: u32 = 5;
const DELETE: u32 = 6;

const ASK_NAME: u32 = 1;
const ASK_DELETE: u32 = 2;

pub struct Attacker {
    hive: Shared,
    key: String,
    title: String,
    scroll: Scroll,
    export: Export,
}

impl Attacker {
    pub fn new(hive: Shared, key: String) -> Attacker {
        let title = hive
            .engine()
            .book
            .get(&key)
            .map(Person::title)
            .unwrap_or_default();
        Attacker {
            export: Export::new(hive.clone(), Some(key.clone())),
            hive,
            key,
            title,
            scroll: Scroll::new(),
        }
    }

    fn person(&self) -> Option<Person> {
        self.hive.engine().book.get(&self.key).cloned()
    }
}

/// What the summary says, for a person the book still has.
fn story(p: &Person) -> String {
    // The first is the page's headline.
    let mut s: String = words::deeds(p)
        .iter()
        .skip(1)
        .map(|d| format!("{d}. "))
        .collect();
    if !s.is_empty() {
        s.push('\n');
    }
    s.push_str(words::advice(p));
    s.push('\n');
    let mut fact = |k: &str, v: &str| {
        if !v.is_empty() {
            s.push_str(&format!("\n{k}: {v}"));
        }
    };
    let opt = |v: &Option<String>| v.clone().unwrap_or_default();
    fact("Decoys", &words::all_services(&p.ports));
    fact("Address", &p.ip);
    fact("Network name", &opt(&p.net_name));
    fact("Maker", &opt(&p.maker));
    fact("Hardware", &opt(&p.mac));
    fact("Looks like", &opt(&p.system));
    fact("First seen", &when::day(p.first));
    fact("Last seen", &when::day(p.last));
    s
}

impl Page for Attacker {
    fn title(&self) -> &str {
        &self.title
    }

    fn icon(&self) -> &str {
        self.hive.engine().book.get(&self.key).map_or("eye", face)
    }

    fn commands(&self, c: &mut Commands) {
        let trusted = self.person().is_some_and(|p| p.trusted);
        let bot = self.hive.engine().account.is_some();
        c.add(Command::toggle(TRUST, "Trust this device", trusted).keys("t"));
        c.add(
            Command::action(NAME, "Give it a name")
                .keys("n")
                .chip(6, "pencil", "Name")
                .opens(),
        );
        c.add(
            Command::action(LOG, "Everything it did")
                .keys("Enter")
                .chip(7, "list", "Log")
                .opens(),
        );
        c.group("Report");
        c.add(Command::action(SAVE, "Save as a file").keys("e").opens());
        c.add(
            Command::action(SEND, "Send to Telegram")
                .keys("m")
                .enabled(bot)
                .opens(),
        );
        c.add(Command::action(DELETE, "Delete").keys("Del").opens());
    }

    fn bars(&self) -> Bars {
        let trusted = self.person().is_some_and(|p| p.trusted);
        Bars::top().chip(5, Chip::new("check", "Trust").on(trusted).runs(TRUST))
    }

    fn command(&mut self, id: u32, _: Step, cx: &mut Cx) {
        let Some(p) = self.person() else { return };
        match id {
            TRUST => {
                self.hive.wish(Wish::Trust(self.key.clone(), !p.trusted));
                let text = if p.trusted {
                    "Alerts are back"
                } else {
                    "No more alerts about it"
                };
                cx.toast(text);
            }
            NAME => cx.ask(
                ASK_NAME,
                Dialog::text("Name this device", "Living-room camera")
                    .value(p.name.as_deref().unwrap_or_default())
                    .yes("save"),
            ),
            LOG => cx.push(Log::new(self.hive.clone(), self.key.clone())),
            SAVE => self.export.save(cx),
            SEND => self.export.send(cx),
            DELETE => cx.ask(
                ASK_DELETE,
                Dialog::confirm("Delete this device?", "Its log goes too.")
                    .danger()
                    .hold()
                    .yes("delete"),
            ),
            _ => {}
        }
    }

    fn answer(&mut self, id: u32, a: Answer, cx: &mut Cx) {
        if self.export.answer(id, &a, cx) {
            return;
        }
        let Answer::Yes(text) = a else { return };
        match id {
            ASK_NAME => {
                self.hive.wish(Wish::Name(self.key.clone(), text.clone()));
                if !text.trim().is_empty() {
                    self.title = crate::bytes::clean(text.trim().as_bytes());
                }
            }
            ASK_DELETE => {
                self.hive.wish(Wish::Delete(self.key.clone()));
                cx.back();
            }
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

    fn key(&mut self, key: Key, _: &mut Cx) {
        self.scroll.key(key);
    }

    fn draw(&self, ui: &mut Ui) {
        let Some(p) = self.person() else {
            return ui.message("eye", "Deleted");
        };
        let tag = match &p {
            p if p.trusted => ("Trusted", Tone::Ok),
            p if p.outside => ("Internet", Tone::Critical),
            p if p.suspicious() => ("Suspicious", Tone::Critical),
            _ => ("Just a look", Tone::Info),
        };
        let deeds = words::deeds(&p);
        ui.header(&Header::new(&deeds[0]).tag(tag.0, tag.1));
        ui.scroll_text(&self.scroll, &story(&p));
    }
}

/// Events the log page lists.
const SHOWN_MAX: usize = 500;

struct Log {
    hive: Shared,
    key: String,
    events: Vec<Event>,
    /// How many the person had when `events` was read.
    read_at: u64,
    list: List,
}

impl Log {
    fn new(hive: Shared, key: String) -> Log {
        let mut l = Log {
            hive,
            key,
            events: Vec::new(),
            read_at: 0,
            list: List::stopping(),
        };
        l.read();
        l
    }

    fn read(&mut self) {
        let e = self.hive.engine();
        self.events = e.book.timeline(&self.key, SHOWN_MAX);
        self.events.reverse();
        self.read_at = e.book.get(&self.key).map_or(0, |p| p.last);
    }
}

impl Page for Log {
    fn title(&self) -> &str {
        "Log"
    }

    fn icon(&self) -> &str {
        "list"
    }

    fn key(&mut self, key: Key, cx: &mut Cx) {
        if key == Key::Char('r') {
            self.read();
            return self.list.select(0);
        }
        if let Some(Action::Open(i)) = self.list.key(key)
            && let Some(e) = self.events.get(i)
        {
            cx.push(Detail::new(e));
        }
    }

    fn draw(&self, ui: &mut Ui) {
        if self.events.is_empty() {
            return ui.message("list", "Nothing kept");
        }
        let text: Vec<_> = self
            .events
            .iter()
            .map(|e| {
                let (icon, line) = words::event(e);
                let on = words::services(&[e.port]);
                let note = if e.port == 0 {
                    when::day(e.at)
                } else {
                    format!("{on}, {}", when::day(e.at))
                };
                (icon, line, note)
            })
            .collect();
        let rows: Vec<Row> = self
            .events
            .iter()
            .zip(&text)
            .map(|(e, (icon, line, note))| {
                let row = Row::text(line).note(note).icon(icon);
                match e.what.weight() {
                    crate::event::Weight::Alarm => row,
                    crate::event::Weight::Look => row.dim(),
                }
            })
            .collect();
        ui.list(&self.list, &rows);
    }
}

/// One event in full.
struct Detail {
    text: String,
    scroll: Scroll,
}

impl Detail {
    fn new(e: &Event) -> Detail {
        let on = if e.port == 0 {
            String::new()
        } else {
            format!("{} (port {})\n", words::services(&[e.port]), e.port)
        };
        let body = match &e.what {
            What::Raw { data } => raw(data),
            What::Scan { ports, .. } => {
                let all: Vec<String> = ports.iter().map(u16::to_string).collect();
                format!("{}\n\n{}", words::event(e).1, all.join(", "))
            }
            What::Login {
                scrambled: Some(s), ..
            } => format!("{}\n\n{s}", words::event(e).1),
            _ => words::event(e).1,
        };
        Detail {
            text: format!("{}\n{on}\n{body}", when::full(e.at)),
            scroll: Scroll::new(),
        }
    }
}

/// Bytes as text where they are text, `·` where they aren't.
fn raw(data: &str) -> String {
    data.chars()
        .take(8000)
        .map(|c| match c {
            '\n' => '\n',
            ' '..='~' => c,
            _ => '·',
        })
        .collect()
}

impl Page for Detail {
    fn title(&self) -> &str {
        "Event"
    }

    fn icon(&self) -> &str {
        "file-text"
    }

    fn key(&mut self, key: Key, _: &mut Cx) {
        self.scroll.key(key);
    }

    fn draw(&self, ui: &mut Ui) {
        ui.scroll_text(&self.scroll, &self.text);
    }
}
