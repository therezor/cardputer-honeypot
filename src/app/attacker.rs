//! One device: everything it did, each event in full, and who it is.

use super::{Shared, Wish, fields};
use crate::book::Person;
use crate::event::{Event, Weight};
use crate::{when, words};
use gh0st_app::prelude::*;
use std::cell::{Cell, RefCell};

const TRUST: u32 = 1;
const NAME: u32 = 2;
const INFO: u32 = 3;
const DELETE: u32 = 4;

const ASK_NAME: u32 = 1;
const ASK_DELETE: u32 = 2;

/// Events the page lists.
const SHOWN_MAX: usize = 500;

pub struct Attacker {
    hive: Shared,
    key: String,
    title: String,
    list: List,
    /// Newest first, as of the person's last event.
    events: RefCell<Vec<Event>>,
    read_at: Cell<u64>,
}

impl Attacker {
    pub fn new(hive: Shared, key: String) -> Attacker {
        let title = hive.engine().book.get(&key).map(Person::title);
        Attacker {
            hive,
            key,
            title: title.unwrap_or_default(),
            list: List::stopping(),
            events: RefCell::default(),
            read_at: Cell::new(0),
        }
    }

    fn person(&self) -> Option<Person> {
        self.hive.engine().book.get(&self.key).cloned()
    }
}

impl Page for Attacker {
    fn title(&self) -> &str {
        &self.title
    }

    fn icon(&self) -> &str {
        self.hive
            .engine()
            .book
            .get(&self.key)
            .map_or("eye", super::log::face)
    }

    fn commands(&self, c: &mut Commands) {
        c.add(
            Command::action(NAME, "Name")
                .chip(6, "pencil", "Name")
                .opens(),
        );
        c.add(
            Command::action(INFO, "Info")
                .chip(7, "info", "Info")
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
                cx.toast(if p.trusted { "Alerts on" } else { "Alerts off" });
            }
            NAME => cx.ask(
                ASK_NAME,
                Dialog::text("Name", "Living-room camera")
                    .value(p.name.as_deref().unwrap_or_default())
                    .yes("save"),
            ),
            INFO => cx.push(Fields {
                title: "Info",
                icon: "info",
                all: words::facts(&p, when::day),
                scroll: Scroll::new(),
            }),
            DELETE => cx.ask(
                ASK_DELETE,
                Dialog::confirm("Delete this device?", "")
                    .danger()
                    .hold()
                    .yes("delete"),
            ),
            _ => {}
        }
    }

    fn answer(&mut self, id: u32, a: Answer, cx: &mut Cx) {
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

    fn key(&mut self, key: Key, cx: &mut Cx) {
        if let Some(Action::Open(i)) = self.list.key(key)
            && let Some(e) = self.events.borrow().get(i)
        {
            let mut all = vec![("Time", when::full(e.at))];
            all.extend(words::details(e));
            cx.push(Fields {
                title: words::kind(e),
                icon: words::event(e).0,
                all,
                scroll: Scroll::new(),
            });
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let engine = self.hive.engine();
        let Some(p) = engine.book.get(&self.key) else {
            return ui.message("eye", "Deleted");
        };
        // New events come in at the top, never under the user's hand.
        if self.read_at.get() == 0 || (p.last != self.read_at.get() && self.list.selected() == 0) {
            let mut all = engine.book.timeline(&self.key, SHOWN_MAX);
            all.reverse();
            self.events.replace(all);
            self.read_at.set(p.last);
        }
        let events = self.events.borrow();
        if events.is_empty() {
            return ui.message("list", "No events");
        }
        let now = engine.now().wall;
        let text: Vec<_> = events
            .iter()
            .map(|e| (words::event(e), when::short(e.at, now)))
            .collect();
        let rows: Vec<Row> = events
            .iter()
            .zip(&text)
            .map(|(e, ((icon, line), time))| {
                let row = Row::info(line, time).icon(icon);
                match e.what.weight() {
                    Weight::Alarm => row,
                    Weight::Look => row.dim(),
                }
            })
            .collect();
        ui.list(&self.list, &rows);
    }
}

/// Facts in two columns, about an event or a device.
struct Fields {
    title: &'static str,
    icon: &'static str,
    all: Vec<(&'static str, String)>,
    scroll: Scroll,
}

impl Page for Fields {
    fn title(&self) -> &str {
        self.title
    }

    fn icon(&self) -> &str {
        self.icon
    }

    fn key(&mut self, key: Key, _: &mut Cx) {
        self.scroll.key(key);
    }

    fn draw(&self, ui: &mut Ui) {
        fields(ui, &self.scroll, &self.all);
    }
}
