//! One device: everything it did, each event in full, and who it is.

use super::{Shared, Wish, fields};
use crate::book::Person;
use crate::event::{Event, Weight};
use crate::{when, words};
use gh0st_app::gfx::widgets::Visual;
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
    read_revision: Cell<Option<u32>>,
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
            read_revision: Cell::new(None),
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

    fn context(&self) -> Option<&str> {
        Some("Log")
    }

    fn icon(&self) -> &str {
        self.hive
            .engine()
            .book
            .get(&self.key)
            .map_or("eye", super::log::face)
    }

    fn commands(&self, c: &mut Commands) {
        let trusted = self.person().is_some_and(|p| p.trusted);
        c.add(Command::toggle(TRUST, "Trust", trusted).chip(5, "check", "Trust"));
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

    fn command(&mut self, id: u32, _: Step, cx: &mut Cx) {
        let Some(p) = self.person() else { return };
        match id {
            TRUST => {
                self.hive.wish(Wish::Trust(self.key.clone(), !p.trusted));
                cx.toast(if p.trusted {
                    "Not trusted: alerts are on"
                } else {
                    "Trusted: no more alerts"
                });
            }
            NAME => cx.ask(
                ASK_NAME,
                Dialog::text("Name this device", "Living-room camera")
                    .value(p.name.as_deref().unwrap_or_default())
                    .yes("save"),
            ),
            INFO => {
                let tag = if p.trusted {
                    Some(("Trusted", Tone::Ok))
                } else {
                    p.suspicious().then_some(("Suspect", Tone::Critical))
                };
                let mut all = words::facts(&p, when::day);
                all.retain(|(k, _)| *k != "IP address");
                cx.push(Fields {
                    title: "Info",
                    from: self.title.clone(),
                    icon: super::log::face(&p),
                    head: p.title(),
                    meta: p.ip.clone(),
                    tone: tag.map(|(_, tone)| tone),
                    tag,
                    all,
                    scroll: Scroll::new(),
                })
            }
            DELETE => cx.ask(
                ASK_DELETE,
                Dialog::confirm("Delete from the log?", &self.title)
                    .danger()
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
            let (icon, head) = words::event(e);
            let alarm = e.what.weight() == Weight::Alarm;
            cx.push(Fields {
                title: words::kind(e),
                from: self.title.clone(),
                icon,
                head,
                meta: when::full(e.at),
                tone: alarm.then_some(Tone::Critical),
                tag: None,
                all: words::details(e),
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
        if self.read_revision.get().is_none()
            || (self.read_revision.get() != Some(p.log_revision) && self.list.selected() == 0)
        {
            let mut all = engine.book.timeline(&self.key, SHOWN_MAX);
            all.reverse();
            self.events.replace(all);
            self.read_revision.set(Some(p.log_revision));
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
                let row = Row::link(line).value(time).icon(icon);
                match e.what.weight() {
                    Weight::Alarm => row.danger(),
                    Weight::Look => row.dim(),
                }
            })
            .collect();
        ui.list(&self.list, &rows);
    }
}

/// An event or a device: what it is on top, then the facts in two columns.
struct Fields {
    title: &'static str,
    /// The device's page, one step back.
    from: String,
    icon: &'static str,
    head: String,
    meta: String,
    /// The badge's colour. None is a quiet one.
    tone: Option<Tone>,
    tag: Option<(&'static str, Tone)>,
    all: Vec<(&'static str, String)>,
    scroll: Scroll,
}

impl Page for Fields {
    fn title(&self) -> &str {
        self.title
    }

    fn context(&self) -> Option<&str> {
        Some(&self.from)
    }

    fn icon(&self) -> &str {
        self.icon
    }

    fn key(&mut self, key: Key, _: &mut Cx) {
        self.scroll.key(key);
    }

    fn draw(&self, ui: &mut Ui) {
        let t = *ui.theme();
        let tint = self.tone.map_or(t.c.muted, |tone| t.c.tone(tone));
        let icon = self.icon;
        let mut head = Header::new(&self.head)
            .picture(Visual::Badge { icon, tint })
            .meta(&self.meta);
        if let Some((word, tone)) = self.tag {
            head = head.tag(word, tone);
        }
        ui.header(&head);
        ui.space(t.m.block_gap);
        fields(ui, &self.scroll, &self.all);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::book::{Book, Who, tests::Scratch};
    use crate::engine::Env;
    use crate::event::What;
    use gh0st_app::testing::Driver;

    const AT: u64 = 1_766_400_000;

    fn page(dir: &Scratch) -> (Shared, String) {
        let hive = Shared::new(Env::default()).unwrap();
        let mut e = hive.engine_mut();
        e.book = Book::open(&dir.0);
        let (key, _) = e
            .book
            .meet(
                &Who {
                    ip: Some("192.0.2.10".parse().unwrap()),
                    mac: None,
                    outside: false,
                },
                AT,
            )
            .unwrap();
        drop(e);
        (hive, key)
    }

    fn record(hive: &Shared, key: &str, at: u64, what: What) {
        hive.engine_mut().book.record(
            key,
            &Event {
                at,
                port: 80,
                from: String::new(),
                what,
            },
        );
    }

    #[test]
    fn same_second_news_appears_at_the_top() {
        let dir = Scratch::new("same-second-page");
        let (hive, key) = page(&dir);
        record(&hive, &key, AT, What::Visit);
        let mut d = Driver::new(Attacker::new(hive.clone(), key.clone()));
        d.frame();
        record(
            &hive,
            &key,
            AT,
            What::Client {
                name: "Example".into(),
            },
        );
        assert_eq!(hive.engine().book.get(&key).unwrap().last, AT);
        assert_eq!(hive.engine().book.timeline(&key, 10).len(), 2);
        d.frame();
        d.keys("enter");
        assert_eq!(d.title(), "Program");
    }

    #[test]
    fn news_waits_until_the_reader_returns_to_the_top() {
        let dir = Scratch::new("reading-page");
        let (hive, key) = page(&dir);
        record(&hive, &key, AT, What::Visit);
        record(
            &hive,
            &key,
            AT,
            What::Client {
                name: "Example".into(),
            },
        );
        let mut d = Driver::new(Attacker::new(hive.clone(), key.clone()));
        d.frame();
        d.keys("down");
        d.frame();
        record(&hive, &key, AT, What::request("GET /".into()));
        d.frame();
        d.keys("enter");
        assert_eq!(d.title(), "Connection");
        d.keys("esc\nhome");
        d.frame();
        d.keys("enter");
        assert_eq!(d.title(), "Request");
    }

    #[test]
    fn news_appears_even_if_wall_clock_moves_back() {
        let dir = Scratch::new("clock-back-page");
        let (hive, key) = page(&dir);
        record(&hive, &key, AT, What::Visit);
        let mut d = Driver::new(Attacker::new(hive.clone(), key.clone()));
        d.frame();
        record(
            &hive,
            &key,
            AT - 1,
            What::Client {
                name: "Example".into(),
            },
        );
        assert_eq!(hive.engine().book.get(&key).unwrap().last, AT);
        d.frame();
        d.keys("enter");
        assert_eq!(d.title(), "Program");
    }
}
