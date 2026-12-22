//! What to pose as: a disguise, its bait name, and for Custom its decoys.

use super::{Shared, Wish};
use crate::bait::{NAME_MAX, name_ok};
use crate::decoy::Kind;
use crate::setup::{Disguise, Setup};
use gh0st_app::prelude::*;

pub struct Disguises {
    hive: Shared,
    list: List,
    /// First run: Enter picks and goes on, and this is the step's label.
    step: Option<String>,
}

impl Disguises {
    pub fn new(hive: Shared) -> Disguises {
        Disguises {
            hive,
            list: List::new(),
            step: None,
        }
    }

    pub fn step(hive: Shared, label: &str) -> Disguises {
        Disguises {
            step: Some(label.into()),
            ..Disguises::new(hive)
        }
    }

    fn setup(&self) -> Setup {
        self.hive.engine().setup.clone()
    }
}

impl Page for Disguises {
    fn title(&self) -> &str {
        "Disguise"
    }

    fn icon(&self) -> &str {
        "eye-off"
    }

    fn context(&self) -> Option<&str> {
        self.step.as_deref()
    }

    fn about(&self) -> &str {
        "Pick what an intruder will take this device for. Fewer decoys look more real. The bait name shows on the network and at each decoy."
    }

    fn start(&mut self, _: &mut Cx) {
        let now = self.setup().disguise;
        self.list.set_len(Disguise::ALL.len() + 1);
        self.list.select(
            Disguise::ALL
                .iter()
                .position(|d| *d == now)
                .map_or(0, |i| i + 1),
        );
    }

    fn key(&mut self, key: Key, cx: &mut Cx) {
        let Some(Action::Open(i)) = self.list.key(key) else {
            return;
        };
        if i == 0 {
            return cx.push(Names::new(self.hive.clone()));
        }
        let Some(&d) = Disguise::ALL.get(i - 1) else {
            return;
        };
        let mut s = self.setup();
        s.wear(d);
        self.hive.wish(Wish::Setup(s));
        if d == Disguise::Custom {
            cx.push(Decoys::new(self.hive.clone()));
        } else if self.step.is_some() {
            cx.done();
        } else {
            cx.back();
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let s = self.setup();
        let mut rows = vec![
            Row::link("Bait name")
                .value(&s.name)
                .icon("tag")
                .note("Seen on the network"),
        ];
        rows.extend(Disguise::ALL.iter().map(|d| {
            Row::pick(d.name(), *d == s.disguise)
                .icon(d.icon())
                .note(d.about())
        }));
        ui.list(&self.list, &rows);
    }
}

const TYPED: u32 = 1;

/// Names that fit the disguise, or one of the user's own.
struct Names {
    hive: Shared,
    list: List,
}

impl Names {
    fn new(hive: Shared) -> Names {
        Names {
            hive,
            list: List::new(),
        }
    }

    fn take(&self, name: String, cx: &mut Cx) {
        let mut s = self.hive.engine().setup.clone();
        s.name = name;
        self.hive.wish(Wish::Setup(s));
        cx.back();
    }

    fn ask(cx: &mut Cx, value: &str, error: Option<&str>) {
        let d = Dialog::text("Bait name", "NAS-BACKUP")
            .value(value)
            .yes("use");
        cx.ask(
            TYPED,
            match error {
                Some(e) => d.error(e),
                None => d.line("15 letters, digits, hyphens"),
            },
        );
    }
}

impl Page for Names {
    fn title(&self) -> &str {
        "Bait name"
    }

    fn icon(&self) -> &str {
        "tag"
    }

    fn key(&mut self, key: Key, cx: &mut Cx) {
        let Some(Action::Open(i)) = self.list.key(key) else {
            return;
        };
        let (names, now) = {
            let e = self.hive.engine();
            (e.setup.disguise.names(), e.setup.name.clone())
        };
        match names.get(i) {
            Some(n) => self.take(n.to_string(), cx),
            None => Names::ask(cx, &now, None),
        }
    }

    fn answer(&mut self, _: u32, a: Answer, cx: &mut Cx) {
        let Answer::Yes(text) = a else { return };
        let name = text.trim().to_uppercase();
        if name_ok(&name) {
            self.take(name, cx);
        } else {
            let why = if name.len() > NAME_MAX {
                "Too long: 15 at most"
            } else {
                "Only letters, digits and hyphens"
            };
            Names::ask(cx, &text, Some(why));
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let e = self.hive.engine();
        let names = e.setup.disguise.names();
        let mut rows: Vec<Row> = names
            .iter()
            .map(|n| Row::pick(n, *n == e.setup.name))
            .collect();
        let own = !names.contains(&e.setup.name.as_str());
        rows.push(if own {
            Row::link("Type your own").value(&e.setup.name)
        } else {
            Row::link("Type your own")
        });
        ui.list(&self.list, &rows);
    }
}

/// Custom's switches, one a decoy.
struct Decoys {
    hive: Shared,
    list: List,
    on: Vec<Kind>,
}

impl Decoys {
    fn new(hive: Shared) -> Decoys {
        let on = hive.engine().setup.custom.clone();
        Decoys {
            hive,
            list: List::stopping(),
            on,
        }
    }
}

impl Page for Decoys {
    fn title(&self) -> &str {
        "Decoys"
    }

    fn icon(&self) -> &str {
        "sliders-horizontal"
    }

    fn key(&mut self, key: Key, _: &mut Cx) {
        if let Some(Action::Open(i) | Action::Change(i, _)) = self.list.key(key)
            && let Some(k) = Kind::ALL.get(i)
        {
            if self.on.contains(k) {
                self.on.retain(|o| o != k);
            } else {
                self.on.push(*k);
                self.on.sort();
            }
        }
    }

    // One restart for all the changes, not one a switch.
    fn stop(&mut self, _: &mut Cx) {
        let mut s = self.hive.engine().setup.clone();
        s.disguise = Disguise::Custom;
        s.custom = self.on.clone();
        self.hive.wish(Wish::Setup(s));
    }

    fn draw(&self, ui: &mut Ui) {
        let rows: Vec<Row> = Kind::ALL
            .iter()
            .map(|k| Row::toggle(k.name(), self.on.contains(k)))
            .collect();
        ui.list(&self.list, &rows);
    }
}
