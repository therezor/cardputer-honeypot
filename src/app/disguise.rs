//! The services to fake: a ready set, or for Custom one switch each.

use super::{Shared, Wish};
use crate::decoy::Kind;
use crate::setup::{Disguise, Setup};
use gh0st_app::prelude::*;

pub struct Disguises {
    hive: Shared,
    list: List,
}

impl Disguises {
    pub fn new(hive: Shared) -> Disguises {
        Disguises {
            hive,
            list: List::new(),
        }
    }

    fn setup(&self) -> Setup {
        self.hive.engine().setup.clone()
    }
}

impl Page for Disguises {
    fn title(&self) -> &str {
        "Fake services"
    }

    fn context(&self) -> Option<&str> {
        Some("Settings")
    }

    fn icon(&self) -> &str {
        "eye-off"
    }

    fn about(&self) -> &str {
        "What this device pretends to run. A few that belong together look more real than all. Custom picks them one by one. SSH has its own switch in Settings: Fake SSH."
    }

    fn start(&mut self, _: &mut Cx) {
        let now = self.setup().disguise;
        self.list.set_len(Disguise::ALL.len());
        let at = Disguise::ALL.iter().position(|d| *d == now);
        self.list.select(at.unwrap_or(0));
    }

    fn key(&mut self, key: Key, cx: &mut Cx) {
        let Some(Action::Open(i)) = self.list.key(key) else {
            return;
        };
        let Some(&d) = Disguise::ALL.get(i) else {
            return;
        };
        let mut s = self.setup();
        s.wear(d);
        self.hive.wish(Wish::Setup(s));
        if d == Disguise::Custom {
            cx.push(Decoys::new(self.hive.clone()));
        } else {
            cx.back();
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let s = self.setup();
        let rows: Vec<Row> = Disguise::ALL
            .iter()
            .map(|d| Row::pick(d.name(), *d == s.disguise).icon(d.icon()))
            .collect();
        ui.list(&self.list, &rows);
    }
}

/// Custom's switches, one a decoy. SSH isn't here: Fake SSH in Settings is
/// its one switch.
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

fn choices() -> impl Iterator<Item = Kind> {
    Kind::ALL.into_iter().filter(|k| *k != Kind::Ssh)
}

impl Page for Decoys {
    fn title(&self) -> &str {
        "Custom"
    }

    fn context(&self) -> Option<&str> {
        Some("Fake services")
    }

    fn icon(&self) -> &str {
        "sliders-horizontal"
    }

    fn key(&mut self, key: Key, _: &mut Cx) {
        if let Some(Action::Open(i) | Action::Change(i, _)) = self.list.key(key)
            && let Some(k) = choices().nth(i)
        {
            if self.on.contains(&k) {
                self.on.retain(|o| *o != k);
            } else {
                self.on.push(k);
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
        let rows: Vec<Row> = choices()
            .map(|k| Row::toggle(k.name(), self.on.contains(&k)))
            .collect();
        ui.list(&self.list, &rows);
    }
}
