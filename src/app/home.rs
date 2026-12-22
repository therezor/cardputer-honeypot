//! The first page: a dashboard, and the owner of all the engine runs.

use super::log::Log;
use super::settings::Settings;
use super::{Shared, Wish};
use crate::book::SLOTS;
use crate::engine::State;
use crate::telegram::{Account, SECRET, SECRET_LABEL};
use crate::words;
use gh0st_app::gfx::{Color, Rect, Theme, color, icon};
use gh0st_app::prelude::*;
use gh0st_app::secret::{Keyring, Lookup};

const POWER: u32 = 1;
const LOG: u32 = 2;
const SETTINGS: u32 = 3;

/// It was on when the app closed, so it starts with it.
const ON: &str = "honeypot.on";

pub struct Home {
    hive: Shared,
    keyring: Option<Keyring>,
    keyring_watch: Option<Watch>,
    prompt: Option<String>,
    bell: Option<Watch>,
}

impl Home {
    pub fn new(hive: Shared) -> Home {
        Home {
            hive,
            keyring: None,
            keyring_watch: None,
            prompt: None,
            bell: None,
        }
    }

    fn power(&mut self, cx: &mut Cx) {
        let mut e = self.hive.engine_mut();
        let on = e.state == State::Off;
        if on {
            e.start(cx)
        } else {
            e.stop(cx)
        }
        cx.settings().set_bool(ON, on);
    }

    fn read_config(&mut self, cx: &mut Cx) {
        let sleeps = cx.settings().get_int("gh0st.dark.wifi_off").is_some();
        self.hive.0.wifi_sleeps.set(sleeps);
    }

    // The keyring holds the Telegram account.

    fn read_account(&mut self, cx: &mut Cx) {
        let kr = self.keyring.get_or_insert_with(Keyring::connect);
        let account = match kr.lookup(SECRET) {
            Lookup::Found(s) => s.as_str().and_then(Account::from_secret),
            Lookup::Locked(items) => {
                self.prompt = kr.unlock(&items).ok().flatten();
                if self.keyring_watch.is_none() {
                    self.keyring_watch = kr.fd().map(|fd| cx.watch(fd));
                }
                return;
            }
            _ => return,
        };
        self.hive.engine_mut().connect(account, cx);
    }

    fn keyring_ready(&mut self, cx: &mut Cx) {
        let Some(kr) = &mut self.keyring else { return };
        let Some(path) = self.prompt.clone() else {
            kr.changed();
            return;
        };
        if let Some(dismissed) = kr.ended(&path) {
            self.prompt = None;
            if !dismissed {
                self.read_account(cx);
            }
            cx.redraw();
        }
    }

    fn keep_account(&mut self, account: Option<Account>, cx: &mut Cx) {
        let kr = self.keyring.get_or_insert_with(Keyring::connect);
        // Deleting asks the user; writing over it doesn't.
        let mut secret = account
            .as_ref()
            .map_or("off".into(), Account::to_secret)
            .into_bytes();
        if let Err(e) = kr.store(SECRET_LABEL, SECRET, &secret, true) {
            eprintln!("keyring: {e}");
            if account.is_some() {
                cx.toast_tone(Tone::Warning, "Kept until you close the app");
            }
        }
        gh0st_app::secret::wipe(&mut secret);
        self.hive.engine_mut().connect(account, cx);
    }

    fn grant(&mut self, w: Wish, cx: &mut Cx) {
        if let Wish::Account(a) = w {
            return self.keep_account(a, cx);
        }
        let mut e = self.hive.engine_mut();
        match w {
            Wish::Setup(s) => {
                if s != e.setup {
                    s.save(cx);
                    e.setup = s;
                    e.restart(cx);
                }
            }
            Wish::TestAlert => e.test_alert(cx),
            Wish::Trust(key, on) => e.trust(&key, on, cx),
            Wish::Name(key, name) => e.rename(&key, &name),
            Wish::Delete(key) => e.delete(&key, cx),
            Wish::Clear => {
                let all: Vec<String> = e.book.people().iter().map(|p| p.key.clone()).collect();
                for key in all {
                    e.delete(&key, cx);
                }
                e.book.clear();
            }
            Wish::Packets(all) => all.iter().for_each(|p| e.packet(cx, None, p)),
            Wish::Account(_) => {}
        }
        e.arm(cx);
        cx.redraw();
    }
}

impl Page for Home {
    fn title(&self) -> &str {
        "Honeypot"
    }

    fn icon(&self) -> &str {
        "shield"
    }

    fn about(&self) -> &str {
        "Honeypot poses as weak devices on your network. Nobody at home has a reason to log in to them, so whoever does is worth a look. It keeps watching behind other apps and in the dark. Closing it stops it."
    }

    fn status(&self) -> Option<(&str, Tone)> {
        match self.hive.engine().state {
            State::Off => None,
            State::Starting => Some(("Starting", Tone::Info)),
            State::On => Some(("Watching", Tone::Ok)),
        }
    }

    fn start(&mut self, cx: &mut Cx) {
        self.hive.engine_mut().load(cx);
        self.bell = Some(cx.watch(self.hive.bell()));
        self.read_config(cx);
        self.read_account(cx);
        if cx.settings().get_bool(ON).unwrap_or(false) {
            self.hive.engine_mut().start(cx);
        }
    }

    fn stop(&mut self, _: &mut Cx) {
        self.hive.engine_mut().shut_down();
    }

    fn front(&mut self, front: bool, cx: &mut Cx) {
        if front {
            self.read_config(cx);
        }
    }

    fn network_changed(&mut self, cx: &mut Cx) {
        self.hive.engine_mut().network_changed(cx);
    }

    fn ready(&mut self, w: Watch, cx: &mut Cx) {
        if Some(w) == self.bell {
            for wish in self.hive.wishes() {
                self.grant(wish, cx);
            }
        } else if Some(w) == self.keyring_watch {
            self.keyring_ready(cx);
        } else {
            self.hive.engine_mut().ready(w, cx);
        }
    }

    fn timer(&mut self, t: Timer, cx: &mut Cx) {
        self.hive.engine_mut().timer(t, cx);
    }

    fn job(&mut self, j: Job, e: JobEvent, cx: &mut Cx) {
        self.hive.engine_mut().job(j, e, cx);
    }

    fn commands(&self, c: &mut Commands) {
        let off = self.hive.engine().state == State::Off;
        c.add(if off {
            Command::action(POWER, "Start watching")
                .keys("w")
                .chip(5, "play", "Start")
        } else {
            Command::action(POWER, "Stop watching")
                .keys("w")
                .chip(5, "square", "Stop")
        });
        c.add(
            Command::action(LOG, "Log of attacks")
                .keys("l")
                .chip(6, "list", "Log")
                .opens(),
        );
        c.add(
            Command::action(SETTINGS, "Settings")
                .keys("s")
                .chip(7, "settings", "Settings")
                .opens(),
        );
    }

    fn command(&mut self, id: u32, _: Step, cx: &mut Cx) {
        match id {
            POWER => self.power(cx),
            LOG => cx.push(Log::new(self.hive.clone())),
            SETTINGS => cx.push(Settings::new(self.hive.clone())),
            _ => {}
        }
    }

    /// Enter starts it. Once it watches, Enter shows what it saw.
    fn key(&mut self, key: Key, cx: &mut Cx) {
        if key == Key::Enter {
            let off = self.hive.engine().state == State::Off;
            self.command(if off { POWER } else { LOG }, Step::Run, cx);
        }
    }

    fn pointer(&mut self, e: &Pointer, cx: &mut Cx) -> bool {
        let hit = e.kind == PointerKind::Press && e.target == Some(Target::Raw(LOG));
        if hit {
            self.command(LOG, Step::Run, cx);
        }
        hit
    }

    fn draw(&self, ui: &mut Ui) {
        let e = self.hive.engine();
        let t = *ui.theme();
        let all = ui.rest();
        let (x, w) = (all.x + t.m.margin, all.w - 2 * t.m.margin);
        let gap = t.m.gap;
        let hero = Rect::new(x, all.y, w, t.m.head_h + t.m.note_h);
        self.hero(ui, hero);

        let tiles = Rect::new(x, hero.bottom() + gap, w, t.m.head_h + t.m.note_h + gap);
        let count = |f: fn(&crate::book::Person) -> u32| -> u32 {
            e.book.people().iter().map(f).fold(0, u32::saturating_add)
        };
        let suspects = e.suspicious() as u32;
        let numbers = [
            (count(|_| 1), "Devices", t.c.fg),
            (
                suspects,
                "Suspects",
                if suspects > 0 { t.c.critical } else { t.c.fg },
            ),
            (count(|p| p.did.logins), "Logins", t.c.fg),
            (
                count(|p| u32::from(p.did.scanned > 1 || p.did.swept > 0)),
                "Scans",
                t.c.fg,
            ),
        ];
        let each = (w - 3 * gap) / 4;
        for (i, (n, label, ink)) in (0..).zip(numbers) {
            let r = Rect::new(tiles.x + i * (each + gap), tiles.y, each, tiles.h);
            let ink = if n == 0 { t.c.muted } else { ink };
            tile(ui, &t, r, &words::short_count(n), label, ink);
        }
        ui.hit(tiles, Target::Raw(LOG));

        let left = all.bottom() - tiles.bottom() - gap;
        let graph = Rect::new(x, tiles.bottom() + gap, w, left.min(w / 6));
        activity(ui, &t, graph, &e.book.activity(e.now().wall));

        // A larger screen has room for who came last.
        let line = t.m.line_h;
        let fit = (all.bottom() - graph.bottom() - gap) / line - 2;
        let people = e.book.by_interest();
        if fit > 0 && !people.is_empty() {
            let rest = Rect::new(all.x, graph.bottom() + gap, all.w, (fit + 2) * line);
            ui.region(rest, |ui| {
                ui.section("Latest");
                for p in people.iter().take(fit as usize) {
                    let r = ui.take(line);
                    let base = r.y + (line + t.f.small.cap()) / 2;
                    let half = w / 2;
                    let c = ui.canvas();
                    t.f.small
                        .draw_elided(c, x, base, &p.title(), half - gap, t.c.fg);
                    let did = words::short(p);
                    t.f.small
                        .draw_elided(c, x + half, base, &did, half, t.c.muted);
                }
            });
        }
    }
}

impl Home {
    /// The state in one glance: a shield, what is so, and where.
    fn hero(&self, ui: &mut Ui, r: Rect) {
        let e = self.hive.engine();
        let t = *ui.theme();
        let suspects = e.suspicious() as u32;
        let warning = self.hive.warnings().into_iter().next();
        let place = match e.net.ip {
            Some(ip) => format!("{} on {ip}", e.setup.name),
            None => e.setup.name.clone(),
        };
        let (title, tone) = match (e.state, suspects) {
            (State::Off, _) => ("Not watching".to_string(), None),
            (State::Starting, _) => ("Starting".into(), Some(Tone::Info)),
            (State::On, 0) => {
                let blind = warning.is_some();
                let tone = if blind { Tone::Warning } else { Tone::Ok };
                ("All quiet".into(), Some(tone))
            }
            (State::On, n) => (
                words::count(n, "suspicious device", "suspicious devices"),
                Some(Tone::Critical),
            ),
        };
        let (line, ink) = match (e.state, warning) {
            (State::Off, _) => ("Press Enter to start".to_string(), t.c.accent),
            (State::On, Some(w)) => (w.title, t.c.warning),
            _ => (place, t.c.muted),
        };
        let ring = tone.map_or(t.c.muted, |tone| t.c.tone(tone));
        let c = ui.canvas();
        let size = r.h;
        c.round_rect(
            Rect::new(r.x, r.y, size, size),
            t.m.radius_large,
            color::mix(t.c.bg, ring, 48),
        );
        let at = (size - icon::IconSize::Medium as i32) / 2;
        icon::draw(
            c,
            "shield",
            icon::IconSize::Medium,
            r.x + at,
            r.y + at,
            ring,
        );
        let (tx, tw) = (r.x + size + t.m.pad, r.w - size - t.m.pad);
        let half = r.h / 2;
        let base = |y: i32, h: i32, cap: i32| y + (h + cap) / 2;
        t.f.title
            .draw_elided(c, tx, base(r.y, half, t.f.title.cap()), &title, tw, t.c.fg);
        t.f.small.draw_elided(
            c,
            tx,
            base(r.y + half, half, t.f.small.cap()),
            &line,
            tw,
            ink,
        );
    }
}

fn tile(ui: &mut Ui, t: &Theme, r: Rect, number: &str, label: &str, ink: Color) {
    let c = ui.canvas();
    c.pane(r, t.m.radius, t.c.surface);
    let centre = |f: &gh0st_app::gfx::Font, s: &str| r.x + (r.w - f.measure(s)) / 2;
    let mid = r.y + t.m.head_h;
    let base = r.y + (t.m.head_h + t.f.title.cap()) / 2 + t.m.gap / 2;
    t.f.title
        .draw(c, centre(&t.f.title, number), base, number, ink);
    let base = mid + (r.bottom() - mid + t.f.small.cap()) / 2;
    t.f.small
        .draw(c, centre(&t.f.small, label), base, label, t.c.muted);
}

/// A day in half hours, now at the right. Alarms stand on top of looks.
fn activity(ui: &mut Ui, t: &Theme, r: Rect, day: &[(u32, u32); SLOTS]) {
    let c = ui.canvas();
    let label = "24 h";
    let base = r.y + (r.h + t.f.small.cap()) / 2;
    t.f.small.draw(c, r.x, base, label, t.c.muted);
    let x = r.x + t.f.small.measure(label) + t.m.pad;
    let at = |i: i32| x + i * (r.right() - x + 1) / SLOTS as i32;
    // One login beside a thousand must still show, so the scale is a log.
    let high = |n: u32| f64::from(n).ln_1p();
    let top = day
        .iter()
        .map(|&(a, b)| high(a + b))
        .fold(high(8), f64::max);
    for (i, &(looks, alarms)) in (0..).zip(day) {
        let (bx, bar) = (at(i), at(i + 1) - at(i) - 1);
        let h = (high(looks.saturating_add(alarms)) / top * f64::from(r.h)) as i32;
        if h < 2 {
            c.fill(Rect::new(bx, r.bottom() - 2, bar, 2), t.c.border);
            continue;
        }
        let ink = if alarms > 0 { t.c.critical } else { t.c.accent };
        c.fill(Rect::new(bx, r.bottom() - h, bar, h), ink);
    }
}
