//! The first page: a dashboard, and the owner of all the engine runs.

use super::log::Log;
use super::radar::{Dot, Radar};
use super::settings::Settings;
use super::warnings::{Grade, Warning};
use super::{Shared, Wish};
use crate::book::{Person, SLOTS};
use crate::engine::State;
use crate::telegram::{Account, SECRET, SECRET_LABEL};
use crate::words;
use gh0st_app::gfx::{Rect, Theme};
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
    radar: Radar,
    /// The sweep on its way round, and how far.
    turn: Option<(Timer, u32)>,
    /// The alarms counted when it last went round.
    seen: u32,
    front: bool,
    /// Another page is over this one.
    under: bool,
    moves: bool,
}

/// The sweep goes round once when there is news, then rests: a still screen
/// must not wake the device.
const FRAME_MS: u64 = 33;
const FRAMES: u32 = 42;
const ANIMATIONS: &str = "gh0st.animations";

impl Home {
    pub fn new(hive: Shared) -> Home {
        Home {
            hive,
            keyring: None,
            keyring_watch: None,
            prompt: None,
            bell: None,
            radar: Radar::default(),
            turn: None,
            seen: 0,
            front: true,
            under: false,
            moves: true,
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
        drop(e);
        cx.settings().set_bool(ON, on);
        if on { self.sweep(cx) } else { self.rest(cx) }
    }

    fn sweep(&mut self, cx: &mut Cx) {
        if self.turn.is_none() && self.front && !self.under && self.moves {
            self.turn = Some((cx.every(FRAME_MS), 0));
        }
    }

    fn rest(&mut self, cx: &mut Cx) {
        if let Some((timer, _)) = self.turn.take() {
            cx.cancel(timer);
        }
    }

    /// Goes round once if someone did something since the last time.
    fn news(&mut self, cx: &mut Cx) {
        let seen = self.hive.engine().book.recorded;
        if seen != self.seen {
            self.seen = seen;
            self.sweep(cx);
        }
    }

    fn read_config(&mut self, cx: &mut Cx) {
        self.moves = cx.settings().get_bool(ANIMATIONS).unwrap_or(true);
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
        "This device poses as an easy target on your network. Whoever tries to get in is a suspect. It keeps watching behind other apps."
    }

    fn status(&self) -> Option<(&str, Tone)> {
        match self.hive.engine().state {
            State::Off => None,
            State::Starting => Some(("Starting", Tone::Info)),
            State::On if self.blind() => None,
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
            self.sweep(cx);
        }
    }

    fn stop(&mut self, _: &mut Cx) {
        self.hive.engine_mut().shut_down();
    }

    fn front(&mut self, front: bool, cx: &mut Cx) {
        self.front = front;
        if front {
            self.read_config(cx);
        } else {
            self.rest(cx);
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
            self.news(cx);
        }
    }

    fn timer(&mut self, t: Timer, cx: &mut Cx) {
        match &mut self.turn {
            Some((timer, frame)) if *timer == t => {
                *frame += 1;
                if *frame >= FRAMES {
                    self.rest(cx);
                }
            }
            _ => {
                self.hive.engine_mut().timer(t, cx);
                self.news(cx);
            }
        }
    }

    fn job(&mut self, j: Job, e: JobEvent, cx: &mut Cx) {
        self.hive.engine_mut().job(j, e, cx);
    }

    fn commands(&self, c: &mut Commands) {
        // Log and Settings never move: a button that does gets pressed by
        // mistake. Off, the page's own button starts it.
        c.add(Command::action(LOG, "Log").chip(5, "list", "Log").opens());
        if self.hive.engine().state != State::Off {
            c.add(Command::action(POWER, "Stop"));
        }
        c.add(
            Command::action(SETTINGS, "Settings")
                .chip(7, "settings", "Settings")
                .opens(),
        );
    }

    fn bars(&self) -> Bars {
        let stop = Chip::new("square", "Stop").danger().runs(POWER);
        match self.hive.engine().state {
            State::Off => Bars::top(),
            _ => Bars::top().chip(6, stop),
        }
    }

    fn uncovered(&mut self, _: &mut Cx) {
        self.under = false;
    }

    fn command(&mut self, id: u32, _: Step, cx: &mut Cx) {
        if id != POWER {
            self.under = true;
            self.rest(cx);
        }
        match id {
            POWER => self.power(cx),
            LOG => cx.push(Log::new(self.hive.clone())),
            SETTINGS => cx.push(Settings::new(self.hive.clone())),
            _ => {}
        }
    }

    fn key(&mut self, key: Key, cx: &mut Cx) {
        let off = self.hive.engine().state == State::Off;
        if key == Key::Enter && off {
            self.power(cx);
        }
    }

    fn draw(&self, ui: &mut Ui) {
        let e = self.hive.engine();
        let t = *ui.theme();
        let all = ui.rest();
        let (x, w) = (all.x + t.m.margin, all.w - 2 * t.m.margin);
        let people = e.book.by_interest();
        let side = (all.h - t.m.gap).min(w * 2 / 5);
        // A larger screen has room for who came last.
        let line = t.m.line_h;
        let left = all.h - side - 3 * t.m.gap;
        let shown = if e.state == State::Off || left < 3 * line {
            0
        } else {
            (left / line - 2).min(people.len() as i32)
        };
        let below = if shown > 0 { left } else { 0 };
        let y = all.y + (all.h - side - below) / 2;

        let suspects = e.suspicious() as u32;
        let ink = match (e.state, suspects) {
            (State::Off, _) => t.c.muted,
            (State::Starting, _) => t.c.info,
            (State::On, _) if self.blind() => t.c.warning,
            (State::On, 0) if self.warning().is_none() => t.c.accent,
            (State::On, 0) => t.c.warning,
            (State::On, _) => t.c.critical,
        };
        let now = e.now().wall;
        let dots: Vec<Dot> = people
            .iter()
            .filter(|_| e.state != State::Off)
            .take(DOTS)
            .map(|p| dot(p, now))
            .collect();
        let gap = 2 * t.m.pad;
        // Centred on a wide screen, not stretched over it.
        let wide = w.min(side + gap + BESIDE_MAX);
        let radar = Rect::new(x + (w - wide) / 2, y, side, side);
        let turn = self
            .turn
            .map_or(0.0, |(_, f)| ease(f as f32 / FRAMES as f32));
        let sweep = (e.state != State::Off).then_some(turn);
        if sweep.is_none() {
            ui.hit(radar, Target::Command(POWER));
        }
        self.radar.draw(ui.canvas(), &t, radar, ink, sweep, &dots);

        let beside = Rect::new(radar.right() + gap, y, wide - side - gap, side);
        self.beside(ui, beside);

        if shown > 0 {
            let r = Rect::new(all.x, radar.bottom() + 2 * t.m.gap, all.w, below);
            ui.region(r, |ui| {
                ui.section("Devices");
                for p in people.iter().take(shown as usize) {
                    let r = ui.take(line);
                    let base = r.y + (line + t.f.small.cap()) / 2;
                    let half = w / 2;
                    let c = ui.canvas();
                    t.f.small
                        .draw_elided(c, x, base, &p.title(), half - t.m.gap, t.c.fg);
                    let did = words::short(p);
                    t.f.small
                        .draw_elided(c, x + half, base, &did, half, t.c.muted);
                }
            });
        }
    }
}

/// The widest the words beside the radar get.
const BESIDE_MAX: i32 = 240;

/// Dots on the radar, at most.
const DOTS: usize = 24;

/// Quick at first, then it settles.
fn ease(at: f32) -> f32 {
    1.0 - (1.0 - at).powi(2)
}

fn dot(p: &Person, now: u64) -> Dot {
    // FNV-1a: a device keeps its place from one day to the next.
    let hash = p.key.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    Dot {
        turn: (hash >> 16) as f32 / 65536.0,
        age: now.saturating_sub(p.last) as f32 / 86400.0,
        alarm: p.suspicious(),
    }
}

impl Home {
    /// What the user must know here. The rest waits in Settings.
    fn warning(&self) -> Option<Warning> {
        let all = self.hive.warnings();
        all.into_iter()
            .filter(|w| w.grade != Grade::Minor)
            .max_by_key(|w| w.grade == Grade::Blind)
    }

    fn blind(&self) -> bool {
        self.warning().is_some_and(|w| w.grade == Grade::Blind)
    }

    /// What is so, in a few words, centred beside the radar.
    fn beside(&self, ui: &mut Ui, r: Rect) {
        let e = self.hive.engine();
        let t = *ui.theme();
        let (big, small, line) = (t.f.big, t.f.small, t.m.line_h);
        let suspects = e.suspicious() as u32;
        let warning = self.warning();
        let blind = e.state == State::On && self.blind();
        let title = match (e.state, suspects) {
            (State::Off, _) => "Not watching".to_string(),
            _ if blind => "No network".into(),
            (State::Starting, _) => "Starting".into(),
            (State::On, 0) => "All quiet".into(),
            (State::On, n) => words::count(n, "suspect", "suspects"),
        };
        let font = if big.measure(&title) <= r.w {
            big
        } else {
            t.f.title
        };

        let mut lines = Vec::new();
        if e.state == State::Off || blind {
            if blind {
                lines.push(("Can't watch now".into(), t.c.muted));
            }
            if suspects > 0 {
                let n = words::count(suspects, "suspect", "suspects");
                lines.push((n + " in the log", t.c.critical));
            }
        } else if let Some(p) = e.book.by_interest().first().filter(|p| p.suspicious()) {
            lines.push((p.title(), t.c.fg));
            lines.push((words::short(p), t.c.muted));
        } else {
            lines.push((format!("Poses as {}", e.setup.name), t.c.fg));
            if let Some(ip) = e.net.ip {
                lines.push((format!("at {ip}"), t.c.muted));
            }
        }
        if let Some(w) = warning.filter(|_| e.state != State::Starting && !blind) {
            lines.truncate(1);
            lines.push((w.title, t.c.warning));
        }

        let day = e.book.activity(e.now().wall);
        let busy = e.state != State::Off && day.iter().any(|&(a, b)| a + b > 0);
        let (gap, graph) = (t.m.pad, 2 * t.m.pill_h + line);
        let head = font.cap() + gap;
        let foot = match e.state {
            State::Off => gap + t.m.pill_h,
            _ if busy => gap + graph,
            _ => 0,
        };
        let h = head + lines.len() as i32 * line + foot;
        let mut y = r.y + (r.h - h) / 2;
        let c = ui.canvas();
        font.draw_elided(c, r.x, y + font.cap(), &title, r.w, t.c.fg);
        y += head;
        for (s, ink) in &lines {
            let base = y + (line + small.cap()) / 2;
            small.draw_elided(c, r.x, base, s, r.w, *ink);
            y += line;
        }
        y += gap;
        if e.state == State::Off {
            // The row centres itself, so give it only its own width.
            let word = "start";
            let key = t.f.small_bold.measure("Enter") + 10 + 4;
            let w = key + small.measure(word);
            let row = Rect::new(r.x, y - t.m.margin_v, w, r.bottom() - y);
            ui.region(row, |ui| {
                ui.keys(&[KeyHint::new("Enter", word).runs(POWER)]);
            });
        } else if busy {
            activity(ui, &t, Rect::new(r.x, y, r.w, graph), &day);
        }
    }
}

/// A day in half hours, now at the right. Alarms stand on top of looks.
fn activity(ui: &mut Ui, t: &Theme, all: Rect, day: &[(u32, u32); SLOTS]) {
    let c = ui.canvas();
    let (small, line) = (t.f.small, t.m.line_h);
    let r = Rect::new(all.x, all.y, all.w, all.h - line);
    let base = r.bottom() + (line + small.cap()) / 2;
    small.draw(c, r.x, base, "24 h ago", t.c.muted);
    let now = r.right() - small.measure("now");
    small.draw(c, now, base, "now", t.c.muted);
    let at = |i: i32| r.x + i * (r.w + 1) / SLOTS as i32;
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
