//! The screens. The first page owns the engine's sockets, timers and jobs,
//! so they live as long as the app. The others read the engine and ask it
//! for changes with a [`Wish`].

mod attacker;
mod disguise;
mod export;
mod home;
mod log;
mod phone;
mod radar;
mod settings;
mod telegram;
mod warnings;

pub use home::Home;

use crate::engine::{Engine, Env};
use crate::setup::Setup;
use crate::telegram::Account;
use gh0st_app::gfx::{Rect, text, widgets};
use gh0st_app::prelude::*;
use std::cell::{Cell, Ref, RefCell, RefMut};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::rc::Rc;

/// What a page above asks of the first one.
#[derive(Debug)]
pub enum Wish {
    Setup(Setup),
    /// A new Telegram account, or none.
    Account(Option<Account>),
    TestAlert,
    Trust(String, bool),
    Name(String, String),
    Delete(String),
    Clear,
    /// Packets as if captured, for tests and mockups.
    Packets(Vec<crate::packet::Packet>),
}

struct Hive {
    engine: RefCell<Engine>,
    wishes: RefCell<Vec<Wish>>,
    /// A byte in one end wakes the first page, which watches the other.
    bell: (UnixStream, UnixStream),
    /// What the QR code on the screen says.
    qr: RefCell<Option<String>>,
    /// The device turns Wi-Fi off in the dark.
    wifi_sleeps: Cell<bool>,
}

#[derive(Clone)]
pub struct Shared(Rc<Hive>);

impl Shared {
    pub fn new(env: Env) -> std::io::Result<Shared> {
        let bell = UnixStream::pair()?;
        bell.0.set_nonblocking(true)?;
        bell.1.set_nonblocking(true)?;
        Ok(Shared(Rc::new(Hive {
            engine: RefCell::new(Engine::new(env)),
            wishes: RefCell::default(),
            bell,
            qr: RefCell::default(),
            wifi_sleeps: Cell::default(),
        })))
    }

    /// Stands the engine on a network of its own making, for mockups. With
    /// `bare`, as on a device with no helper.
    pub fn pose_on(&self, ip: std::net::Ipv4Addr, bare: bool) {
        self.engine_mut().pose = Some((ip, bare));
    }

    /// As if this bot had paired, for mockups.
    pub fn pose_bot(&self, account: Account) {
        self.wish(Wish::Account(Some(account)));
    }

    /// What a phone's camera would read off the screen.
    pub fn qr(&self) -> Option<String> {
        self.0.qr.borrow().clone()
    }

    fn set_qr(&self, text: Option<String>) {
        *self.0.qr.borrow_mut() = text;
    }

    /// Hands the detector packets, as the capture would.
    pub fn inject(&self, packets: Vec<crate::packet::Packet>) {
        self.wish(Wish::Packets(packets));
    }

    pub fn engine(&self) -> Ref<'_, Engine> {
        self.0.engine.borrow()
    }

    fn engine_mut(&self) -> RefMut<'_, Engine> {
        self.0.engine.borrow_mut()
    }

    fn wish(&self, w: Wish) {
        self.0.wishes.borrow_mut().push(w);
        // Full means the first page is already on its way.
        let _ = (&self.0.bell.0).write(&[1]);
    }

    fn bell(&self) -> RawFd {
        self.0.bell.1.as_raw_fd()
    }

    fn wishes(&self) -> Vec<Wish> {
        let mut b = [0u8; 64];
        while matches!((&self.0.bell.1).read(&mut b), Ok(1..)) {}
        self.0.wishes.take()
    }
}

/// A QR code that leaves its labels room on a square screen.
fn qr(ui: &mut Ui, text: &str, lines: &[(&str, &str)]) {
    let mut r = ui.rest();
    r.h = r.h.min(r.w * 2 / 3);
    ui.region(r, |ui| ui.qr(text, lines));
}

/// Labels at the left, values beside them. A long value goes below its
/// label, over the whole width.
fn fields(ui: &mut Ui, scroll: &Scroll, all: &[(&str, String)]) {
    let t = *ui.theme();
    let (f, h) = (t.f.small, t.m.line_h);
    let (x, w) = ui.column();
    let w = w - t.m.scrollbar_w;
    let side = all.iter().map(|(k, _)| f.measure(k)).max().unwrap_or(0) + t.m.pad;
    let mut lines: Vec<(Option<&str>, i32, String)> = Vec::new();
    for (k, v) in all {
        let beside = text::wrap(f, v, w - side);
        let fits = beside.iter().all(|l| f.measure(l) <= w - side);
        if beside.len() <= 3 && fits {
            let label = std::iter::once(Some(*k)).chain(std::iter::repeat(None));
            lines.extend(label.zip(beside).map(|(k, l)| (k, side, l)));
        } else {
            lines.push((Some(k), 0, String::new()));
            for l in v.lines() {
                // A web address has no space to break at.
                let long = l.split(' ').any(|word| f.measure(word) > w);
                let parts = if long {
                    f.wrap_chars(l, w)
                } else {
                    text::wrap(f, l, w)
                };
                lines.extend(parts.into_iter().map(|l| (None, 0, l)));
            }
        }
    }
    let r = ui.rest();
    let visible = (r.h / h).max(1) as usize;
    let first = scroll.layout(lines.len(), visible);
    let c = ui.canvas();
    for (i, (k, at, l)) in (0..).zip(lines.iter().skip(first).take(visible)) {
        let base = r.y + i * h + (h + f.cap()) / 2;
        if let Some(k) = k {
            f.draw(c, x, base, k, t.c.muted);
        }
        f.draw_elided(c, x + at, base, l, w - at, t.c.fg);
    }
    let track = Rect::new(x, r.y, w, visible as i32 * h);
    widgets::scrollbar(c, &t, track, first, visible, lines.len());
    ui.take(r.h);
}

/// Opens the app on the device, or under `--sim DIR` on a PC.
pub fn start() -> ! {
    match Shared::new(Env::default()) {
        Ok(s) => gh0st_app::run(Home::new(s)),
        Err(e) => {
            eprintln!("honeypot: {e}");
            std::process::exit(1)
        }
    }
}
