//! The app in a home of its own, with the outside stood in for.
#![allow(dead_code)]

use gh0st_app::testing::Driver;
use honeypot::app::{Home, Shared};
use honeypot::decoy::Kind;
use honeypot::engine::{Env, Now, State};
use std::cell::Cell;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

pub struct Rig {
    pub d: Driver,
    pub hive: Shared,
    /// Seconds since the app opened, as its clock tells them.
    time: Rc<Cell<u64>>,
    pub home: PathBuf,
    _one: MutexGuard<'static, ()>,
}

/// One app at a time: on macOS, children of another test would inherit
/// this one's pipes and hold them open.
static ONE: Mutex<()> = Mutex::new(());

const START: u64 = 1_766_400_000;

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// Settings' rows. The missing helper's warning is the first.
pub const NAME: usize = 1;
pub const SERVICES: usize = 2;
pub const TELEGRAM: usize = 5;
pub const SSH: usize = 3;

/// The app opened and started.
pub fn rig(name: &str) -> Rig {
    rig_with(name, |_| {})
}

pub fn rig_with(name: &str, change: impl FnOnce(&mut Env)) -> Rig {
    let mut r = fresh(name, change);
    r.d.keys("enter").pump(20);
    assert_eq!((r.d.depth(), r.hive.engine().state), (1, State::On));
    r
}

/// The app opened for the first time.
pub fn fresh(name: &str, change: impl FnOnce(&mut Env)) -> Rig {
    let one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let home = std::env::temp_dir().join(format!("honeypot-app-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let time = Rc::new(Cell::new(0));
    let t = time.clone();
    let mut env = Env {
        helper: "/nowhere".into(),
        curl: format!("{}/tests/fake-curl.sh", env!("CARGO_MANIFEST_DIR")),
        sudo: "false".into(),
        nmcli: "false".into(),
        clock: Rc::new(move || Now {
            steady: 1000 + t.get(),
            wall: START + t.get(),
        }),
        dir: Some(home.join("data")),
        any_port: true,
        ssh_is_up: Rc::new(|| false),
    };
    change(&mut env);
    let hive = Shared::new(env).unwrap();
    let d = Driver::in_home(Home::new(hive.clone()), &home);
    Rig {
        d,
        hive,
        time,
        home,
        _one: one,
    }
}

impl Rig {
    /// Keys with a frame after each, as a person presses them.
    pub fn press(&mut self, keys: &str) -> &mut Driver {
        for k in keys.lines() {
            self.d.keys(k).pump(5).frame();
        }
        &mut self.d
    }

    /// From the first page into a row of Settings.
    pub fn setting(&mut self, row: usize) -> &mut Driver {
        self.press(&format!("7\nhome\n{}enter", "down\n".repeat(row)))
    }

    /// Lets `s` seconds pass for the app's clock and its timers.
    pub fn pass(&mut self, s: u64) {
        for _ in 0..s {
            self.time.set(self.time.get() + 1);
            self.d.wait(1100);
            self.d.jobs(3000);
        }
        self.d.pump(30);
    }

    pub fn connect(&mut self, kind: Kind) -> TcpStream {
        let port = self.hive.engine().port_of(kind).unwrap();
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        self.d.pump(50);
        s
    }

    pub fn say(&mut self, s: &mut TcpStream, text: &str) -> String {
        s.write_all(text.as_bytes()).unwrap();
        self.d.pump(50);
        let mut b = [0; 4096];
        let n = s.read(&mut b).unwrap_or(0);
        String::from_utf8_lossy(&b[..n]).into_owned()
    }
}

pub fn lint(d: &mut Driver, at: &str) {
    let found = d.lint();
    assert!(found.is_empty(), "{at}: {found:#?}");
}
