//! The honeypot itself: it owns the sockets, the log and the alerts, and
//! lives in the first page's event loop. No threads, and no timer runs
//! unless something is due.

use crate::alerts::{Alert, Outbox, Pace};
use crate::bait::{self, Bait};
use crate::book::{Book, Who};
use crate::decoy::{Decoy, Io, Kind, ssh::HostKey};
use crate::detect::{Detector, Found, Source};
use crate::event::{Event, Weight, What};
use crate::net::{self, Net};
#[cfg(target_os = "linux")]
use crate::packet;
use crate::packet::{Mac, Packet};
use crate::router::{self, Told};
use crate::setup::Setup;
use crate::sys::{self, Proto};
use crate::telegram::{self, Account, Reply};
use crate::{grant, words};
use gh0st_app::prelude::*;
use gh0st_app::{Post, Timer, Watch};
use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::rc::Rc;

/// Seconds: a steady clock for spans, and the wall's for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    pub steady: u64,
    pub wall: u64,
}

fn real_clock() -> Now {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: t is valid for the kernel to write.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut t) };
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Now {
        steady: t.tv_sec as u64,
        wall,
    }
}

/// What the engine reaches outside itself, so a test can stand in for it.
#[derive(Clone)]
pub struct Env {
    pub helper: PathBuf,
    pub curl: String,
    pub sudo: String,
    pub nmcli: String,
    pub clock: Rc<dyn Fn() -> Now>,
    /// Where the log lives. None is the app's own folder.
    pub dir: Option<PathBuf>,
    /// Decoys take free ports in place of their own.
    pub any_port: bool,
    /// With `any_port`: whether the device's SSH has its port.
    pub ssh_is_up: Rc<dyn Fn() -> bool>,
}

impl Default for Env {
    fn default() -> Env {
        let or = |name: &str, plain: &str| std::env::var(name).unwrap_or_else(|_| plain.into());
        Env {
            helper: grant::SOCKET.into(),
            curl: or("HONEYPOT_CURL", "curl"),
            sudo: or("HONEYPOT_SUDO", "sudo"),
            nmcli: or("HONEYPOT_NMCLI", "nmcli"),
            clock: Rc::new(real_clock),
            dir: None,
            any_port: std::env::var_os("HONEYPOT_ANY_PORT").is_some(),
            ssh_is_up: Rc::new(|| false),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    Off,
    Starting,
    On,
}

/// What keeps it from watching all it could. Each has a line of its own on
/// the home page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// No helper: low ports and scans are out of reach.
    NoHelper,
    /// The app's network is off in Settings, or there is none.
    NoNetwork,
    /// Another program has these ports.
    Taken(Vec<Kind>),
    /// The device's own SSH has port 22, as the user chose.
    SshIsReal,
    /// It was to stop and didn't.
    SshStayed,
    /// It was to come back and didn't.
    SshStillOff,
    NameTaken,
    /// The bot's token no longer works, or the user blocked it.
    Telegram(&'static str),
}

struct Conn {
    s: TcpStream,
    kind: Kind,
    decoy: Box<dyn Decoy>,
    person: String,
    /// Its address and port.
    from: String,
    raw: Vec<u8>,
    /// Bytes each way. `raw` stops at its own limit.
    received: u64,
    sent: u64,
    since: u64,
    last: u64,
}

struct Listener {
    s: TcpListener,
    kind: Kind,
}

const CONNS_MAX: usize = 64;
const CONNS_EACH: usize = 8;
const IDLE: u64 = 90;
const LONGEST: u64 = 900;
const RAW_MAX: usize = 64 * 1024;
/// One look or program name a person repeats is logged again after this.
const REPEAT: u64 = 600;
/// Events wait this long in memory for the card.
const SAVE: u64 = 3;
/// Packets or connections read in one second before the rest wait.
const FLOOD: u32 = 1000;

/// What a device is asked about, one job at a time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ask {
    Maker,
    Name,
}

enum Work {
    Look {
        person: String,
        ask: Ask,
        line: String,
    },
    Send {
        out: String,
    },
    StopSsh,
    StartSsh,
    Tell {
        name: String,
        link: String,
        out: String,
    },
    TakeBack,
}

/// The bait's hello: ask twice whether the name is free, then say it twice.
struct Hello {
    step: u8,
    at: u64,
}

pub struct Engine {
    pub env: Env,
    pub setup: Setup,
    pub book: Book,
    pub state: State,
    pub net: Net,
    pub account: Option<Account>,
    /// Mockups: this address, and whether to say the helper is missing.
    pub pose: Option<(std::net::Ipv4Addr, bool)>,
    problems: Vec<Problem>,
    dir: PathBuf,
    ssh_key: Option<HostKey>,
    detector: Detector,
    listeners: HashMap<Watch, Listener>,
    conns: HashMap<Watch, Conn>,
    capture: Option<(Watch, OwnedFd)>,
    routes: Option<(Watch, OwnedFd)>,
    mdns: Option<(Watch, UdpSocket)>,
    netbios: Option<(Watch, UdpSocket)>,
    hello: Option<Hello>,
    macs: HashMap<IpAddr, Mac>,
    own_macs: Vec<Mac>,
    tries: HashMap<(String, Kind), u32>,
    lately: HashMap<(String, u16, String), u64>,
    asks: VecDeque<(String, Ask)>,
    jobs: HashMap<Job, Work>,
    pace: Pace,
    pub outbox: Outbox,
    /// We stopped the device's SSH, so we bring it back.
    ssh_stopped: bool,
    /// The name the router has from us.
    told: Option<Told>,
    /// The name and link it didn't work for, so it isn't tried in a loop.
    refused: Option<(String, String)>,
    save_at: Option<u64>,
    busy: (u64, u32),
    held: bool,
    chores: Option<(Timer, u64)>,
}

impl Engine {
    /// An empty one, until [`load`](Engine::load).
    pub fn new(env: Env) -> Engine {
        Engine {
            setup: Setup::default(),
            book: Book::empty(),
            state: State::Off,
            net: Net::default(),
            account: None,
            pose: None,
            problems: Vec::new(),
            ssh_key: None,
            dir: PathBuf::new(),
            detector: Detector::default(),
            listeners: HashMap::new(),
            conns: HashMap::new(),
            capture: None,
            routes: None,
            mdns: None,
            netbios: None,
            hello: None,
            macs: HashMap::new(),
            own_macs: Vec::new(),
            tries: HashMap::new(),
            lately: HashMap::new(),
            asks: VecDeque::new(),
            jobs: HashMap::new(),
            pace: Pace::default(),
            outbox: Outbox::default(),
            ssh_stopped: false,
            told: None,
            refused: None,
            save_at: None,
            busy: (0, 0),
            held: false,
            chores: None,
            env,
        }
    }

    /// Reads the settings, the log and the network.
    pub fn load(&mut self, cx: &mut Cx) {
        self.dir = self.env.dir.clone().unwrap_or_else(|| cx.data_dir());
        let _ = std::fs::create_dir_all(&self.dir);
        self.setup = Setup::load(cx);
        self.book = Book::open(&self.dir);
        self.ssh_key = Some(ssh_key(&self.dir));
        self.read_net();
    }

    pub fn now(&self) -> Now {
        (self.env.clock)()
    }

    pub fn problems(&self) -> &[Problem] {
        &self.problems
    }

    fn problem(&mut self, p: Problem) {
        if p == Problem::NoHelper && self.pose.is_some_and(|(_, bare)| !bare) {
            return;
        }
        if !self.problems.contains(&p) {
            self.problems.push(p);
        }
    }

    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    /// The decoys that answer now.
    pub fn open_decoys(&self) -> Vec<Kind> {
        let mut v: Vec<Kind> = self.listeners.values().map(|l| l.kind).collect();
        v.sort();
        v
    }

    /// Where a decoy listens, for a test that has it on any port.
    pub fn port_of(&self, kind: Kind) -> Option<u16> {
        let l = self.listeners.values().find(|l| l.kind == kind)?;
        l.s.local_addr().ok().map(|a| a.port())
    }

    pub fn suspicious(&self) -> usize {
        self.book.people().iter().filter(|p| p.suspicious()).count()
    }

    // Start and stop.

    pub fn start(&mut self, cx: &mut Cx) {
        if self.state != State::Off {
            return;
        }
        self.state = State::Starting;
        self.problems.retain(|p| matches!(p, Problem::Telegram(_)));
        self.detector = Detector::default();
        self.own_macs = net::own_macs();
        let mut kinds = self.setup.decoys().to_vec();
        // The device's own SSH is on its way back to port 22.
        if self.jobs.values().any(|w| matches!(w, Work::StartSsh)) && kinds.contains(&Kind::Ssh) {
            kinds.retain(|k| *k != Kind::Ssh);
            self.problem(Problem::SshIsReal);
        }
        let taken = self.open_ports(cx, &kinds);
        self.open_capture(cx);
        match net::changes() {
            Ok(fd) => self.routes = Some((cx.watch(fd.as_raw_fd()), fd)),
            Err(e) => eprintln!("netlink: {e}"),
        }
        self.read_net();
        if self.net.ip.is_none() && (self.pose.is_some() || !self.env.any_port) {
            self.problem(Problem::NoNetwork);
        }
        if taken.contains(&Kind::Ssh) {
            if self.setup.replace_ssh {
                let job = cx.spawn(&[
                    &self.env.sudo,
                    "SYSTEMCTL_FORCE_BUS=1",
                    "systemctl",
                    "stop",
                    "ssh",
                ]);
                self.jobs.insert(job, Work::StopSsh);
            } else {
                self.problem(Problem::SshIsReal);
            }
        }
        let others: Vec<Kind> = taken.into_iter().filter(|k| *k != Kind::Ssh).collect();
        if !others.is_empty() {
            self.problem(Problem::Taken(others));
        }
        if !self.jobs.values().any(|w| matches!(w, Work::StopSsh)) {
            self.started(cx);
        }
    }

    /// The ports are open, so the bait may go out.
    fn started(&mut self, cx: &mut Cx) {
        self.state = State::On;
        self.open_bait(cx);
        self.tell_router(cx);
        self.arm(cx);
    }

    /// Brings the router's idea of our name in line with ours, one step at
    /// a time: each ends by looking again.
    fn tell_router(&mut self, cx: &mut Cx) {
        let busy = |w: &Work| matches!(w, Work::Tell { .. } | Work::TakeBack);
        if self.jobs.values().any(busy) {
            return;
        }
        let want = self
            .net
            .link
            .clone()
            .filter(|_| self.state == State::On && self.setup.tell_router)
            .map(|link| (self.setup.name.clone(), link));
        match (&self.told, want) {
            (Some(t), Some((name, link))) if t.name == name && t.link == link => {}
            (Some(t), want) => {
                // Offline or on another network, the old one can wait.
                let now = want.is_none() && self.net.link.as_ref() == Some(&t.link);
                let argv = t.take_back(&self.env.nmcli, now);
                self.told = None;
                let job = cx.spawn(&argv.iter().map(String::as_str).collect::<Vec<_>>());
                self.jobs.insert(job, Work::TakeBack);
            }
            (None, Some((name, link)))
                if self.refused.as_ref() != Some(&(name.clone(), link.clone())) =>
            {
                let argv = router::tell(&self.env.nmcli, &link, &name);
                let job = cx.spawn(&argv.iter().map(String::as_str).collect::<Vec<_>>());
                let out = String::new();
                self.jobs.insert(job, Work::Tell { name, link, out });
            }
            _ => {}
        }
    }

    /// Opens a decoy's port each. Gives back those another program has.
    fn open_ports(&mut self, cx: &mut Cx, kinds: &[Kind]) -> Vec<Kind> {
        let mut taken = Vec::new();
        let mut low = Vec::new();
        for &kind in kinds {
            let fd = match sys::socket(Proto::Tcp) {
                Ok(fd) => fd,
                Err(e) => {
                    eprintln!("{}: {e}", kind.name());
                    continue;
                }
            };
            if self.env.any_port && kind == Kind::Ssh && (self.env.ssh_is_up)() {
                taken.push(kind);
                continue;
            }
            let port = if self.env.any_port { 0 } else { kind.port() };
            if (1..1024).contains(&port) {
                low.push((kind, fd));
            } else if sys::bind_any(fd.as_raw_fd(), port).is_ok() {
                taken.extend(self.listen(cx, kind, fd));
            } else {
                taken.push(kind);
            }
        }
        if low.is_empty() {
            return taken;
        }
        let want: Vec<_> = low
            .iter()
            .map(|(k, fd)| (Proto::Tcp, k.port(), fd.as_raw_fd()))
            .collect();
        match grant::bind(&self.env.helper, &want) {
            Ok(errors) => {
                for ((kind, fd), e) in low.into_iter().zip(errors) {
                    if e == 0 {
                        taken.extend(self.listen(cx, kind, fd));
                    } else {
                        taken.push(kind);
                    }
                }
            }
            Err(e) => {
                eprintln!("{e}");
                self.problem(Problem::NoHelper);
            }
        }
        taken
    }

    /// Some(kind) when it failed: two sockets may bind one port and only
    /// one may listen.
    fn listen(&mut self, cx: &mut Cx, kind: Kind, fd: OwnedFd) -> Option<Kind> {
        if let Err(e) = sys::listen(fd.as_raw_fd(), 32) {
            eprintln!("{}: {e}", kind.name());
            return Some(kind);
        }
        let s = TcpListener::from(fd);
        self.listeners
            .insert(cx.watch(s.as_raw_fd()), Listener { s, kind });
        None
    }

    fn open_capture(&mut self, cx: &mut Cx) {
        match grant::capture(&self.env.helper) {
            Ok(fd) => self.capture = Some((cx.watch(fd.as_raw_fd()), fd)),
            Err(e) => {
                eprintln!("{e}");
                self.problem(Problem::NoHelper);
            }
        }
    }

    /// Reads the network again. A new one starts the detector over.
    pub fn read_net(&mut self) {
        let was = std::mem::replace(&mut self.net, Net::read());
        if self.env.any_port {
            self.net.link = self.net.link.take().or(Some("wlan0".into()));
        }
        if let Some((ip, _)) = self.pose {
            self.net.ip = (!ip.is_unspecified()).then_some(ip);
        }
        if (was.router, &was.link) != (self.net.router, &self.net.link) {
            self.detector.new_network();
            self.macs.clear();
        }
        let near = net::neighbours();
        let mac = self.net.router.and_then(|r| near.get(&r).copied());
        self.detector.set_router(self.net.router, mac);
        for (ip, mac) in near {
            self.know(ip.into(), mac);
        }
    }

    fn know(&mut self, ip: IpAddr, mac: Mac) {
        if self.macs.len() >= 1024 {
            self.macs.clear();
        }
        self.macs.insert(ip.to_canonical(), mac);
    }

    fn open_bait(&mut self, cx: &mut Cx) {
        let Some(ip) = self.net.ip else { return };
        let mdns = || {
            let fd = sys::socket(Proto::Udp)?;
            // Another responder may share the port.
            sys::set_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
            sys::bind_any(fd.as_raw_fd(), bait::MDNS_PORT)?;
            let s = UdpSocket::from(fd);
            s.join_multicast_v4(&bait::MDNS_GROUP, &ip)?;
            s.set_multicast_ttl_v4(255)?;
            s.set_multicast_loop_v4(false)?;
            std::io::Result::Ok(s)
        };
        if self.env.any_port {
            return;
        }
        match mdns() {
            Ok(s) => {
                self.mdns = Some((cx.watch(s.as_raw_fd()), s));
                self.hello = Some(Hello {
                    step: 0,
                    at: self.now().steady,
                });
            }
            Err(e) => eprintln!("mdns: {e}"),
        }
        let netbios = sys::socket(Proto::Udp).ok().filter(|fd| {
            let want = [(Proto::Udp, bait::NBNS_PORT, fd.as_raw_fd())];
            grant::bind(&self.env.helper, &want).is_ok_and(|r| r == [0])
        });
        if let Some(fd) = netbios {
            let s = UdpSocket::from(fd);
            self.netbios = Some((cx.watch(s.as_raw_fd()), s));
        }
    }

    fn close_bait(&mut self, cx: &mut Cx) {
        self.goodbye();
        for (w, _) in [self.mdns.take(), self.netbios.take()]
            .into_iter()
            .flatten()
        {
            cx.unwatch(w);
        }
        self.hello = None;
    }

    fn goodbye(&self) {
        // Only after a hello: a name that was taken isn't ours to end.
        if let (Some((_, s)), None) = (&self.mdns, &self.hello)
            && !self.problems.contains(&Problem::NameTaken)
            && let Some(b) = self.bait()
        {
            let _ = s.send_to(&b.goodbye(), (bait::MDNS_GROUP, bait::MDNS_PORT));
        }
    }

    fn bait(&self) -> Option<Bait> {
        Some(Bait {
            name: self.setup.name.clone(),
            ip: self.net.ip?,
            decoys: self.open_decoys(),
        })
    }

    pub fn stop(&mut self, cx: &mut Cx) {
        if self.state == State::Off {
            return;
        }
        self.close_bait(cx);
        for w in self.conns.keys().copied().collect::<Vec<_>>() {
            self.close(cx, w);
        }
        for w in self.listeners.drain().map(|(w, _)| w) {
            cx.unwatch(w);
        }
        for (w, _) in [self.capture.take(), self.routes.take()]
            .into_iter()
            .flatten()
        {
            cx.unwatch(w);
        }
        for f in self.detector.tick(u64::MAX / 2) {
            self.found(cx, f);
        }
        self.state = State::Off;
        self.held = false;
        self.problems.retain(|p| matches!(p, Problem::Telegram(_)));
        if std::mem::take(&mut self.ssh_stopped) {
            let job = cx.spawn(&self.start_ssh());
            self.jobs.insert(job, Work::StartSsh);
        }
        self.refused = None;
        self.tell_router(cx);
        self.save();
        self.arm(cx);
    }

    fn start_ssh(&self) -> [&str; 5] {
        [
            &self.env.sudo,
            "SYSTEMCTL_FORCE_BUS=1",
            "systemctl",
            "start",
            "ssh",
        ]
    }

    /// The app is closing. What must happen happens before this returns:
    /// the shell gives an app three seconds.
    pub fn shut_down(&mut self) {
        self.goodbye();
        self.listeners.clear();
        self.conns.clear();
        let run = |what: &str, argv: &[&str]| match std::process::Command::new(argv[0])
            .args(&argv[1..])
            .status()
        {
            Ok(s) if s.success() => {}
            r => eprintln!("{what}: {r:?}"),
        };
        if std::mem::take(&mut self.ssh_stopped) {
            run("ssh did not start again", &self.start_ssh());
        }
        if let Some(t) = self.told.take() {
            // The app has seconds to live: the router hears later.
            let argv = t.take_back(&self.env.nmcli, false);
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            run("the bait name stays till a restart", &argv);
        }
        self.save();
    }

    fn save(&mut self) {
        self.save_at = None;
        if let Err(e) = self.book.flush() {
            eprintln!("log: {e}");
        }
    }

    /// Another disguise or name while it runs: close and open again.
    pub fn restart(&mut self, cx: &mut Cx) {
        if self.state != State::Off {
            let decoy = self.setup.replace_ssh && self.setup.decoys().contains(&Kind::Ssh);
            let kept = decoy && std::mem::take(&mut self.ssh_stopped);
            self.stop(cx);
            self.ssh_stopped = kept;
            self.start(cx);
        }
    }

    // What happened.

    fn who(&mut self, ip: IpAddr) -> Who {
        let ip = ip.to_canonical();
        if !self.macs.contains_key(&ip) && matches!(ip, IpAddr::V4(_)) {
            for (ip, mac) in net::neighbours() {
                self.know(ip.into(), mac);
            }
        }
        let mac = self.macs.get(&ip).copied();
        self.who_is(Source { mac, ip: Some(ip) })
    }

    /// Past the router every packet wears the router's hardware address:
    /// there the IP address is who it is.
    fn who_is(&self, s: Source) -> Who {
        let router = self.detector.router_mac();
        let is_router = s.ip.is_none() || s.ip == self.net.router.map(IpAddr::from);
        let mac = s.mac.filter(|m| Some(*m) != router || is_router);
        let outside = mac.is_none() && s.ip.is_some_and(|ip| !net::is_private(ip));
        Who {
            ip: s.ip,
            mac,
            outside,
        }
    }

    fn meet(&mut self, who: &Who) -> Option<String> {
        let (key, new) = self.book.meet(who, self.now().wall)?;
        if new && self.asks.len() < 64 {
            if who.mac.as_ref().and_then(net::maker_prefix).is_some() {
                self.asks.push_back((key.clone(), Ask::Maker));
            }
            if who.ip.is_some() {
                self.asks.push_back((key.clone(), Ask::Name));
            }
        }
        Some(key)
    }

    fn saw(&mut self, cx: &mut Cx, person: &str, (port, from): (u16, &str), what: What) {
        let now = self.now();
        let again = match &what {
            What::Visit => Some(String::new()),
            What::Client { name } => Some(name.clone()),
            _ => None,
        };
        if let Some(what) = again {
            if self.lately.len() > 2000 {
                self.lately.clear();
            }
            let was = self.lately.insert((person.into(), port, what), now.steady);
            if was.is_some_and(|t| t + REPEAT > now.steady) {
                return;
            }
        }
        let alarm = what.weight() == Weight::Alarm;
        let at = now.wall;
        let from = from.to_string();
        let e = Event {
            at,
            port,
            from,
            what,
        };
        self.book.record(person, &e);
        if alarm && self.book.get(person).is_some_and(|p| !p.trusted) {
            self.pace.note(person, now.steady);
        }
        self.save_at.get_or_insert(now.steady + SAVE);
        cx.redraw();
    }

    fn found(&mut self, cx: &mut Cx, f: Found) {
        let who = self.who_is(f.source);
        let Some(key) = self.meet(&who) else { return };
        if let Some(system) = f.system {
            self.book.edit(&key, |p| p.system = Some(system.into()));
        }
        self.saw(cx, &key, (0, ""), f.what);
    }

    /// Reads allowed this second. False once a flood has used them up.
    fn budget(&mut self) -> bool {
        let now = self.now().steady;
        if self.busy.0 != now {
            self.busy = (now, 0);
        }
        self.busy.1 += 1;
        self.busy.1 <= FLOOD
    }

    fn hold(&mut self, cx: &mut Cx, on: bool) {
        if self.held == on {
            return;
        }
        self.held = on;
        for w in self
            .listeners
            .keys()
            .chain(self.capture.iter().map(|(w, _)| w))
        {
            cx.hold_reads(*w, on);
        }
        if on {
            self.arm_in(cx, 1);
        }
    }

    // Sockets.

    /// True when the fd was the engine's.
    pub fn ready(&mut self, w: Watch, cx: &mut Cx) -> bool {
        if self.conns.contains_key(&w) {
            self.read(cx, w);
        } else if self.listeners.contains_key(&w) {
            self.accept(cx, w);
        } else if self.capture.as_ref().is_some_and(|c| c.0 == w) {
            self.read_capture(cx);
        } else if self.mdns.as_ref().is_some_and(|m| m.0 == w) {
            self.read_mdns();
        } else if self.netbios.as_ref().is_some_and(|n| n.0 == w) {
            self.read_netbios();
        } else if let Some((_, fd)) = self.routes.as_ref().filter(|r| r.0 == w) {
            drain(fd);
            self.network_changed(cx);
        } else {
            return false;
        }
        self.arm(cx);
        true
    }

    fn accept(&mut self, cx: &mut Cx, w: Watch) {
        for _ in 0..16 {
            let Some(l) = self.listeners.get(&w) else {
                return;
            };
            let kind = l.kind;
            let (s, from) = match l.s.accept() {
                Ok(x) => x,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                // Out of fds, or gone before we took it.
                Err(_) => return self.hold(cx, true),
            };
            if !self.budget() || self.conns.len() >= CONNS_MAX {
                return self.hold(cx, true);
            }
            let ip = from.ip().to_canonical();
            self.detector.connected(ip, kind.port());
            let who = self.who(ip);
            let Some(person) = self.meet(&who) else {
                continue;
            };
            let peer = std::net::SocketAddr::new(ip, from.port()).to_string();
            self.saw(cx, &person, (kind.port(), &peer), What::Visit);
            if self.conns.values().filter(|c| c.person == person).count() >= CONNS_EACH
                || sys::set_nonblocking(s.as_raw_fd()).is_err()
            {
                continue;
            }
            let Some(ssh_key) = &self.ssh_key else { return };
            let decoy = kind.decoy(ssh_key);
            let now = self.now().steady;
            let w = cx.watch(s.as_raw_fd());
            self.conns.insert(
                w,
                Conn {
                    s,
                    kind,
                    decoy,
                    person,
                    from: peer,
                    raw: Vec::new(),
                    received: 0,
                    sent: 0,
                    since: now,
                    last: now,
                },
            );
            self.turn(cx, w, None);
        }
    }

    fn read(&mut self, cx: &mut Cx, w: Watch) {
        let mut buf = [0u8; 4096];
        for _ in 0..4 {
            let Some(c) = self.conns.get_mut(&w) else {
                return;
            };
            match c.s.read(&mut buf) {
                Ok(0) => return self.close(cx, w),
                Ok(n) => {
                    c.last = (self.env.clock)().steady;
                    c.received += n as u64;
                    let room = RAW_MAX - c.raw.len();
                    c.raw.extend(&buf[..n.min(room)]);
                    self.turn(cx, w, Some(&buf[..n]));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return self.close(cx, w),
            }
        }
    }

    /// Hands a decoy what came, None for the opening, and sends its answer.
    fn turn(&mut self, cx: &mut Cx, w: Watch, data: Option<&[u8]>) {
        let host = self.setup.host();
        let Some(c) = self.conns.get_mut(&w) else {
            return;
        };
        if self.tries.len() > 2000 {
            self.tries.clear();
        }
        let tries = self.tries.entry((c.person.clone(), c.kind)).or_default();
        let mut io = Io::new(&host, tries);
        match data {
            None => c.decoy.open(&mut io),
            Some(d) => c.decoy.input(d, &mut io),
        }
        // An answer that doesn't fit the socket's buffer has a reader who
        // doesn't read: no reason to keep it.
        let sent = io.out.is_empty() || c.s.write(&io.out).is_ok_and(|n| n == io.out.len());
        if sent {
            c.sent += io.out.len() as u64;
        }
        let (person, port, from) = (c.person.clone(), c.kind.port(), c.from.clone());
        let (seen, close) = (std::mem::take(&mut io.seen), io.close || !sent);
        for what in seen {
            self.saw(cx, &person, (port, &from), what);
        }
        if close {
            self.close(cx, w);
        }
    }

    fn close(&mut self, cx: &mut Cx, w: Watch) {
        let Some(mut c) = self.conns.remove(&w) else {
            return;
        };
        cx.unwatch(w);
        // Closed with bytes unread, the kernel resets the connection, and
        // our last words with it.
        let _ = c.s.shutdown(Shutdown::Write);
        let mut buf = [0u8; 4096];
        for _ in 0..4 {
            if !matches!(c.s.read(&mut buf), Ok(1..)) {
                break;
            }
        }
        let seconds = self.now().steady.saturating_sub(c.since) as u32;
        if c.received == 0 && seconds == 0 {
            return;
        }
        // SSH's bytes are encrypted: they tell nothing.
        let raw = if c.kind == Kind::Ssh { &[] } else { &c.raw[..] };
        let what = match What::raw(raw) {
            What::Raw { data, .. } => What::Raw {
                data,
                seconds,
                received: c.received,
                sent: c.sent,
            },
            w => w,
        };
        self.saw(cx, &c.person, (c.kind.port(), &c.from), what);
    }

    #[cfg(not(target_os = "linux"))]
    fn read_capture(&mut self, _: &mut Cx) {}

    #[cfg(target_os = "linux")]
    fn read_capture(&mut self, cx: &mut Cx) {
        let mut buf = [0u8; packet::SNAP as usize];
        for _ in 0..64 {
            let Some((_, fd)) = &self.capture else { return };
            // SAFETY: buf, a and len are valid for the kernel to write, and
            // an all-zero sockaddr_ll is a valid value.
            let (n, a) = unsafe {
                let mut a: libc::sockaddr_ll = std::mem::zeroed();
                let mut len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                let n = libc::recvfrom(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    (&raw mut a).cast(),
                    &raw mut len,
                );
                (n, a)
            };
            let Ok(n) = usize::try_from(n) else { return };
            let mac = (a.sll_halen == 6).then(|| {
                let b = a.sll_addr;
                [b[0], b[1], b[2], b[3], b[4], b[5]]
            });
            if !self.budget() {
                return self.hold(cx, true);
            }
            if let Some(p) = packet::parse(u16::from_be(a.sll_protocol), &buf[..n]) {
                self.packet(cx, mac, &p);
            }
        }
    }

    /// One captured packet. `mac` is the frame's sender.
    pub fn packet(&mut self, cx: &mut Cx, mac: Option<Mac>, p: &Packet) {
        let now = self.now().steady;
        let found = match p {
            Packet::Arp(a) => {
                if self.own_macs.contains(&a.mac) {
                    return;
                }
                if !a.ip.is_unspecified() {
                    self.know(a.ip.into(), a.mac);
                }
                self.detector.arp(now, a)
            }
            Packet::Probe(p) => {
                // A phone on our hotspot goes through us, not to us.
                let ours = &self.net.ours;
                if ours.contains(&p.src) || (!ours.is_empty() && !ours.contains(&p.dst)) {
                    return;
                }
                if let Some(mac) = mac {
                    self.know(p.src, mac);
                }
                self.detector.probe(now, mac, p)
            }
        };
        if let Some(f) = found {
            self.found(cx, f);
        }
    }

    fn read_mdns(&mut self) {
        let mut buf = [0u8; 1500];
        for _ in 0..32 {
            let Some((_, s)) = &self.mdns else { return };
            let Ok((n, from)) = s.recv_from(&mut buf) else {
                return;
            };
            let Some(b) = self.bait() else { return };
            if self.hello.is_some() {
                if from.ip() != IpAddr::from(b.ip) && bait::says_taken(&buf[..n], &b.name, b.ip) {
                    self.hello = None;
                    self.problem(Problem::NameTaken);
                }
                continue;
            }
            if self.problems.contains(&Problem::NameTaken) {
                continue;
            }
            if let Some((answer, alone)) = b.answer(&buf[..n], from.port()) {
                let _ = if alone {
                    s.send_to(&answer, from)
                } else {
                    s.send_to(&answer, (bait::MDNS_GROUP, bait::MDNS_PORT))
                };
            }
        }
    }

    fn read_netbios(&mut self) {
        let mut buf = [0u8; 600];
        for _ in 0..32 {
            let Some((_, s)) = &self.netbios else { return };
            let Ok((n, from)) = s.recv_from(&mut buf) else {
                return;
            };
            // Never more than one small answer, and never off the network:
            // no one bounces a flood off us.
            if net::is_private(from.ip())
                && let Some(answer) = self.bait().and_then(|b| b.netbios(&buf[..n]))
            {
                let _ = s.send_to(&answer, from);
            }
        }
    }

    fn say_hello(&mut self, now: u64) {
        let Some(h) = self.hello.as_mut().filter(|h| h.at <= now) else {
            return;
        };
        h.step += 1;
        h.at = now + 1;
        let step = h.step;
        let Some(b) = self.bait() else { return };
        let text = match step {
            1 | 2 => bait::is_it_taken(&b.name),
            _ => b.announce(),
        };
        if let Some((_, s)) = &self.mdns {
            let _ = s.send_to(&text, (bait::MDNS_GROUP, bait::MDNS_PORT));
        }
        if step >= 4 {
            self.hello = None;
        }
    }

    pub fn network_changed(&mut self, cx: &mut Cx) {
        let was = self.net.ip;
        self.read_net();
        if self.state == State::On && was != self.net.ip {
            self.problems
                .retain(|p| !matches!(p, Problem::NoNetwork | Problem::NameTaken));
            self.close_bait(cx);
            self.open_bait(cx);
            if self.net.ip.is_none() && !self.env.any_port {
                self.problem(Problem::NoNetwork);
            }
        }
        if self.net.ip.is_some() {
            self.outbox.retry_now();
        }
        self.tell_router(cx);
        self.arm(cx);
        cx.redraw();
    }

    // Chores: whatever is due, on one timer.

    fn due(&self) -> Option<u64> {
        let now = self.now().steady;
        let sending = self.jobs.values().any(|w| matches!(w, Work::Send { .. }));
        let looking = self.jobs.values().any(|w| matches!(w, Work::Look { .. }));
        [
            self.save_at.map(|t| t.saturating_sub(now)),
            self.detector.due(now),
            self.pace.due(now),
            self.outbox
                .due(now)
                .filter(|_| !sending && self.account.is_some()),
            (!self.asks.is_empty() && !looking).then_some(0),
            self.hello.as_ref().map(|h| h.at.saturating_sub(now)),
            self.held.then_some(1),
            // Coarse: a stranger who idles a little longer costs nothing.
            (!self.conns.is_empty()).then_some(15),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub fn arm(&mut self, cx: &mut Cx) {
        if let Some(s) = self.due() {
            self.arm_in(cx, s);
        }
    }

    fn arm_in(&mut self, cx: &mut Cx, seconds: u64) {
        let at = self.now().steady + seconds;
        if let Some((t, was)) = self.chores {
            if was <= at {
                return;
            }
            cx.cancel(t);
        }
        // A little late beats a little early, which would find nothing due.
        self.chores = Some((cx.after(seconds * 1000 + 20), at));
    }

    /// True when the timer was the engine's.
    pub fn timer(&mut self, t: Timer, cx: &mut Cx) -> bool {
        if self.chores.is_none_or(|(c, _)| c != t) {
            return false;
        }
        self.chores = None;
        let now = self.now().steady;
        if self.held {
            self.hold(cx, false);
        }
        self.say_hello(now);
        for f in self.detector.tick(now) {
            self.found(cx, f);
        }
        let old: Vec<Watch> = self
            .conns
            .iter()
            .filter(|(_, c)| c.last + IDLE <= now || c.since + LONGEST <= now)
            .map(|(w, _)| *w)
            .collect();
        for w in old {
            self.close(cx, w);
        }
        self.look_up(cx);
        for a in self.pace.take(now) {
            self.alert(cx, a);
        }
        self.send(cx);
        if self.save_at.is_some_and(|t| t <= now) {
            self.save();
        }
        self.arm(cx);
        true
    }

    /// Asks one thing about one new device.
    fn look_up(&mut self, cx: &mut Cx) {
        if self.jobs.values().any(|w| matches!(w, Work::Look { .. })) {
            return;
        }
        while let Some((person, ask)) = self.asks.pop_front() {
            let Some(p) = self.book.get(&person) else {
                continue;
            };
            let job = match ask {
                Ask::Maker => {
                    let mac = p.mac.as_deref().and_then(crate::detect::parse_mac);
                    let Some(prefix) = mac.as_ref().and_then(net::maker_prefix) else {
                        continue;
                    };
                    let line = format!("^MA-L,{prefix},");
                    cx.spawn(&["grep", "-m1", "-i", &line, "/usr/share/ieee-data/oui.csv"])
                }
                Ask::Name => cx.spawn(&["getent", "hosts", &p.ip]),
            };
            let line = String::new();
            self.jobs.insert(job, Work::Look { person, ask, line });
            return;
        }
    }

    // Alerts.

    fn alert(&mut self, cx: &mut Cx, a: Alert) {
        let text = match &a {
            Alert::One(key) => match self.book.get(key).filter(|p| p.suspicious()) {
                Some(p) => {
                    cx.post_with(
                        key,
                        &p.title(),
                        &words::short(p),
                        Post {
                            tone: Tone::Critical,
                            count: self.suspicious() as u32,
                            ..Post::default()
                        },
                    );
                    words::alert(p)
                }
                None => return,
            },
            Alert::Crowd(keys) => {
                let n = keys.len() as u32;
                let title = words::count(n, "suspicious device", "suspicious devices");
                cx.post("crowd", &title, "Open Honeypot to see them");
                format!(
                    "{title} at once. Someone may be faking addresses, or a worm is spreading.\n\nOpen Honeypot on the device to see them."
                )
            }
        };
        if self.account.is_some() {
            self.outbox.push(format!("🍯 {text}"));
        }
    }

    /// Takes a new account, or none.
    pub fn connect(&mut self, account: Option<Account>, cx: &mut Cx) {
        self.problems.retain(|p| !matches!(p, Problem::Telegram(_)));
        if account.is_none() {
            self.outbox.clear();
        }
        self.account = account;
        self.arm(cx);
    }

    pub fn test_alert(&mut self, cx: &mut Cx) {
        self.outbox.retry_now();
        self.outbox.push(format!(
            "🍯 This is a test from Honeypot. {} will report here.",
            self.setup.name
        ));
        self.send(cx);
        self.arm(cx);
    }

    fn send(&mut self, cx: &mut Cx) {
        if self.jobs.values().any(|w| matches!(w, Work::Send { .. })) {
            return;
        }
        let now = self.now().steady;
        if let (Some(a), Some(text)) = (&self.account, self.outbox.next(now)) {
            let config = telegram::send_message(a, &text);
            let job = cx.spawn_with_input(&[&self.env.curl, "--config", "-"], config.as_bytes());
            self.jobs.insert(job, Work::Send { out: String::new() });
        }
    }

    fn sent(&mut self, reply: Reply) {
        let now = self.now().steady;
        self.problems.retain(|p| !matches!(p, Problem::Telegram(_)));
        match reply {
            Reply::Ok(_) => self.outbox.sent(),
            Reply::Offline | Reply::Busy => self.outbox.failed(now, None),
            Reply::Slow(s) => self.outbox.failed(now, Some(s)),
            Reply::BadToken => {
                self.outbox.failed(now, Some(3600));
                self.problem(Problem::Telegram("The bot's token no longer works"));
            }
            Reply::NoChat => {
                self.outbox.failed(now, Some(3600));
                self.problem(Problem::Telegram("The bot can't write to you"));
            }
            // Not about to get better: the next alert may.
            Reply::Failed(e) => {
                eprintln!("telegram: {e}");
                self.outbox.sent();
            }
        }
    }

    // Jobs.

    /// True when the job was the engine's.
    pub fn job(&mut self, job: Job, e: JobEvent, cx: &mut Cx) -> bool {
        match (e, self.jobs.get_mut(&job)) {
            (_, None) => return false,
            (JobEvent::Line(l), Some(work)) => match work {
                Work::Look { line, .. } if line.is_empty() => *line = l,
                Work::Send { out } if out.len() < 64 * 1024 => {
                    out.push_str(&l);
                    out.push('\n');
                }
                Work::Tell { out, .. } => {
                    out.push_str(&l);
                    out.push('\n');
                }
                Work::TakeBack => {}
                Work::StopSsh | Work::StartSsh => eprintln!("ssh: {l}"),
                _ => {}
            },
            (JobEvent::Done(code), Some(_)) => match self.jobs.remove(&job) {
                Some(Work::Look { person, ask, line }) => {
                    let own = self
                        .net
                        .ours
                        .iter()
                        .any(|ip| line.starts_with(&ip.to_string()));
                    self.book.edit(&person, |p| match ask {
                        Ask::Maker => p.maker = net::maker_name(&line).or(p.maker.take()),
                        Ask::Name if own => {}
                        Ask::Name => p.net_name = net::host_name(&line).or(p.net_name.take()),
                    });
                    self.save_at.get_or_insert(self.now().steady + SAVE);
                    self.look_up(cx);
                }
                Some(Work::Send { out }) => {
                    self.sent(Reply::read(&out));
                    self.send(cx);
                }
                Some(Work::StopSsh) => {
                    // Stopped while the password was asked for: undo.
                    self.ssh_stopped = code == Some(0);
                    if self.state != State::Starting {
                        if std::mem::take(&mut self.ssh_stopped) {
                            let job = cx.spawn(&self.start_ssh());
                            self.jobs.insert(job, Work::StartSsh);
                        }
                    } else {
                        if !self.ssh_stopped || !self.open_ports(cx, &[Kind::Ssh]).is_empty() {
                            self.problem(Problem::SshStayed);
                        }
                        self.started(cx);
                    }
                }
                Some(Work::Tell { name, link, out }) => {
                    self.told = Told::read(&name, &link, &out);
                    if code != Some(0) || self.told.is_none() {
                        eprintln!("the router's list: nmcli {code:?}\n{out}");
                        self.refused = Some((name, link));
                    }
                    self.tell_router(cx);
                }
                Some(Work::TakeBack) => self.tell_router(cx),
                Some(Work::StartSsh) if code != Some(0) => self.problem(Problem::SshStillOff),
                _ => {}
            },
            _ => {}
        }
        self.arm(cx);
        cx.redraw();
        true
    }

    // The user's own marks.

    pub fn trust(&mut self, key: &str, on: bool, cx: &mut Cx) {
        self.book.edit(key, |p| p.trusted = on);
        if on {
            self.pace.forget(key);
            cx.unpost(key);
        }
        self.save();
    }

    pub fn delete(&mut self, key: &str, cx: &mut Cx) {
        self.book.delete(key);
        self.pace.forget(key);
        self.tries.retain(|(k, _), _| k != key);
        self.lately.retain(|(k, ..), _| k != key);
        cx.unpost(key);
        self.save();
    }

    pub fn rename(&mut self, key: &str, name: &str) {
        let name = crate::bytes::clean(name.trim().as_bytes());
        self.book
            .edit(key, |p| p.name = (!name.is_empty()).then_some(name));
        self.save();
    }
}

fn drain(fd: &OwnedFd) {
    let mut buf = [0u8; 4096];
    // SAFETY: reads a non-blocking fd into a buffer of the length given.
    while unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) } > 0 {}
}

/// The SSH decoy's key, made once: one that changed would give it away.
fn ssh_key(dir: &std::path::Path) -> HostKey {
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join("decoy_ssh_key");
    if let Ok(b) = std::fs::read(&path)
        && let Ok(seed) = <[u8; 32]>::try_from(b)
    {
        return HostKey::from_seed(seed);
    }
    let seed: [u8; 32] = crate::bytes::random();
    let wrote = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut f| f.write_all(&seed));
    if let Err(e) = wrote {
        eprintln!("{}: {e}", path.display());
    }
    HostKey::from_seed(seed)
}
