//! Scans, sweeps and router impostors, from the capture's packets.
//!
//! Pure state over a clock in seconds: the engine feeds it packets and asks
//! it to [`tick`](Detector::tick) when [`due`](Detector::due) says so.

use crate::event::What;
use crate::packet::{Arp, Mac, Probe, SYN};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};

/// Different ports from one source in a minute that make a scan.
const SCAN_FAST: usize = 5;
/// The same in an hour, for a scan that hides by going slowly.
const SCAN_SLOW: usize = 10;
/// Different addresses asked for in a minute that make a sweep.
const SWEEP: usize = 20;
const MINUTE: u64 = 60;
const HOUR: u64 = 3600;
/// Quiet this long ends a burst: what it added up to goes in the log.
const QUIET: u64 = 10;
/// A source quiet this long starts over.
const FORGET: u64 = HOUR;
/// Sources, ports of one and addresses of one kept at a time. Whoever
/// forges more only pushes out the oldest.
const SOURCES_MAX: usize = 256;
const PORTS_MAX: usize = 2000;
const ADDRESSES_MAX: usize = 1024;
/// Ports named in one log line.
const PORTS_SHOWN: usize = 200;

/// Who did it. One of the two is always there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Source {
    pub mac: Option<Mac>,
    pub ip: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub source: Source,
    pub what: What,
    /// A guess at the system, from how it opens a connection.
    pub system: Option<&'static str>,
}

struct Ports {
    mac: Option<Mac>,
    seen: HashMap<u16, u64>,
    /// Not yet in the log, and not opened as a connection either.
    fresh: BTreeSet<u16>,
    /// When the first thing not yet told came, and the latest.
    since: u64,
    news: u64,
    last: u64,
    scanning: bool,
    tool: Option<&'static str>,
    system: Option<&'static str>,
}

struct Asked {
    ip: Ipv4Addr,
    seen: HashMap<Ipv4Addr, u64>,
    /// When the first thing not yet told came, and the latest.
    since: u64,
    news: u64,
    last: u64,
    sweeping: bool,
    told: usize,
}

#[derive(Default)]
pub struct Detector {
    ports: HashMap<IpAddr, Ports>,
    asked: HashMap<Mac, Asked>,
    router: Option<Ipv4Addr>,
    router_mac: Option<Mac>,
    impostors: Vec<Mac>,
}

/// Makes room for one more by dropping the source quiet the longest.
fn make_room<K: Copy + Eq + std::hash::Hash, V>(m: &mut HashMap<K, V>, last: impl Fn(&V) -> u64) {
    if m.len() >= SOURCES_MAX
        && let Some(k) = m.iter().min_by_key(|(_, v)| last(v)).map(|(k, _)| *k)
    {
        m.remove(&k);
    }
}

/// When to say what a burst added up to: once it is quiet, or after a
/// minute of a slow scan that never is.
fn settled(news: u64, since: u64) -> u64 {
    (news + QUIET).min(since + MINUTE)
}

fn within(seen: impl Iterator<Item = u64>, now: u64, span: u64) -> usize {
    seen.filter(|t| t + span > now).count()
}

impl Detector {
    /// The network's router. A new one, or none, forgets the old.
    pub fn set_router(&mut self, ip: Option<Ipv4Addr>, mac: Option<Mac>) {
        if self.router != ip {
            self.router = ip;
            self.router_mac = None;
            self.impostors.clear();
        }
        if self.router_mac.is_none() {
            self.router_mac = mac;
        }
    }

    pub fn router_mac(&self) -> Option<Mac> {
        self.router_mac
    }

    /// Another network: nothing seen on the old one counts.
    pub fn new_network(&mut self) {
        *self = Detector::default();
    }

    pub fn probe(&mut self, now: u64, mac: Option<Mac>, p: &Probe) -> Option<Found> {
        if !self.ports.contains_key(&p.src) {
            make_room(&mut self.ports, |s| s.last);
        }
        let s = self.ports.entry(p.src).or_insert_with(|| Ports {
            mac,
            seen: HashMap::new(),
            fresh: BTreeSet::new(),
            since: now,
            news: now,
            last: now,
            scanning: false,
            tool: None,
            system: None,
        });
        s.last = now;
        s.mac = mac.or(s.mac);
        s.tool = s.tool.or_else(|| tool(p));
        s.system = s.system.or_else(|| system(p));
        if (s.seen.contains_key(&p.port) || s.seen.len() < PORTS_MAX)
            && s.seen.insert(p.port, now).is_none()
        {
            if s.fresh.is_empty() {
                s.since = now;
            }
            s.news = now;
            s.fresh.insert(p.port);
        }
        if s.scanning {
            return None;
        }
        let times = || s.seen.values().copied();
        if within(times(), now, MINUTE) >= SCAN_FAST || within(times(), now, HOUR) >= SCAN_SLOW {
            s.scanning = true;
            return Some(s.scan(p.src));
        }
        None
    }

    /// A connection to `port` was taken: its own events tell the story.
    pub fn connected(&mut self, ip: IpAddr, port: u16) {
        if let Some(s) = self.ports.get_mut(&ip)
            && !s.scanning
        {
            s.fresh.remove(&port);
        }
    }

    pub fn arp(&mut self, now: u64, a: &Arp) -> Option<Found> {
        if a.ip.is_unspecified() {
            return None;
        }
        if self.router == Some(a.ip) {
            return self.router_spoke(a);
        }
        if !a.request || a.target == a.ip || self.router_mac == Some(a.mac) {
            return None;
        }
        if !self.asked.contains_key(&a.mac) {
            make_room(&mut self.asked, |s| s.last);
        }
        let s = self.asked.entry(a.mac).or_insert_with(|| Asked {
            ip: a.ip,
            seen: HashMap::new(),
            since: now,
            news: now,
            last: now,
            sweeping: false,
            told: 0,
        });
        s.ip = a.ip;
        s.last = now;
        // Everyone asks for the router.
        if self.router != Some(a.target)
            && (s.seen.contains_key(&a.target) || s.seen.len() < ADDRESSES_MAX)
        {
            let first = s.seen.len() <= s.told;
            if s.seen.insert(a.target, now).is_none() {
                s.news = now;
                if first {
                    s.since = now;
                }
            }
        }
        if !s.sweeping && within(s.seen.values().copied(), now, MINUTE) >= SWEEP {
            s.sweeping = true;
            return Some(s.sweep(a.mac));
        }
        None
    }

    /// An ARP packet that says it comes from the router.
    fn router_spoke(&mut self, a: &Arp) -> Option<Found> {
        let was = *self.router_mac.get_or_insert(a.mac);
        if was == a.mac || self.impostors.contains(&a.mac) || self.impostors.len() >= 16 {
            return None;
        }
        self.impostors.push(a.mac);
        Some(Found {
            source: Source {
                mac: Some(a.mac),
                // Its own address, if it ever asked for one under it.
                ip: self.asked.get(&a.mac).map(|s| s.ip.into()),
            },
            what: What::Impostor {
                router: a.ip.to_string(),
                was: mac_text(&was),
                now: mac_text(&a.mac),
            },
            system: None,
        })
    }

    /// Seconds until [`tick`](Detector::tick) has something to do, or None.
    pub fn due(&self, now: u64) -> Option<u64> {
        let ports = self.ports.values().filter(|s| !s.fresh.is_empty());
        let asked = self
            .asked
            .values()
            .filter(|s| s.sweeping && s.seen.len() > s.told);
        ports
            .map(|s| settled(s.news, s.since))
            .chain(asked.map(|s| settled(s.news, s.since)))
            .min()
            .map(|at| at.saturating_sub(now))
    }

    /// What the bursts that have gone quiet added up to.
    pub fn tick(&mut self, now: u64) -> Vec<Found> {
        let mut found = Vec::new();
        self.ports.retain(|_, s| s.last + FORGET > now);
        self.asked.retain(|_, s| s.last + FORGET > now);
        for (&ip, s) in &mut self.ports {
            if s.fresh.is_empty() || settled(s.news, s.since) > now {
                continue;
            }
            found.push(if s.scanning {
                s.scan(ip)
            } else {
                let ports = std::mem::take(&mut s.fresh).into_iter().collect();
                s.found(ip, What::Probe { ports })
            });
        }
        for (&mac, s) in &mut self.asked {
            if s.sweeping && s.seen.len() > s.told && settled(s.news, s.since) <= now {
                found.push(s.sweep(mac));
            }
        }
        found
    }
}

impl Ports {
    fn found(&self, ip: IpAddr, what: What) -> Found {
        Found {
            source: Source {
                mac: self.mac,
                ip: Some(ip),
            },
            what,
            system: self.system,
        }
    }

    /// Every port so far: a later line for the same scan replaces the idea
    /// of it the first one gave.
    fn scan(&mut self, ip: IpAddr) -> Found {
        self.fresh.clear();
        let all: BTreeSet<u16> = self.seen.keys().copied().collect();
        let first = self.seen.values().min().copied().unwrap_or(self.last);
        self.found(
            ip,
            What::Scan {
                count: all.len() as u32,
                ports: all.into_iter().take(PORTS_SHOWN).collect(),
                tool: self.tool.map(Into::into),
                seconds: self.news.saturating_sub(first) as u32,
            },
        )
    }
}

impl Asked {
    fn sweep(&mut self, mac: Mac) -> Found {
        self.told = self.seen.len();
        let all: BTreeSet<Ipv4Addr> = self.seen.keys().copied().collect();
        Found {
            source: Source {
                mac: Some(mac),
                ip: Some(self.ip.into()),
            },
            what: What::Sweep {
                addresses: self.told as u32,
                list: all
                    .iter()
                    .take(PORTS_SHOWN)
                    .map(Ipv4Addr::to_string)
                    .collect(),
            },
            system: None,
        }
    }
}

/// Scanners write their packets by hand, and each does it its own way.
fn tool(p: &Probe) -> Option<&'static str> {
    if p.flags & SYN == 0 {
        return Some("nmap, a hidden scan");
    }
    match (p.options.as_slice(), p.window) {
        ([2], w) if w <= 4096 && w % 1024 == 0 => Some("nmap"),
        ([], 1024) => Some("masscan"),
        ([], 65535) => Some("zmap"),
        _ => None,
    }
}

/// The options a system's own connect sends, in its order.
fn system(p: &Probe) -> Option<&'static str> {
    match (p.options.as_slice(), p.ttl) {
        ([2, 4, 8, 1, 3], ..=64) => Some("Linux or Android"),
        ([2, 1, 3, 1, 1, 8, 4, 0, ..], ..=64) => Some("Apple"),
        ([2, 1, 3, 1, 1, 4, ..], 65..=128) => Some("Windows"),
        _ => None,
    }
}

pub fn mac_text(m: &Mac) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

pub fn parse_mac(s: &str) -> Option<Mac> {
    let mut out = [0; 6];
    let mut parts = s.split(':');
    for b in &mut out {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Mac = [2, 0, 0, 0, 0, 0xa];
    const R: Mac = [2, 0, 0, 0, 0, 1];
    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    fn probe(port: u16) -> Probe {
        Probe {
            src: "192.168.1.10".parse().unwrap(),
            dst: "192.168.1.9".parse().unwrap(),
            port,
            flags: SYN,
            ttl: 50,
            window: 1024,
            options: vec![2],
        }
    }

    fn ask(mac: Mac, ip: [u8; 4], target: [u8; 4]) -> Arp {
        Arp {
            request: true,
            mac,
            ip: ip.into(),
            target: target.into(),
        }
    }

    #[test]
    fn a_scan_alarms_once_then_adds_up() {
        let mut d = Detector::default();
        for port in 1..5 {
            assert_eq!(d.probe(100, Some(A), &probe(port)), None);
        }
        let f = d.probe(101, Some(A), &probe(5)).unwrap();
        assert_eq!(f.source.mac, Some(A));
        assert!(matches!(&f.what, What::Scan { count: 5, tool: Some(t), .. } if t == "nmap"));
        for port in 6..1000 {
            assert_eq!(d.probe(102, Some(A), &probe(port)), None);
        }
        assert_eq!(d.due(102), Some(10));
        assert_eq!(d.tick(105), []);
        let f = d.tick(112);
        assert!(matches!(&f[0].what, What::Scan { count: 999, ports, .. } if ports.len() == 200));
        assert_eq!((d.due(112), f.len()), (None, 1));
    }

    #[test]
    fn a_scan_that_never_pauses_is_added_up_each_minute() {
        let mut d = Detector::default();
        let mut told = Vec::new();
        for t in 0..150 {
            d.probe(1000 + t, Some(A), &probe(t as u16 + 1));
            for f in d.tick(1000 + t) {
                if let What::Scan { count, .. } = f.what {
                    told.push(count);
                }
            }
        }
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(told[1] > 120, "{told:?}");
    }

    /// One who keeps talking to a known port doesn't hold the total back.
    #[test]
    fn only_new_ports_keep_a_burst_open() {
        let mut d = Detector::default();
        for port in 1..=40 {
            d.probe(1000, Some(A), &probe(port));
        }
        for t in 1001..1009 {
            d.probe(t, Some(A), &probe(22));
        }
        assert_eq!(d.tick(1000 + QUIET).len(), 1);
    }

    #[test]
    fn a_slow_scan_counts_by_the_hour() {
        let mut d = Detector::default();
        let found: Vec<_> = (0..10u16)
            .filter_map(|i| d.probe(u64::from(i) * 300, None, &probe(i + 1)))
            .collect();
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn a_stray_probe_is_only_noted() {
        let mut d = Detector::default();
        d.probe(1, Some(A), &probe(8009));
        d.probe(1, Some(A), &probe(445));
        d.connected("192.168.1.10".parse().unwrap(), 445);
        assert_eq!(d.tick(20)[0].what, What::Probe { ports: vec![8009] });
        // A retry of the same port says nothing new.
        d.probe(30, Some(A), &probe(8009));
        assert_eq!(d.due(30), None);
    }

    #[test]
    fn a_sweep_is_twenty_addresses_and_never_the_router() {
        let mut d = Detector::default();
        d.set_router(Some(ROUTER), Some(R));
        for i in 0..60 {
            assert_eq!(d.arp(5, &ask(R, [192, 168, 1, 1], [192, 168, 1, i])), None);
        }
        let found: Vec<_> = (1..=40)
            .filter_map(|i| d.arp(5, &ask(A, [192, 168, 1, 10], [192, 168, 1, i])))
            .collect();
        assert_eq!(found.len(), 1);
        assert!(matches!(&found[0].what, What::Sweep { addresses: 20, list } if list.len() == 20));
        // 40 asked for, less the router and itself.
        assert!(matches!(
            d.tick(16)[0].what,
            What::Sweep { addresses: 38, .. }
        ));
    }

    #[test]
    fn a_second_router_alarms_once_until_the_network_changes() {
        let mut d = Detector::default();
        d.set_router(Some(ROUTER), None);
        assert_eq!(d.arp(1, &ask(R, [192, 168, 1, 1], [192, 168, 1, 5])), None);
        d.arp(1, &ask(A, [192, 168, 1, 10], [192, 168, 1, 5]));
        let fake = ask(A, [192, 168, 1, 1], [192, 168, 1, 5]);
        let f = d.arp(2, &fake).unwrap();
        assert_eq!(f.source.ip, Some("192.168.1.10".parse().unwrap()));
        assert!(matches!(&f.what, What::Impostor { now, .. } if now == "02:00:00:00:00:0a"));
        assert_eq!(d.arp(3, &fake), None);
        d.new_network();
        d.set_router(Some(ROUTER), Some(A));
        assert_eq!(d.arp(4, &fake), None);
    }

    #[test]
    fn forged_sources_push_out_the_oldest() {
        let mut d = Detector::default();
        for i in 0..5000u32 {
            let mut p = probe(1);
            p.src = Ipv4Addr::from(i).into();
            d.probe(u64::from(i / 100), None, &p);
            let b = i.to_be_bytes();
            d.arp(1, &ask([2, 0, b[0], b[1], b[2], b[3]], b, [9, 9, 9, 9]));
        }
        assert!(d.ports.len() <= SOURCES_MAX && d.asked.len() <= SOURCES_MAX);
    }

    #[test]
    fn macs_read_back() {
        assert_eq!(parse_mac(&mac_text(&A)), Some(A));
        assert_eq!(parse_mac("02:00"), None);
    }
}
