//! The log: who came, and what each of them did.
//!
//! `people.json` holds one record a person; `log/<key>.jsonl` a line an
//! event. Writes wait in memory for [`flush`](Book::flush), so a flood costs
//! the card one write and not thousands.

use crate::detect::mac_text;
use crate::event::{Event, Weight, What};
use crate::packet::Mac;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// One person's file starts over at this size, with the one before kept.
const FILE_MAX: u64 = 2 * 1024 * 1024;
/// All of them together. The person quiet the longest goes first.
const TOTAL_MAX: u64 = 20 * 1024 * 1024;
const PEOPLE_MAX: usize = 500;
const PORTS_MAX: usize = 32;
/// Events of one person kept in a minute. A password list fired at a decoy
/// is counted past that, not written down.
const PER_MINUTE: u32 = 300;

/// What a person did, added up.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Did {
    pub visits: u32,
    /// The most ports one scan asked for.
    pub scanned: u32,
    /// The most addresses one sweep asked for.
    pub swept: u32,
    pub logins: u32,
    /// A decoy let them in.
    pub inside: bool,
    pub commands: u32,
    pub queries: u32,
    pub attacks: u32,
    pub keys: u32,
    pub impostor: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Person {
    /// Its hardware address in a home network, else its address.
    pub key: String,
    pub ip: String,
    pub mac: Option<String>,
    /// Who made the hardware.
    pub maker: Option<String>,
    /// What the router calls it.
    pub net_name: Option<String>,
    /// What the user calls it.
    pub name: Option<String>,
    pub system: Option<String>,
    /// Came in from the internet, past the router.
    pub outside: bool,
    pub trusted: bool,
    pub weight: Weight,
    pub first: u64,
    pub last: u64,
    /// Last saved event's in-memory revision, independent of the wall clock.
    #[serde(skip)]
    pub log_revision: u32,
    /// Decoy ports it opened, in the order it did.
    pub ports: Vec<u16>,
    pub did: Did,
    /// Looks and alarms by half hour, for the last day.
    pub busy: BTreeMap<u64, (u32, u32)>,
}

impl Person {
    /// What to call it: the user's name, the router's, the maker, or the
    /// address.
    pub fn title(&self) -> String {
        let made = || self.maker.as_ref().map(|m| format!("{m} device"));
        self.name
            .clone()
            .or_else(|| self.net_name.clone())
            .or_else(made)
            .unwrap_or_else(|| self.ip.clone())
    }

    pub fn suspicious(&self) -> bool {
        self.weight == Weight::Alarm && !self.trusted
    }

    fn add(&mut self, e: &Event) {
        let up = |n: &mut u32| *n = n.saturating_add(1);
        let d = &mut self.did;
        match &e.what {
            What::Visit => up(&mut d.visits),
            What::Login { inside, .. } => {
                up(&mut d.logins);
                d.inside |= inside;
            }
            What::Key { .. } => up(&mut d.keys),
            What::Command { .. } => up(&mut d.commands),
            What::Query { .. } | What::Database { .. } => up(&mut d.queries),
            What::Attack { .. } => up(&mut d.attacks),
            What::Scan { count, .. } => d.scanned = d.scanned.max(*count),
            What::Sweep { addresses, .. } => d.swept = d.swept.max(*addresses),
            What::Impostor { .. } => d.impostor = true,
            What::Client { .. }
            | What::Request { .. }
            | What::Probe { .. }
            | What::Skipped { .. }
            | What::Raw { .. } => {}
        }
        let slot = e.at / SLOT;
        let n = self.busy.entry(slot).or_default();
        up(match e.what.weight() {
            Weight::Alarm => &mut n.1,
            Weight::Look => &mut n.0,
        });
        // A clock set back must not keep slots from the future for ever.
        self.busy
            .retain(|s, _| (slot.saturating_sub(SLOTS as u64)..=slot).contains(s));
        self.last = self.last.max(e.at);
        self.weight = self.weight.max(e.what.weight());
        if e.port != 0 && !self.ports.contains(&e.port) && self.ports.len() < PORTS_MAX {
            self.ports.push(e.port);
        }
    }
}

/// Who an event is from, as far as the network says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Who {
    pub ip: Option<IpAddr>,
    pub mac: Option<Mac>,
    pub outside: bool,
}

impl Who {
    /// None when nothing names it.
    fn key(&self) -> Option<String> {
        match (self.mac, self.ip) {
            (Some(m), _) => Some(mac_text(&m).replace(':', "")),
            (None, Some(ip)) => Some(ip.to_canonical().to_string().replace(['.', ':', '%'], "-")),
            (None, None) => None,
        }
    }
}

struct Pace {
    minute: u64,
    kept: u32,
    skipped: u32,
}

pub struct Book {
    dir: PathBuf,
    people: Vec<Person>,
    /// Lines not yet written, by key.
    waiting: HashMap<String, String>,
    pace: HashMap<String, Pace>,
    dirty: bool,
    /// Events since the app opened, so a page can tell there is news.
    pub recorded: u32,
}

/// The dashboard's graph: a day in half hours.
const SLOT: u64 = 1800;
pub const SLOTS: usize = 48;

impl Book {
    pub fn empty() -> Book {
        Book {
            dir: PathBuf::new(),
            people: Vec::new(),
            waiting: HashMap::new(),
            pace: HashMap::new(),
            dirty: false,
            recorded: 0,
        }
    }

    /// Reads what is there. A damaged file starts an empty book, and the
    /// damaged one stays beside it.
    pub fn open(dir: &Path) -> Book {
        let path = dir.join("people.json");
        let people = match fs::read(&path) {
            Ok(b) => serde_json::from_slice::<Vec<Person>>(&b).unwrap_or_else(|e| {
                eprintln!("{}: {e}", path.display());
                let _ = fs::rename(&path, dir.join("people.json.bad"));
                Vec::new()
            }),
            Err(_) => Vec::new(),
        };
        Book {
            dir: dir.to_path_buf(),
            people: people.into_iter().filter(|p| safe(&p.key)).collect(),
            ..Book::empty()
        }
    }

    /// Looks and alarms in each half hour of the last day, oldest first.
    /// Added up from the people, so whoever is deleted leaves the graph too.
    pub fn activity(&self, now: u64) -> [(u32, u32); SLOTS] {
        let last = now / SLOT;
        std::array::from_fn(|i| {
            let slot = (last + 1 + i as u64).saturating_sub(SLOTS as u64);
            let all = self.people.iter().filter_map(|p| {
                let &(looks, alarms) = p.busy.get(&slot)?;
                Some(if p.trusted {
                    (looks.saturating_add(alarms), 0)
                } else {
                    (looks, alarms)
                })
            });
            all.fold((0u32, 0u32), |a, b| {
                (a.0.saturating_add(b.0), a.1.saturating_add(b.1))
            })
        })
    }

    pub fn people(&self) -> &[Person] {
        &self.people
    }

    pub fn get(&self, key: &str) -> Option<&Person> {
        self.people.iter().find(|p| p.key == key)
    }

    /// The suspicious first, then the newest.
    pub fn by_interest(&self) -> Vec<&Person> {
        let mut all: Vec<&Person> = self.people.iter().collect();
        all.sort_by_key(|p| (std::cmp::Reverse(p.suspicious()), std::cmp::Reverse(p.last)));
        all
    }

    /// Finds or makes the person's record. Says whether it is new.
    pub fn meet(&mut self, who: &Who, at: u64) -> Option<(String, bool)> {
        let key = who.key()?;
        let ip = who.ip.map(|ip| ip.to_canonical().to_string());
        if let Some(p) = self.people.iter_mut().find(|p| p.key == key) {
            if let Some(ip) = ip
                && p.ip != ip
            {
                // An IPv4 address is the one people know a device by.
                if p.ip.is_empty() || p.ip.contains(':') || !ip.contains(':') {
                    p.ip = ip;
                    self.dirty = true;
                }
            }
            return Some((key, false));
        }
        if self.people.len() >= PEOPLE_MAX {
            self.forget_oldest();
        }
        self.people.push(Person {
            key: key.clone(),
            ip: ip.unwrap_or_default(),
            mac: who.mac.as_ref().map(mac_text),
            outside: who.outside,
            first: at,
            last: at,
            ..Person::default()
        });
        self.dirty = true;
        Some((key, true))
    }

    pub fn record(&mut self, key: &str, e: &Event) {
        let Some(p) = self.people.iter_mut().find(|p| p.key == key) else {
            return;
        };
        p.add(e);
        self.recorded = self.recorded.wrapping_add(1);
        self.dirty = true;
        let pace = self.pace.entry(key.into()).or_insert(Pace {
            minute: 0,
            kept: 0,
            skipped: 0,
        });
        let line = |e: &Event| serde_json::to_string(e).unwrap_or_default() + "\n";
        let out = self.waiting.entry(key.into()).or_default();
        if pace.minute != e.at / 60 {
            if pace.skipped > 0 {
                let what = What::Skipped {
                    count: pace.skipped,
                };
                out.push_str(&line(&Event {
                    at: e.at,
                    port: 0,
                    from: String::new(),
                    what,
                }));
            }
            *pace = Pace {
                minute: e.at / 60,
                kept: 0,
                skipped: 0,
            };
        }
        // An alarm of a new kind is never the one left out.
        let rare = matches!(
            e.what,
            What::Scan { .. } | What::Sweep { .. } | What::Impostor { .. }
        );
        if pace.kept < PER_MINUTE || rare {
            pace.kept += 1;
            out.push_str(&line(e));
            p.log_revision = self.recorded;
        } else {
            pace.skipped += 1;
        }
    }

    /// Changes a record from outside the log: a name, a maker, trust.
    pub fn edit(&mut self, key: &str, f: impl FnOnce(&mut Person)) {
        if let Some(p) = self.people.iter_mut().find(|p| p.key == key) {
            f(p);
            self.dirty = true;
        }
    }

    pub fn dirty(&self) -> bool {
        self.dirty
    }

    fn log(&self, key: &str) -> PathBuf {
        self.dir.join("log").join(format!("{key}.jsonl"))
    }

    fn older(&self, key: &str) -> PathBuf {
        self.dir.join("log").join(format!("{key}.old.jsonl"))
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        fs::create_dir_all(self.dir.join("log"))?;
        for (key, text) in std::mem::take(&mut self.waiting) {
            if text.is_empty() {
                continue;
            }
            let path = self.log(&key);
            if size(&path) + text.len() as u64 > FILE_MAX {
                let _ = fs::rename(&path, self.older(&key));
            }
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)?
                .write_all(text.as_bytes())?;
        }
        while self.total() > TOTAL_MAX && self.people.len() > 1 {
            self.forget_oldest();
        }
        if self.total() > TOTAL_MAX
            && let Some(p) = self.people.first()
        {
            let _ = fs::remove_file(self.older(&p.key));
        }
        let new = self.dir.join("people.json.new");
        fs::write(&new, serde_json::to_vec(&self.people)?)?;
        fs::rename(&new, self.dir.join("people.json"))?;
        self.dirty = false;
        Ok(())
    }

    fn total(&self) -> u64 {
        self.people
            .iter()
            .map(|p| size(&self.log(&p.key)) + size(&self.older(&p.key)))
            .sum()
    }

    /// Drops the record that matters least: one with no name or trust the
    /// user gave it, nothing alarming, and quiet the longest.
    fn forget_oldest(&mut self) {
        let least = self
            .people
            .iter()
            .min_by_key(|p| (p.name.is_some() || p.trusted, p.weight, p.last))
            .map(|p| p.key.clone());
        if let Some(key) = least {
            self.delete(&key);
        }
    }

    pub fn delete(&mut self, key: &str) {
        self.people.retain(|p| p.key != key);
        self.waiting.remove(key);
        self.pace.remove(key);
        if safe(key) {
            let _ = fs::remove_file(self.log(key));
            let _ = fs::remove_file(self.older(key));
        }
        self.dirty = true;
    }

    pub fn clear(&mut self) {
        for key in self
            .people
            .iter()
            .map(|p| p.key.clone())
            .collect::<Vec<_>>()
        {
            self.delete(&key);
        }
    }

    /// What a person did, oldest first, at most the last `max` events.
    pub fn timeline(&self, key: &str, max: usize) -> Vec<Event> {
        let mut all = Vec::new();
        for path in [self.older(key), self.log(key)] {
            if let Ok(b) = fs::read(path) {
                // A line cut by a power loss is skipped.
                all.extend(
                    b.split(|&c| c == b'\n')
                        .filter_map(|l| serde_json::from_slice(l).ok()),
                );
            }
        }
        if let Some(w) = self.waiting.get(key) {
            all.extend(w.lines().filter_map(|l| serde_json::from_str(l).ok()));
        }
        let cut = all.len().saturating_sub(max);
        all.drain(..cut);
        all
    }
}

fn size(p: &Path) -> u64 {
    fs::metadata(p).map_or(0, |m| m.len())
}

/// A key names a file and a notice, so one from disk is checked first.
fn safe(key: &str) -> bool {
    !key.is_empty() && key.len() < 64 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A folder of its own, gone with the test.
    pub struct Scratch(pub PathBuf);

    impl Scratch {
        pub fn new(name: &str) -> Scratch {
            let p = std::env::temp_dir().join(format!("honeypot-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Scratch(p)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn who(last: u8) -> Who {
        Who {
            ip: Some(IpAddr::from([192, 168, 1, last])),
            mac: Some([2, 0, 0, 0, 0, last]),
            outside: false,
        }
    }

    fn login(at: u64) -> Event {
        Event {
            at,
            port: 22,
            from: String::new(),
            what: What::Login {
                user: "root".into(),
                password: Some("x".into()),
                scrambled: None,
                inside: false,
            },
        }
    }

    #[test]
    fn the_book_reads_back_what_it_wrote() {
        let s = Scratch::new("book");
        let mut b = Book::open(&s.0);
        let (key, new) = b.meet(&who(5), 100).unwrap();
        assert!(new && !b.meet(&who(5), 101).unwrap().1);
        b.record(
            &key,
            &Event {
                at: 100,
                port: 22,
                from: String::new(),
                what: What::Visit,
            },
        );
        b.record(&key, &login(101));
        b.edit(&key, |p| p.name = Some("Camera".into()));
        assert_eq!(b.timeline(&key, 10).len(), 2);
        b.flush().unwrap();
        b.record(&key, &login(102));
        b.flush().unwrap();

        let b = Book::open(&s.0);
        let p = b.get(&key).unwrap();
        assert_eq!(
            (p.title().as_str(), p.did.logins, p.last),
            ("Camera", 2, 102)
        );
        assert_eq!((p.ports.as_slice(), p.first), ([22].as_slice(), 100));
        assert!(p.suspicious());
        let t = b.timeline(&key, 2);
        assert_eq!(t, [login(101), login(102)]);
    }

    #[test]
    fn log_revision_tracks_kept_events_of_one_person() {
        let dir = Scratch::new("log-revision");
        let mut b = Book::open(&dir.0);
        let at = 1_000_000;
        let (a, _) = b.meet(&who(7), at).unwrap();
        let (other, _) = b.meet(&who(8), at).unwrap();
        b.record(&a, &login(at));
        let first = b.get(&a).unwrap().log_revision;
        b.record(&other, &login(at));
        assert_eq!(b.get(&a).unwrap().log_revision, first);

        for _ in 1..PER_MINUTE {
            b.record(&a, &login(at));
        }
        let kept = b.get(&a).unwrap().log_revision;
        assert_ne!(kept, first);
        b.record(&a, &login(at));
        assert_eq!(b.get(&a).unwrap().log_revision, kept);
        assert_eq!(b.timeline(&a, 500).len(), PER_MINUTE as usize);

        b.flush().unwrap();
        let mut b = Book::open(&dir.0);
        assert_eq!(b.get(&a).unwrap().log_revision, 0);
        b.record(&a, &login(at));
        assert_ne!(b.get(&a).unwrap().log_revision, 0);
        assert_eq!(b.timeline(&a, 500).len(), PER_MINUTE as usize + 1);
    }

    #[test]
    fn the_graph_goes_with_the_log() {
        let dir = Scratch::new("graph");
        let mut b = Book::open(&dir.0);
        let at = 1_000_000;
        for n in [7, 8] {
            let (key, _) = b.meet(&who(n), at).unwrap();
            b.record(&key, &login(at));
        }
        let alarms = |b: &Book| b.activity(at).iter().map(|s| s.1).sum::<u32>();
        assert_eq!(alarms(&b), 2);
        let key = b.people()[0].key.clone();
        b.edit(&key, |p| p.trusted = true);
        assert_eq!(alarms(&b), 1);
        b.delete(&key);
        b.flush().unwrap();
        let mut b = Book::open(&dir.0);
        assert_eq!(alarms(&b), 1);
        b.clear();
        assert_eq!(b.activity(at), [(0, 0); SLOTS]);
    }

    #[test]
    fn a_flood_is_counted_and_not_kept() {
        let s = Scratch::new("flood");
        let mut b = Book::open(&s.0);
        let (key, _) = b.meet(&who(5), 60).unwrap();
        for _ in 0..5000 {
            b.record(&key, &login(61));
        }
        b.record(&key, &login(121));
        let t = b.timeline(&key, 9999);
        assert_eq!(t.len(), 302);
        assert_eq!(t[300].what, What::Skipped { count: 4700 });
        assert_eq!(b.get(&key).unwrap().did.logins, 5001);
    }

    #[test]
    fn files_and_people_stay_within_bounds() {
        let s = Scratch::new("bounds");
        let mut b = Book::open(&s.0);
        let big = |at| Event {
            at,
            port: 23,
            from: String::new(),
            what: What::raw(&[b'a'; 60_000]),
        };
        for i in 0..14 {
            let (key, _) = b.meet(&who(i), u64::from(i)).unwrap();
            for n in 0..50 {
                b.record(&key, &big(u64::from(i) + n * 60));
                b.flush().unwrap();
            }
        }
        assert!(b.total() <= TOTAL_MAX);
        assert!(b.get("02000000000d").is_some() && b.get("020000000000").is_none());
        let files = fs::read_dir(s.0.join("log")).unwrap();
        assert!(
            files
                .flatten()
                .all(|f| f.metadata().unwrap().len() <= FILE_MAX)
        );

        for i in 0..2000u32 {
            b.meet(
                &Who {
                    ip: Some(std::net::Ipv4Addr::from(i).into()),
                    mac: None,
                    outside: true,
                },
                9,
            );
        }
        assert_eq!(b.people().len(), PEOPLE_MAX);
    }

    #[test]
    fn the_users_own_marks_outlast_the_rest() {
        let s = Scratch::new("marks");
        let mut b = Book::open(&s.0);
        let (key, _) = b.meet(&who(1), 0).unwrap();
        b.edit(&key, |p| p.trusted = true);
        for i in 0..2000u32 {
            b.meet(
                &Who {
                    ip: Some(std::net::Ipv4Addr::from(i).into()),
                    mac: None,
                    outside: true,
                },
                9,
            );
        }
        assert!(b.get(&key).is_some_and(|p| !p.suspicious()));
    }

    #[test]
    fn a_damaged_or_hostile_file_does_no_harm() {
        let s = Scratch::new("damaged");
        fs::write(s.0.join("people.json"), b"[{\"key\":").unwrap();
        assert!(Book::open(&s.0).people().is_empty());
        assert!(s.0.join("people.json.bad").exists());
        fs::write(
            s.0.join("people.json"),
            br#"[{"key":"../../x"},{"key":"ok"}]"#,
        )
        .unwrap();
        assert_eq!(Book::open(&s.0).people().len(), 1);
    }

    #[test]
    fn ipv6_and_ipv4_of_one_device_are_one_person() {
        let s = Scratch::new("v6");
        let mut b = Book::open(&s.0);
        let mut w = who(7);
        w.ip = Some("fe80::7".parse().unwrap());
        let (a, _) = b.meet(&w, 1).unwrap();
        b.meet(&who(7), 2);
        b.meet(&w, 3);
        assert_eq!(b.get(&a).unwrap().ip, "192.168.1.7");
        let mapped = Who {
            ip: Some("::ffff:1.2.3.4".parse().unwrap()),
            mac: None,
            outside: true,
        };
        assert_eq!(b.meet(&mapped, 4).unwrap().0, "1-2-3-4");
    }
}
