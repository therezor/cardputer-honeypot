//! The bait name on the local network: mDNS, which Finder, phones and Linux
//! browse, and NetBIOS, which Windows and scanners ask. Packets in, packets
//! out; the engine owns the sockets.

use crate::bytes::Reader;
use crate::decoy::Kind;
use std::net::Ipv4Addr;

pub const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
pub const NBNS_PORT: u16 = 137;

/// Windows cuts a name here, so the bait stops here everywhere.
pub const NAME_MAX: usize = 15;

/// Whether every place the bait shows takes the name: letters, digits and
/// inner hyphens, with a letter among them.
pub fn name_ok(name: &str) -> bool {
    (1..=NAME_MAX).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name.bytes().any(|b| b.is_ascii_alphabetic())
}

const A: u16 = 1;
const PTR: u16 = 12;
const TXT: u16 = 16;
const SRV: u16 = 33;
const ANY: u16 = 255;
const IN: u16 = 1;
/// "Forget what you knew", on an answer; "answer me alone", on a question.
const TOP: u16 = 0x8000;
const RESPONSE: u16 = 0x8400;
/// Seconds a neighbour keeps an answer. Short: the bait goes when we do.
const TTL: u32 = 120;

/// The service a decoy shows up as, for those people browse for.
fn service(kind: Kind) -> Option<&'static str> {
    Some(match kind {
        Kind::Ftp => "_ftp._tcp.local",
        Kind::Ssh => "_ssh._tcp.local",
        Kind::Telnet => "_telnet._tcp.local",
        Kind::Web => "_http._tcp.local",
        Kind::Smb => "_smb._tcp.local",
        Kind::Vnc => "_rfb._tcp.local",
        _ => return None,
    })
}

const BROWSE: &str = "_services._dns-sd._udp.local";

struct Record {
    name: String,
    kind: u16,
    /// Shared records have many owners; the rest are ours alone.
    shared: bool,
    data: Vec<u8>,
}

/// What the device says it is.
#[derive(Clone, Debug)]
pub struct Bait {
    pub name: String,
    pub ip: Ipv4Addr,
    pub decoys: Vec<Kind>,
}

fn put_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        let label = &label.as_bytes()[..label.len().min(63)];
        out.push(label.len() as u8);
        out.extend(label);
    }
    out.push(0);
}

/// A DNS name in lower case, following pointers backwards a few times.
fn name<'a>(whole: &'a [u8], r: &mut Reader<'a>) -> Option<String> {
    let mut out = String::new();
    let mut far: Option<Reader> = None;
    for _ in 0..64 {
        let r = far.as_mut().unwrap_or(r);
        let n = r.u8()?;
        match n {
            0 => return Some(out),
            1..=63 => {
                if !out.is_empty() {
                    out.push('.');
                }
                let label = r.take(n.into())?;
                out.push_str(&String::from_utf8_lossy(label).to_lowercase());
            }
            0xc0.. => {
                let at = usize::from(n & 0x3f) << 8 | usize::from(r.u8()?);
                far = Some(Reader::new(whole.get(at..)?));
            }
            _ => return None,
        }
    }
    None
}

impl Bait {
    fn host(&self) -> String {
        format!("{}.local", self.name)
    }

    fn records(&self) -> Vec<Record> {
        let mut all = vec![Record {
            name: self.host(),
            kind: A,
            shared: false,
            data: self.ip.octets().to_vec(),
        }];
        for (kind, service) in self.decoys.iter().filter_map(|k| Some((k, service(*k)?))) {
            let instance = format!("{}.{service}", self.name);
            let named = |n: &str| {
                let mut d = Vec::new();
                put_name(&mut d, n);
                d
            };
            let mut srv = vec![0; 4];
            srv.extend(kind.port().to_be_bytes());
            put_name(&mut srv, &self.host());
            for (name, kind, shared, data) in [
                (BROWSE.to_string(), PTR, true, named(service)),
                (service.to_string(), PTR, true, named(&instance)),
                (instance.clone(), SRV, false, srv),
                (instance, TXT, false, vec![0]),
            ] {
                all.push(Record {
                    name,
                    kind,
                    shared,
                    data,
                });
            }
        }
        all
    }

    /// Everything at once, unasked: hello, or goodbye with `ttl` 0.
    fn all(&self, ttl: u32) -> Vec<u8> {
        message(
            0,
            &[],
            &self.records().iter().collect::<Vec<_>>(),
            ttl,
            true,
        )
    }

    pub fn announce(&self) -> Vec<u8> {
        self.all(TTL)
    }

    pub fn goodbye(&self) -> Vec<u8> {
        self.all(0)
    }

    /// The answer to an mDNS question, and whether it goes to the asker
    /// alone. None when none of it is ours.
    pub fn answer(&self, packet: &[u8], from_port: u16) -> Option<(Vec<u8>, bool)> {
        let mut r = Reader::new(packet);
        let id = r.be16()?;
        if r.be16()? & 0x8000 != 0 {
            return None;
        }
        let count = r.be16()?;
        r.take(6)?;
        let ours = self.records();
        let mut say: Vec<&Record> = Vec::new();
        let mut alone = true;
        let mut asked = Vec::new();
        for _ in 0..count.min(32) {
            let start = packet.len() - r.left();
            let name = name(packet, &mut r)?;
            let (kind, class) = (r.be16()?, r.be16()?);
            alone &= class & TOP != 0;
            let mut hit = false;
            for rec in &ours {
                if rec.name.eq_ignore_ascii_case(&name) && (kind == ANY || kind == rec.kind) {
                    hit = true;
                    if !say.iter().any(|s| std::ptr::eq(*s, rec)) {
                        say.push(rec);
                    }
                }
            }
            if hit {
                asked.push(&packet[start..packet.len() - r.left()]);
            }
        }
        if say.is_empty() {
            return None;
        }
        // An asker off port 5353 is a plain DNS client: it wants its own
        // id and question back.
        let plain = from_port != MDNS_PORT;
        let questions: &[&[u8]] = if plain { &asked } else { &[] };
        let id = if plain { id } else { 0 };
        Some((message(id, questions, &say, TTL, !plain), alone || plain))
    }
}

fn message(id: u16, questions: &[&[u8]], records: &[&Record], ttl: u32, flush: bool) -> Vec<u8> {
    let mut m = Vec::new();
    for v in [
        id,
        RESPONSE,
        questions.len() as u16,
        records.len() as u16,
        0,
        0,
    ] {
        m.extend(v.to_be_bytes());
    }
    for q in questions {
        m.extend(*q);
    }
    for r in records {
        put_name(&mut m, &r.name);
        m.extend(r.kind.to_be_bytes());
        let class = if flush && !r.shared { IN | TOP } else { IN };
        m.extend(class.to_be_bytes());
        m.extend(ttl.to_be_bytes());
        m.extend((r.data.len() as u16).to_be_bytes());
        m.extend(&r.data);
    }
    m
}

/// Asks whether anyone already has the name.
pub fn is_it_taken(bait: &str) -> Vec<u8> {
    let mut m = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    put_name(&mut m, &format!("{bait}.local"));
    m.extend(ANY.to_be_bytes());
    m.extend((IN | TOP).to_be_bytes());
    m
}

/// Whether an mDNS packet says another device, not `me`, has the name.
pub fn says_taken(packet: &[u8], bait: &str, me: Ipv4Addr) -> bool {
    let read = || {
        let mut r = Reader::new(packet);
        r.be16()?;
        if r.be16()? & 0x8000 == 0 {
            return None;
        }
        let questions = r.be16()?;
        let records = u32::from(r.be16()?) + u32::from(r.be16()?) + u32::from(r.be16()?);
        for _ in 0..questions.min(32) {
            name(packet, &mut r)?;
            r.take(4)?;
        }
        for _ in 0..records.min(64) {
            let who = name(packet, &mut r)?;
            let kind = r.be16()?;
            r.be16()?;
            let ttl = r.be32()?;
            let n = r.be16()?;
            let data = r.take(n.into())?;
            let host = who.eq_ignore_ascii_case(&format!("{bait}.local"));
            if host && ttl > 0 && kind == A && data != me.octets() {
                return Some(());
            }
        }
        None
    };
    read().is_some()
}

/// NetBIOS packs each half-byte of a padded name into a letter.
fn netbios(name: &str, suffix: u8) -> [u8; 32] {
    let mut plain = [b' '; 16];
    if name == "*" {
        plain = [0; 16];
    }
    for (to, b) in plain.iter_mut().zip(name.bytes().take(NAME_MAX)) {
        *to = b.to_ascii_uppercase();
    }
    plain[15] = if name == "*" { 0 } else { suffix };
    let mut out = [0; 32];
    for (i, b) in plain.iter().enumerate() {
        out[i * 2] = b'A' + (b >> 4);
        out[i * 2 + 1] = b'A' + (b & 15);
    }
    out
}

const GROUP: &str = "WORKGROUP";

impl Bait {
    /// The answer to a NetBIOS question: "who is NAME?" or "what are your
    /// names?", which `nbtscan` and nmap ask.
    pub fn netbios(&self, packet: &[u8]) -> Option<Vec<u8>> {
        const NB: u16 = 0x20;
        const NBSTAT: u16 = 0x21;
        let mut r = Reader::new(packet);
        let id = r.be16()?;
        // A query, and one question.
        if r.be16()? & 0xf800 != 0 || r.be16()? != 1 {
            return None;
        }
        r.take(6)?;
        if r.u8()? != 32 {
            return None;
        }
        let asked: [u8; 32] = r.array()?;
        if r.u8()? != 0 {
            return None;
        }
        let kind = r.be16()?;
        let mine = [0u8, 0x20].map(|s| netbios(&self.name, s));
        let data = match kind {
            NB if mine.contains(&asked) => {
                let mut d = vec![0, 0];
                d.extend(self.ip.octets());
                d
            }
            NBSTAT if asked == netbios("*", 0) || mine.contains(&asked) => {
                let mut d = vec![3];
                for (name, suffix, flags) in [
                    (self.name.as_str(), 0u8, 4u8),
                    (GROUP, 0, 0x84),
                    (self.name.as_str(), 0x20, 4),
                ] {
                    let mut plain = [b' '; 15];
                    for (to, b) in plain.iter_mut().zip(name.bytes()) {
                        *to = b.to_ascii_uppercase();
                    }
                    d.extend(plain);
                    d.extend([suffix, flags, 0]);
                }
                // Statistics, all zero, hardware address included.
                d.extend([0; 46]);
                d
            }
            _ => return None,
        };
        let mut m = id.to_be_bytes().to_vec();
        m.extend([0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 32]);
        m.extend(asked);
        m.push(0);
        m.extend(kind.to_be_bytes());
        m.extend(IN.to_be_bytes());
        m.extend(TTL.to_be_bytes());
        m.extend((data.len() as u16).to_be_bytes());
        m.extend(data);
        Some(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bait() -> Bait {
        Bait {
            name: "NAS-BACKUP".into(),
            ip: Ipv4Addr::new(192, 168, 1, 9),
            decoys: vec![Kind::Smb, Kind::Web, Kind::Mysql],
        }
    }

    fn question(name: &str, kind: u16, class: u16) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        put_name(&mut m, name);
        m.extend(kind.to_be_bytes());
        m.extend(class.to_be_bytes());
        m
    }

    #[test]
    fn answers_for_its_name_and_services() {
        let b = bait();
        let (m, alone) = b
            .answer(&question("nas-backup.local", A, IN), 5353)
            .unwrap();
        assert!(!alone);
        assert_eq!(m[..8], [0, 0, 0x84, 0, 0, 0, 0, 1]);
        assert!(m.ends_with(&[192, 168, 1, 9]));
        let (m, _) = b
            .answer(&question("_smb._tcp.local", PTR, IN), 5353)
            .unwrap();
        assert!(m.windows(10).any(|w| w == b"NAS-BACKUP"));
        assert!(
            b.answer(&question("_ssh._tcp.local", PTR, IN), 5353)
                .is_none()
        );
        assert!(b.answer(&question("other.local", A, IN), 5353).is_none());
        // Its own announcement asks nothing.
        assert!(b.answer(&b.announce(), 5353).is_none());
    }

    #[test]
    fn a_plain_dns_client_gets_its_id_and_question_back() {
        let q = question("NAS-BACKUP.local", A, IN);
        let (m, alone) = bait().answer(&q, 40000).unwrap();
        assert!(alone);
        assert_eq!(m[..8], [0x12, 0x34, 0x84, 0, 0, 1, 0, 1]);
        assert_eq!(m[12..q.len()], q[12..]);
        assert!(
            bait()
                .answer(&question("nas-backup.local", A, IN | TOP), 5353)
                .unwrap()
                .1
        );
    }

    #[test]
    fn sees_when_the_name_is_taken() {
        let b = bait();
        let other = Ipv4Addr::new(192, 168, 1, 50);
        assert!(says_taken(&b.announce(), "nas-backup", other));
        assert!(!says_taken(&b.announce(), "NAS-BACKUP", b.ip));
        assert!(!says_taken(&b.announce(), "FINANCE-DB", other));
        assert!(!says_taken(&b.goodbye(), "NAS-BACKUP", other));
        assert!(!says_taken(&is_it_taken("NAS-BACKUP"), "NAS-BACKUP", other));
        assert!(b.answer(&is_it_taken("NAS-BACKUP"), 5353).is_some());
    }

    #[test]
    fn answers_windows_and_nbtscan() {
        let ask = |name: [u8; 32], kind: u8| {
            let mut m = vec![7, 7, 1, 0x10, 0, 1, 0, 0, 0, 0, 0, 0, 32];
            m.extend(name);
            m.extend([0, 0, kind, 0, 1]);
            m
        };
        let b = bait();
        let m = b.netbios(&ask(netbios("nas-backup", 0x20), 0x20)).unwrap();
        assert!(m.starts_with(&[7, 7, 0x84]) && m.ends_with(&[192, 168, 1, 9]));
        let m = b.netbios(&ask(netbios("*", 0), 0x21)).unwrap();
        assert!(m.windows(15).any(|w| w == b"WORKGROUP      "));
        assert!(b.netbios(&ask(netbios("PRINTER", 0), 0x20)).is_none());
    }

    #[test]
    fn names_are_ones_a_network_takes() {
        for good in ["NAS-BACKUP", "a", "SQL-PROD-01"] {
            assert!(name_ok(good), "{good}");
        }
        for bad in ["", "-A", "A-", "1234", "MY NAS", "ABCDEFGHIJKLMNOP", "É"] {
            assert!(!name_ok(bad), "{bad}");
        }
    }

    /// Pointer loops, cuts and flips end in an answer or nothing.
    #[test]
    fn hostile_packets_never_hang_or_panic() {
        let b = bait();
        let mut looped = question("x", A, IN);
        looped.splice(12..15, [0xc0, 12]);
        assert!(b.answer(&looped, 5353).is_none());
        for whole in [b.announce(), question("nas-backup.local", ANY, IN)] {
            for cut in 0..whole.len() {
                for v in [0u8, 1, 0x3f, 0xc0, 0xff] {
                    let mut m = whole[..cut].to_vec();
                    if let Some(at) = m.last_mut() {
                        *at = v;
                    }
                    b.answer(&m, 5353);
                    b.netbios(&m);
                    says_taken(&m, "NAS-BACKUP", b.ip);
                }
            }
        }
    }
}
