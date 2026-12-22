//! The capture: which packets the kernel hands over, and reading them.
//!
//! The helper opens one packet socket, sets [`filter`] on it, locks it and
//! passes it to the app. The filter keeps connection attempts to this device
//! and ARP, cut to [`SNAP`] bytes, so no one's traffic is in reach.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An IP header, a TCP header and its options.
pub const SNAP: u32 = 128;

pub const ETH_ARP: u16 = 0x0806;
pub const ETH_IP: u16 = 0x0800;
pub const ETH_IPV6: u16 = 0x86dd;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;
pub const URG: u8 = 0x20;

/// One classic BPF instruction, as `sock_filter` lays it out.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const LD_W: u16 = 0x20;
const LD_H: u16 = 0x28;
const LD_B: u16 = 0x30;
const LDX_IHL: u16 = 0xb1;
const LD_B_X: u16 = 0x50;
const JEQ: u16 = 0x15;
const JSET: u16 = 0x45;
const RET: u16 = 0x06;

/// Linux's ancillary loads: facts about the packet, not bytes of it.
const AD: u32 = 0xffff_f000;
const AD_PROTOCOL: u32 = AD;
const AD_PKTTYPE: u32 = AD + 4;
const AD_HATYPE: u32 = AD + 28;

const LOOPBACK: u32 = 772;
const PKT_HOST: u32 = 0;
const PKT_OUTGOING: u32 = 4;
const TCP: u32 = 6;

/// Keeps, on every interface but loopback and never our own packets: ARP,
/// and TCP to this device with neither ACK nor RST. That is a connection
/// attempt, or one of nmap's FIN, NULL and Xmas probes.
pub fn filter() -> Vec<Insn> {
    let i = |code, jt, jf, k| Insn { code, jt, jf, k };
    vec![
        /*  0 */ i(LD_W, 0, 0, AD_HATYPE),
        /*  1 */ i(JEQ, 20, 0, LOOPBACK),
        /*  2 */ i(LD_W, 0, 0, AD_PKTTYPE),
        /*  3 */ i(JEQ, 18, 0, PKT_OUTGOING),
        /*  4 */ i(LD_W, 0, 0, AD_PROTOCOL),
        /*  5 */ i(JEQ, 15, 0, ETH_ARP as u32),
        /*  6 */ i(JEQ, 0, 7, ETH_IP as u32),
        // IPv4: TCP, the first fragment, to us.
        /*  7 */ i(LD_B, 0, 0, 9),
        /*  8 */ i(JEQ, 0, 13, TCP),
        /*  9 */ i(LD_H, 0, 0, 6),
        /* 10 */ i(JSET, 11, 0, 0x1fff),
        /* 11 */ i(LDX_IHL, 0, 0, 0),
        /* 12 */ i(LD_B_X, 0, 0, 13),
        /* 13 */ i(JSET, 8, 4, (ACK | RST) as u32),
        /* 14 */ i(JEQ, 0, 7, ETH_IPV6 as u32),
        // IPv6 with TCP right after its header.
        /* 15 */ i(LD_B, 0, 0, 6),
        /* 16 */ i(JEQ, 0, 5, TCP),
        /* 17 */ i(LD_B, 0, 0, 40 + 13),
        // The two flag tests end here.
        /* 18 */ i(JSET, 3, 0, (ACK | RST) as u32),
        /* 19 */ i(LD_W, 0, 0, AD_PKTTYPE),
        /* 20 */ i(JEQ, 0, 1, PKT_HOST),
        /* 21 */ i(RET, 0, 0, SNAP),
        /* 22 */ i(RET, 0, 0, 0),
    ]
}

pub type Mac = [u8; 6];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    Probe(Probe),
    Arp(Arp),
}

/// A TCP packet that opens a connection, or pretends to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub port: u16,
    pub flags: u8,
    pub ttl: u8,
    pub window: u16,
    /// The option kinds in order, which tell systems and scanners apart.
    pub options: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arp {
    pub request: bool,
    pub mac: Mac,
    pub ip: Ipv4Addr,
    pub target: Ipv4Addr,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// Reads one packet, `proto` being its Ethernet type and `b` starting at
/// the network header. None for anything short or odd.
pub fn parse(proto: u16, b: &[u8]) -> Option<Packet> {
    match proto {
        ETH_ARP => arp(b).map(Packet::Arp),
        ETH_IP => ipv4(b).map(Packet::Probe),
        ETH_IPV6 => ipv6(b).map(Packet::Probe),
        _ => None,
    }
}

fn arp(b: &[u8]) -> Option<Arp> {
    // Ethernet and IPv4 addresses only.
    if b.len() < 28 || b[..6] != [0, 1, 8, 0, 6, 4] {
        return None;
    }
    let ip = |at: usize| Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3]);
    let op = be16(b, 6)?;
    if op != 1 && op != 2 {
        return None;
    }
    Some(Arp {
        request: op == 1,
        mac: b[8..14].try_into().ok()?,
        ip: ip(14),
        target: ip(24),
    })
}

fn ipv4(b: &[u8]) -> Option<Probe> {
    let first = *b.first()?;
    let len = usize::from(first & 15) * 4;
    if first >> 4 != 4 || len < 20 || b.len() < len || b[9] != 6 {
        return None;
    }
    let src: [u8; 4] = b[12..16].try_into().ok()?;
    let dst: [u8; 4] = b[16..20].try_into().ok()?;
    tcp(&b[len..], src.into(), dst.into(), b[8])
}

fn ipv6(b: &[u8]) -> Option<Probe> {
    if b.len() < 40 || b[0] >> 4 != 6 || b[6] != 6 {
        return None;
    }
    let src: [u8; 16] = b[8..24].try_into().ok()?;
    let dst: [u8; 16] = b[24..40].try_into().ok()?;
    tcp(
        &b[40..],
        Ipv6Addr::from(src).into(),
        Ipv6Addr::from(dst).into(),
        b[7],
    )
}

fn tcp(b: &[u8], src: IpAddr, dst: IpAddr, ttl: u8) -> Option<Probe> {
    if b.len() < 20 {
        return None;
    }
    let end = (usize::from(b[12] >> 4) * 4).clamp(20, b.len());
    Some(Probe {
        src,
        dst,
        port: be16(b, 2)?,
        flags: b[13] & 0x3f,
        ttl,
        window: be16(b, 14)?,
        options: options(&b[20..end]),
    })
}

fn options(mut b: &[u8]) -> Vec<u8> {
    let mut kinds = Vec::new();
    while let Some(&kind) = b.first() {
        kinds.push(kind);
        let step = match kind {
            0 => break,
            1 => 1,
            _ => match b.get(1) {
                Some(&n) if n >= 2 => usize::from(n),
                _ => break,
            },
        };
        match b.get(step..) {
            Some(rest) => b = rest,
            None => break,
        }
    }
    kinds
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Runs the filter as the kernel would, over a packet's bytes and facts.
    fn run(proto: u16, pkttype: u32, hatype: u32, b: &[u8]) -> u32 {
        let prog = filter();
        let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
        loop {
            let i = prog[pc];
            pc += 1;
            let byte = |at: u32| b.get(at as usize).copied().map(u32::from);
            match i.code {
                LD_W => {
                    a = match i.k {
                        AD_PROTOCOL => proto.into(),
                        AD_PKTTYPE => pkttype,
                        AD_HATYPE => hatype,
                        _ => panic!("load of {:#x}", i.k),
                    }
                }
                LD_H => match (byte(i.k), byte(i.k + 1)) {
                    (Some(h), Some(l)) => a = h << 8 | l,
                    _ => return 0,
                },
                LD_B => match byte(i.k) {
                    Some(v) => a = v,
                    None => return 0,
                },
                LD_B_X => match byte(i.k + x) {
                    Some(v) => a = v,
                    None => return 0,
                },
                LDX_IHL => match byte(i.k) {
                    Some(v) => x = (v & 15) * 4,
                    None => return 0,
                },
                JEQ => pc += usize::from(if a == i.k { i.jt } else { i.jf }),
                JSET => pc += usize::from(if a & i.k != 0 { i.jt } else { i.jf }),
                RET => return i.k,
                c => panic!("code {c:#x}"),
            }
        }
    }

    pub fn syn(src: [u8; 4], port: u16, flags: u8, opts: &[u8]) -> Vec<u8> {
        let mut b = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0];
        b.extend(src);
        b.extend([192, 168, 1, 9]);
        b.extend(40000u16.to_be_bytes());
        b.extend(port.to_be_bytes());
        b.extend([0; 8]);
        b.push((((20 + opts.len()) / 4) << 4) as u8);
        b.push(flags);
        b.extend(1024u16.to_be_bytes());
        b.extend([0; 4]);
        b.extend(opts);
        b
    }

    pub fn arp(op: u8, mac: Mac, ip: [u8; 4], target: [u8; 4]) -> Vec<u8> {
        let mut b = vec![0, 1, 8, 0, 6, 4, 0, op];
        b.extend(mac);
        b.extend(ip);
        b.extend([0; 6]);
        b.extend(target);
        b
    }

    #[test]
    fn the_filter_keeps_probes_and_arp_alone() {
        let me = [192, 168, 1, 7];
        for flags in [SYN, FIN, 0, FIN | PSH | URG, SYN | 0x40] {
            assert_eq!(run(ETH_IP, 0, 1, &syn(me, 22, flags, &[])), SNAP);
        }
        for flags in [ACK, SYN | ACK, RST, RST | ACK, PSH | ACK] {
            assert_eq!(run(ETH_IP, 0, 1, &syn(me, 22, flags, &[])), 0);
        }
        let who = arp(1, [2; 6], me, [192, 168, 1, 1]);
        assert_eq!(run(ETH_ARP, 1, 1, &who), SNAP);
        // Ours, loopback's, and one on its way to another host.
        assert_eq!(run(ETH_ARP, PKT_OUTGOING, 1, &who), 0);
        assert_eq!(run(ETH_IP, 0, LOOPBACK, &syn(me, 22, SYN, &[])), 0);
        assert_eq!(run(ETH_IP, 3, 1, &syn(me, 22, SYN, &[])), 0);
    }

    #[test]
    fn the_filter_drops_other_traffic() {
        let mut udp = syn([1, 2, 3, 4], 53, SYN, &[]);
        udp[9] = 17;
        assert_eq!(run(ETH_IP, 0, 1, &udp), 0);
        let mut fragment = syn([1, 2, 3, 4], 53, SYN, &[]);
        fragment[7] = 9;
        assert_eq!(run(ETH_IP, 0, 1, &fragment), 0);
        assert_eq!(run(0x88cc, 1, 1, &[0; 60]), 0);
        assert_eq!(run(ETH_IP, 0, 1, &[0x45, 0]), 0);
    }

    #[test]
    fn ipv6_probes_pass_and_read() {
        let mut b = vec![0x60, 0, 0, 0, 0, 20, 6, 128];
        b.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]);
        b.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        b.extend(&syn([0; 4], 445, SYN, &[])[20..]);
        assert_eq!(run(ETH_IPV6, 0, 1, &b), SNAP);
        let Some(Packet::Probe(p)) = parse(ETH_IPV6, &b) else {
            panic!("no probe")
        };
        assert_eq!((p.port, p.ttl), (445, 128));
        assert_eq!(p.src, "fe80::5".parse::<IpAddr>().unwrap());
        b[53] = SYN | ACK;
        assert_eq!(run(ETH_IPV6, 0, 1, &b), 0);
    }

    #[test]
    fn reads_a_probe_with_its_options() {
        let opts = [
            2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 3, 7,
        ];
        let b = syn([10, 0, 0, 5], 8080, SYN, &opts);
        let Some(Packet::Probe(p)) = parse(ETH_IP, &b) else {
            panic!("no probe")
        };
        assert_eq!(p.src, "10.0.0.5".parse::<IpAddr>().unwrap());
        assert_eq!((p.port, p.flags, p.window), (8080, SYN, 1024));
        assert_eq!(p.options, [2, 4, 8, 1, 3]);
    }

    #[test]
    fn reads_arp() {
        let b = arp(1, [2, 0, 0, 0, 0, 7], [10, 0, 0, 7], [10, 0, 0, 1]);
        let Some(Packet::Arp(a)) = parse(ETH_ARP, &b) else {
            panic!("no arp")
        };
        assert!(a.request);
        assert_eq!(a.ip, Ipv4Addr::new(10, 0, 0, 7));
        assert_eq!(a.target, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(a.mac[5], 7);
    }

    /// Any cut or flipped byte reads as something or nothing, never a panic.
    #[test]
    fn hostile_packets_never_panic() {
        let whole = syn([10, 0, 0, 5], 80, SYN, &[2, 4, 5, 0xb4, 3, 3, 7, 0]);
        for proto in [ETH_IP, ETH_IPV6, ETH_ARP] {
            for cut in 0..whole.len() {
                for v in [0u8, 1, 0x0f, 0x45, 0x4f, 0x60, 0xff] {
                    let mut b = whole[..cut].to_vec();
                    let _ = parse(proto, &b);
                    for at in 0..b.len() {
                        let old = std::mem::replace(&mut b[at], v);
                        let _ = parse(proto, &b);
                        run(proto, 0, 1, &b);
                        b[at] = old;
                    }
                }
            }
        }
    }
}
