//! What the kernel knows of the network: the router, who has which hardware
//! address, and our own addresses.

use crate::detect::parse_mac;
use crate::packet::Mac;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Net {
    pub router: Option<Ipv4Addr>,
    /// The interface the router is on, such as `wlan0`.
    pub link: Option<String>,
    /// Our address on that interface.
    pub ip: Option<Ipv4Addr>,
    /// Every address of ours, on any interface.
    pub ours: Vec<IpAddr>,
}

impl Net {
    pub fn read() -> Net {
        let routes = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        let (router, link) = default_route(&routes).unzip();
        let all = own_addresses();
        let ip = all.iter().find_map(|(on, ip)| match ip {
            IpAddr::V4(ip) if Some(on) == link.as_ref() => Some(*ip),
            _ => None,
        });
        Net {
            router,
            link,
            ip,
            ours: all.into_iter().map(|(_, ip)| ip).collect(),
        }
    }
}

/// The default route's gateway and interface, the lowest metric first.
fn default_route(table: &str) -> Option<(Ipv4Addr, String)> {
    const UP_GATEWAY: u32 = 3;
    table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let flags = u32::from_str_radix(w.get(3)?, 16).ok()?;
            let metric: u32 = w.get(6)?.parse().ok()?;
            if *w.get(1)? != "00000000" || flags & UP_GATEWAY != UP_GATEWAY {
                return None;
            }
            // The kernel prints the address as the CPU holds it: the ARM
            // and x86 way round.
            let ip = u32::from_str_radix(w.get(2)?, 16).ok()?;
            Some((metric, Ipv4Addr::from(ip.to_le_bytes()), w[0].to_string()))
        })
        .min_by_key(|(metric, ..)| *metric)
        .map(|(_, ip, link)| (ip, link))
}

/// Hardware addresses by IPv4 address, from the kernel's own ARP table.
pub fn neighbours() -> HashMap<Ipv4Addr, Mac> {
    read_neighbours(&std::fs::read_to_string("/proc/net/arp").unwrap_or_default())
}

fn read_neighbours(table: &str) -> HashMap<Ipv4Addr, Mac> {
    table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let mac = parse_mac(w.get(3)?)?;
            (mac != [0; 6]).then_some((w[0].parse().ok()?, mac))
        })
        .collect()
}

/// The hardware addresses of this device.
pub fn own_macs() -> Vec<Mac> {
    let Ok(links) = std::fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    links
        .flatten()
        .filter_map(|l| std::fs::read_to_string(l.path().join("address")).ok())
        .filter_map(|a| parse_mac(a.trim()))
        .filter(|m| *m != [0; 6])
        .collect()
}

/// Every address of this device, with its interface.
pub fn own_addresses() -> Vec<(String, IpAddr)> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    let mut found = Vec::new();
    // SAFETY: getifaddrs fills list with a linked list freed below. Each
    // node's pointers are checked before they are read, and an address is
    // read as the type its family says.
    unsafe {
        if libc::getifaddrs(&raw mut list) != 0 {
            return found;
        }
        let mut at = list;
        while let Some(a) = at.as_ref() {
            at = a.ifa_next;
            let Some(sa) = a.ifa_addr.as_ref() else {
                continue;
            };
            let ip: IpAddr = match i32::from(sa.sa_family) {
                libc::AF_INET => {
                    let v4 = a.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned();
                    Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr)).into()
                }
                libc::AF_INET6 => {
                    let v6 = a.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned();
                    Ipv6Addr::from(v6.sin6_addr.s6_addr).into()
                }
                _ => continue,
            };
            if a.ifa_name.is_null() {
                continue;
            }
            let name = std::ffi::CStr::from_ptr(a.ifa_name);
            found.push((name.to_string_lossy().into_owned(), ip));
        }
        libc::freeifaddrs(list);
    }
    found
}

/// An address only a home or office network uses.
pub fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            // 100.64/10 is a VPN's or the provider's: not the open internet.
            let shared = a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64;
            a.is_private() || a.is_link_local() || a.is_loopback() || shared
        }
        IpAddr::V6(a) => a.is_unique_local() || a.is_unicast_link_local() || a.is_loopback(),
    }
}

/// The part of a hardware address its maker owns, or None when the device
/// made the address up, as phones do on each network.
pub fn maker_prefix(m: &Mac) -> Option<String> {
    (m[0] & 2 == 0).then(|| format!("{:02X}{:02X}{:02X}", m[0], m[1], m[2]))
}

/// The maker's name from a line of the IEEE's list, short enough to read:
/// `MA-L,2CCF67,Raspberry Pi (Trading) Ltd,"address"`.
pub fn maker_name(line: &str) -> Option<String> {
    let rest = line.splitn(3, ',').nth(2)?;
    let name = match rest.strip_prefix('"') {
        Some(q) => q.split('"').next()?,
        None => rest.split(',').next()?,
    };
    const NOISE: &[&str] = &[
        "inc",
        "ltd",
        "co",
        "llc",
        "corp",
        "corporation",
        "limited",
        "gmbh",
        "ag",
        "sa",
        "bv",
        "company",
        "technologies",
        "technology",
        "electronics",
        "international",
        "communications",
        "trading",
        "the",
        "as",
        "ab",
        "oy",
        "srl",
        "spa",
        "kg",
        "group",
        "holdings",
    ];
    let words: Vec<&str> = name
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '(' | ')'))
        .filter(|w| !w.is_empty())
        .filter(|w| {
            let w: String = w
                .to_lowercase()
                .chars()
                .filter(|c| c.is_alphanumeric())
                .collect();
            !NOISE.contains(&w.as_str())
        })
        .take(3)
        .collect();
    let name = crate::bytes::clean(words.join(" ").as_bytes());
    let name = name.trim_end_matches(['.', '&', ' ']);
    (!name.is_empty()).then(|| name.chars().take(24).collect())
}

/// The first label of the name `getent hosts` printed: `192.168.1.37
/// camera.lan` gives `camera`.
pub fn host_name(line: &str) -> Option<String> {
    let name = line.split_whitespace().nth(1)?;
    let first = name.split('.').next()?;
    let ok = !first.is_empty()
        && first.len() <= 63
        && first
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !first.bytes().all(|b| b.is_ascii_digit());
    ok.then(|| first.to_string())
}

/// A netlink socket that wakes when an address or a route comes or goes.
/// The SDK's own notice of it stops while another app is in front.
#[cfg(target_os = "linux")]
pub fn changes() -> std::io::Result<std::os::fd::OwnedFd> {
    use crate::sys::check;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: socket gives a new fd or -1; an all-zero sockaddr_nl is
    // valid, and bind reads it at its own length.
    unsafe {
        let kind = libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        let fd = check(libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_ROUTE))?;
        let fd = OwnedFd::from_raw_fd(fd);
        let mut a: libc::sockaddr_nl = std::mem::zeroed();
        a.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        a.nl_groups = (libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV4_ROUTE) as u32;
        check(libc::bind(
            fd.as_raw_fd(),
            (&raw const a).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        ))?;
        Ok(fd)
    }
}

#[cfg(not(target_os = "linux"))]
pub fn changes() -> std::io::Result<std::os::fd::OwnedFd> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_router_with_the_lowest_metric() {
        let t = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
                 wlan0\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\n\
                 eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n\
                 wlan0\t0000A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\n";
        assert_eq!(
            default_route(t),
            Some((Ipv4Addr::new(192, 168, 1, 1), "eth0".into()))
        );
        assert_eq!(default_route("Iface\n"), None);
    }

    #[test]
    fn reads_the_arp_table() {
        let t = "IP address       HW type     Flags       HW address            Mask     Device\n\
                 192.168.1.37     0x1         0x2         2c:cf:67:01:02:03     *        wlan0\n\
                 192.168.1.38     0x1         0x0         00:00:00:00:00:00     *        wlan0\n";
        let n = read_neighbours(t);
        assert_eq!(n.len(), 1);
        assert_eq!(
            n[&Ipv4Addr::new(192, 168, 1, 37)],
            [0x2c, 0xcf, 0x67, 1, 2, 3]
        );
    }

    #[test]
    fn makers_read_short() {
        for (line, name) in [
            (
                "MA-L,2CCF67,Raspberry Pi (Trading) Ltd,\"x\"",
                Some("Raspberry Pi"),
            ),
            ("MA-L,F0D5BF,\"Intel Corporate\",x", Some("Intel Corporate")),
            (
                "MA-L,001122,\"Hangzhou Hikvision Digital Technology Co.,Ltd.\",\"x\"",
                Some("Hangzhou Hikvision Digital"),
            ),
            ("MA-L,3C22FB,\"Apple, Inc.\",x", Some("Apple")),
            ("MA-L,000000", None),
        ] {
            assert_eq!(
                maker_name(line).as_deref(),
                name.map(|n| &n[..n.len().min(24)]),
                "{line}"
            );
        }
        assert_eq!(
            maker_prefix(&[0x2c, 0xcf, 0x67, 1, 2, 3]).as_deref(),
            Some("2CCF67")
        );
        assert_eq!(maker_prefix(&[0xda, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn names_from_the_router_are_checked() {
        assert_eq!(
            host_name("192.168.1.37    camera.lan").as_deref(),
            Some("camera")
        );
        assert_eq!(host_name("192.168.1.37    192.168.1.37"), None);
        assert_eq!(host_name("192.168.1.37    \x1b[2J"), None);
    }

    #[test]
    fn the_internet_is_told_from_home() {
        for (ip, home) in [
            ("192.168.1.4", true),
            ("::ffff:10.0.0.1", true),
            ("100.101.0.1", true),
            ("fe80::1", true),
            ("fd00::1", true),
            ("203.0.113.9", false),
            ("2001:db8::1", false),
        ] {
            assert_eq!(is_private(ip.parse().unwrap()), home, "{ip}");
        }
    }
}
