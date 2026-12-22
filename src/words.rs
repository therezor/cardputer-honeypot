//! What happened, in plain words: for the screen, an alert and a report.

use crate::book::{Did, Person};
use crate::decoy::Kind;
use crate::event::{Event, What};

pub fn count(n: u32, one: &str, many: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        n => format!("{} {many}", thousands(n)),
    }
}

fn thousands(n: u32) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A number that fits a tile.
pub fn short_count(n: u32) -> String {
    match n {
        0..1000 => n.to_string(),
        1000..1_000_000 => format!("{}k", n / 1000),
        _ => format!("{}M", n / 1_000_000),
    }
}

/// "SSH", "SSH and MySQL", "SSH, MySQL and 3 more".
pub fn services(ports: &[u16]) -> String {
    let names: Vec<String> = ports
        .iter()
        .map(|&p| Kind::at_port(p).map_or_else(|| format!("port {p}"), |k| k.name().into()))
        .collect();
    match names.as_slice() {
        [] => String::new(),
        [a] => a.clone(),
        [a, b] => format!("{a} and {b}"),
        [a, b, c] => format!("{a}, {b} and {c}"),
        [a, b, rest @ ..] => format!("{a}, {b} and {} more", rest.len()),
    }
}

/// Every service by name, for where there is room.
pub fn all_services(ports: &[u16]) -> String {
    let names: Vec<String> = ports.iter().map(|&p| services(&[p])).collect();
    names.join(", ")
}

/// What a person did, the worst first: one clause each, no full stop.
pub fn deeds(p: &Person) -> Vec<String> {
    let d: &Did = &p.did;
    let mut v = Vec::new();
    if d.impostor {
        v.push("Poses as your router".into());
    }
    if d.inside {
        v.push("Got into a decoy".into());
    }
    if d.commands > 0 {
        v.push(format!("Ran {}", count(d.commands, "command", "commands")));
    }
    if d.logins > 0 {
        v.push(format!("Tried {}", count(d.logins, "login", "logins")));
    }
    if d.keys > 0 {
        v.push(format!("Offered {}", count(d.keys, "SSH key", "SSH keys")));
    }
    if d.queries > 0 {
        v.push(format!(
            "Sent {}",
            count(d.queries, "database request", "database requests")
        ));
    }
    if d.attacks > 0 {
        v.push(format!(
            "Tried {}",
            count(d.attacks, "known attack", "known attacks")
        ));
    }
    if d.scanned > 0 {
        v.push(format!("Scanned {}", count(d.scanned, "port", "ports")));
    }
    if d.swept > 0 {
        v.push(format!(
            "Searched {}",
            count(d.swept, "address", "addresses")
        ));
    }
    if v.is_empty() {
        v.push(if d.visits > 0 {
            format!("Looked at {}", services(&p.ports))
        } else {
            "Knocked on a port".into()
        });
    }
    v
}

/// The one line under a person's name: the worst of it.
pub fn short(p: &Person) -> String {
    match p.did {
        Did {
            impostor: false,
            commands: 1..,
            ..
        } => {
            format!(
                "Ran {} inside",
                count(p.did.commands, "command", "commands")
            )
        }
        _ => deeds(p).swap_remove(0),
    }
}

/// What to do about it.
pub fn advice(p: &Person) -> &'static str {
    if p.trusted {
        "You trust this device, so it raises no alert."
    } else if p.outside {
        "Your router lets the internet in. Turn off its port forwarding and UPnP."
    } else if p.did.impostor {
        "Someone may be reading your traffic. Leave this network until you find the device."
    } else if p.suspicious() {
        "If you don't know why, take it off the network, change its password and update it."
    } else {
        "A look alone is common: phones and TVs do it. Nothing to do yet."
    }
}

/// The icon and the line for one event in a timeline.
pub fn event(e: &Event) -> (&'static str, String) {
    match &e.what {
        What::Visit => ("eye", format!("Opened {}", services(&[e.port]))),
        What::Client { name } => ("info", format!("Uses {name}")),
        What::Login {
            user,
            password,
            scrambled,
            inside,
        } => {
            let user = if user.is_empty() { "no name" } else { user };
            let with = match (password, scrambled) {
                (Some(p), _) if p.is_empty() => " with no password".into(),
                (Some(p), _) => format!(" / {p}"),
                (None, Some(_)) => " (password scrambled)".into(),
                (None, None) => String::new(),
            };
            let icon = if *inside { "lock-open" } else { "key-round" };
            (icon, format!("{user}{with}"))
        }
        What::Key { user } => ("key-round", format!("SSH key for {user}")),
        What::Command { line } => ("square-terminal", line.clone()),
        What::Query { text } => ("server", text.clone()),
        What::Database { name } => ("server", format!("Database {name}")),
        What::Request { line } => ("globe", line.clone()),
        What::Attack { line } => ("triangle-alert", line.clone()),
        What::Probe { ports } => (
            "eye",
            format!("Knocked on {}", list(ports, ports.len() as u32)),
        ),
        What::Scan { ports, count, tool } => {
            let tool = tool.as_ref().map(|t| format!(" ({t})")).unwrap_or_default();
            ("search", format!("Scanned {}{tool}", list(ports, *count)))
        }
        What::Sweep { addresses } => (
            "radar",
            format!("Searched {}", count(*addresses, "address", "addresses")),
        ),
        What::Impostor { router, now, .. } => (
            "triangle-alert",
            format!("{now} says it is the router {router}"),
        ),
        What::Skipped { count: n } => (
            "rows-3",
            format!("{} not kept", count(*n, "more event", "more events")),
        ),
        What::Raw { data } => {
            let n = data.chars().count() as u32;
            ("file-text", format!("{} sent", count(n, "byte", "bytes")))
        }
    }
}

fn list(ports: &[u16], n: u32) -> String {
    match ports {
        [p] => format!("port {p}"),
        [.., last] if ports.len() <= 4 && n as usize == ports.len() => {
            let first: Vec<String> = ports[..ports.len() - 1]
                .iter()
                .map(u16::to_string)
                .collect();
            format!("ports {} and {last}", first.join(", "))
        }
        _ => count(n, "port", "ports"),
    }
}

/// The first line of an alert, and of the page about a person.
pub fn headline(p: &Person) -> String {
    let who = if p.title() == p.ip || p.ip.is_empty() {
        p.title()
    } else {
        format!("{} ({})", p.title(), p.ip)
    };
    let does = if p.did.impostor {
        "poses as your router"
    } else if p.did.inside {
        "broke into a decoy"
    } else if p.did.logins > 0 || p.did.keys > 0 {
        "is guessing passwords"
    } else if p.did.commands > 0 || p.did.queries > 0 || p.did.attacks > 0 {
        "is attacking a decoy"
    } else if p.did.scanned > 0 || p.did.swept > 0 {
        "is scanning your network"
    } else {
        "looked at a decoy"
    };
    if p.outside {
        format!("{who}, from the internet, {does}")
    } else {
        format!("{who} {does}")
    }
}

/// An alert's text. No passwords: it crosses someone else's servers.
pub fn alert(p: &Person) -> String {
    let mut s = headline(p);
    s.push('\n');
    let mut done = deeds(p);
    if !p.ports.is_empty() {
        done.push(format!("On {}", services(&p.ports)));
    }
    for d in done {
        s.push_str("\n• ");
        s.push_str(&d);
    }
    if let Some(sys) = &p.system {
        s.push_str(&format!("\n• Runs {sys}, by the look of it"));
    }
    s.push_str("\n\n");
    s.push_str(advice(p));
    s
}

/// Everything about a person as a text file.
pub fn report(p: &Person, timeline: &[Event], time: impl Fn(u64) -> String) -> String {
    let mut s = format!(
        "{}\n{}\n\n",
        headline(p),
        "=".repeat(headline(p).chars().count())
    );
    let mut row = |k: &str, v: Option<&str>| {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            s.push_str(&format!("{k:<18}{v}\n"));
        }
    };
    row("Your name", p.name.as_deref());
    row("Address", Some(&p.ip));
    row("Hardware address", p.mac.as_deref());
    row("Maker", p.maker.as_deref());
    row("Network name", p.net_name.as_deref());
    row("System", p.system.as_deref());
    row("First seen", Some(&time(p.first)));
    row("Last seen", Some(&time(p.last)));
    row("Trusted", p.trusted.then_some("yes"));
    s.push('\n');
    for d in deeds(p) {
        s.push_str(&format!("- {d}\n"));
    }
    s.push_str("\nTimeline\n--------\n");
    for e in timeline {
        let on = if e.port == 0 {
            String::new()
        } else {
            services(&[e.port])
        };
        s.push_str(&format!("{}  {on:<15} {}\n", time(e.at), full(e)));
    }
    s
}

/// An event with nothing left out, for the report.
fn full(e: &Event) -> String {
    match &e.what {
        What::Login {
            user,
            password,
            scrambled,
            inside,
        } => {
            let mut s = format!("login user={user:?}");
            if let Some(p) = password {
                s.push_str(&format!(" password={p:?}"));
            }
            if let Some(h) = scrambled {
                s.push_str(&format!(" scrambled={h}"));
            }
            s.push_str(if *inside { " let in" } else { " refused" });
            s
        }
        What::Scan { ports, .. } | What::Probe { ports } => {
            let all: Vec<String> = ports.iter().map(u16::to_string).collect();
            format!("{}: {}", event(e).1, all.join(" "))
        }
        What::Impostor { was, .. } => format!("{}, which was {was}", event(e).1),
        What::Raw { data } => {
            let bytes: Vec<u8> = data.chars().map(|c| c as u32 as u8).collect();
            format!("raw \"{}\"", bytes.escape_ascii())
        }
        _ => event(e).1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Weight;

    fn person() -> Person {
        Person {
            key: "k".into(),
            ip: "192.168.1.37".into(),
            net_name: Some("camera".into()),
            weight: Weight::Alarm,
            ports: vec![22, 3306, 80, 21],
            did: Did {
                logins: 1200,
                scanned: 40,
                ..Did::default()
            },
            ..Person::default()
        }
    }

    #[test]
    fn an_alert_reads_as_a_person_would_say_it() {
        assert_eq!(
            alert(&person()),
            "camera (192.168.1.37) is guessing passwords\n\n\
             • Tried 1,200 logins\n• Scanned 40 ports\n• On SSH, MySQL and 2 more\n\n\
             If you don't know why, take it off the network, change its password and update it."
        );
        let mut p = person();
        p.outside = true;
        p.net_name = None;
        assert!(headline(&p).starts_with("192.168.1.37, from the internet, is guessing"));
        assert!(alert(&p).contains("port forwarding"));
    }

    #[test]
    fn the_short_line_is_the_worst_of_it() {
        assert_eq!(short(&person()), "Tried 1,200 logins");
        let p = Person {
            ports: vec![80],
            did: Did {
                visits: 1,
                ..Did::default()
            },
            ..Person::default()
        };
        assert_eq!(short(&p), "Looked at Web");
    }

    #[test]
    fn a_report_has_every_password_and_an_alert_none() {
        let e = Event {
            at: 5,
            port: 22,
            what: What::Login {
                user: "root".into(),
                password: Some("s3cret\"".into()),
                scrambled: None,
                inside: false,
            },
        };
        let raw = Event {
            at: 6,
            port: 23,
            what: What::raw(&[0xff, b'a', 10]),
        };
        let r = report(&person(), &[e, raw], |t| format!("t{t}"));
        assert!(
            r.contains("t5  SSH             login user=\"root\" password=\"s3cret\\\"\" refused"),
            "{r}"
        );
        assert!(r.contains("raw \"\\xffa\\n\""), "{r}");
        assert!(!alert(&person()).contains("s3cret"));
    }

    #[test]
    fn ports_read_as_a_list_or_a_count() {
        assert_eq!(list(&[80], 1), "port 80");
        assert_eq!(list(&[80, 81, 82], 3), "ports 80, 81 and 82");
        assert_eq!(list(&[1, 2, 3], 900), "900 ports");
    }
}
