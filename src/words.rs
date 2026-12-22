//! What happened, in plain words: for the screen, an alert and a report.

use crate::book::{Did, Person};
use crate::decoy::Kind;
use crate::event::{Event, What};
use std::cmp::Reverse;
use std::collections::BTreeMap;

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
        "Trusted: no alerts"
    } else if p.outside {
        "Turn off port forwarding and UPnP on your router"
    } else if p.did.impostor {
        "Leave this network until you find it"
    } else if p.suspicious() {
        "Take it off the network, change its password, update it"
    } else {
        "Nothing yet"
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
        What::Request { line, .. } => ("globe", line.clone()),
        What::Attack { line, .. } => ("triangle-alert", line.clone()),
        What::Probe { ports } => (
            "eye",
            format!("Knocked on {}", list(ports, ports.len() as u32)),
        ),
        What::Scan {
            ports, count, tool, ..
        } => {
            let tool = tool.as_ref().map(|t| format!(" ({t})")).unwrap_or_default();
            ("search", format!("Scanned {}{tool}", list(ports, *count)))
        }
        What::Sweep { addresses, .. } => (
            "network",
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
        What::Raw { seconds, .. } => ("clock", format!("Left after {}", span(*seconds))),
    }
}

/// `12 s`, `3 min 5 s`.
fn span(seconds: u32) -> String {
    match (seconds / 60, seconds % 60) {
        (0, s) => format!("{s} s"),
        (m, 0) => format!("{m} min"),
        (m, s) => format!("{m} min {s} s"),
    }
}

fn joined(all: &[u16]) -> String {
    let all: Vec<String> = all.iter().map(u16::to_string).collect();
    all.join(", ")
}

/// What an event is, in a word or two.
pub fn kind(e: &Event) -> &'static str {
    match &e.what {
        What::Visit => "Connection",
        What::Client { .. } => "Program",
        What::Login { .. } => "Login",
        What::Key { .. } => "SSH key",
        What::Command { .. } => "Command",
        What::Query { .. } => "Query",
        What::Database { .. } => "Database",
        What::Request { .. } => "Request",
        What::Attack { .. } => "Attack",
        What::Probe { .. } => "Knock",
        What::Scan { .. } => "Port scan",
        What::Sweep { .. } => "Address scan",
        What::Impostor { .. } => "Fake router",
        What::Skipped { .. } => "Not kept",
        What::Raw { .. } => "Disconnect",
    }
}

type Facts = Vec<(&'static str, String)>;

/// All an event holds, label by label.
pub fn details(e: &Event) -> Facts {
    let mut v: Facts = Vec::new();
    if e.port != 0 {
        let on = match services(&[e.port]) {
            s if s.starts_with("port") => s,
            s => format!("{s}, port {}", e.port),
        };
        v.push(("Service", on));
    }
    if !e.from.is_empty() {
        v.push(("From", e.from.clone()));
    }
    let more = |v: &mut Facts, more: &String| {
        if !more.is_empty() {
            v.push(("Data", more.clone()));
        }
    };
    match &e.what {
        What::Visit => {}
        What::Client { name } => v.push(("Name", name.clone())),
        What::Login {
            user,
            password,
            scrambled,
            inside,
        } => {
            v.push(("User", user.clone()));
            v.extend(password.clone().map(|p| ("Password", p)));
            v.extend(scrambled.clone().map(|s| ("Scrambled", s)));
            v.push(("Result", if *inside { "Let in" } else { "Refused" }.into()));
        }
        What::Key { user } => v.push(("User", user.clone())),
        What::Command { line } => v.push(("Command", line.clone())),
        What::Query { text } => v.push(("Query", text.clone())),
        What::Database { name } => v.push(("Name", name.clone())),
        What::Request { line, more: m } | What::Attack { line, more: m } => {
            v.push(("Request", line.clone()));
            more(&mut v, m);
        }
        What::Probe { ports } => v.push(("Ports", joined(ports))),
        What::Scan {
            ports,
            count,
            tool,
            seconds,
        } => {
            v.push(("Count", count.to_string()));
            v.push(("Took", span(*seconds)));
            v.extend(tool.clone().map(|t| ("Tool", t)));
            v.push(("Ports", joined(ports)));
        }
        What::Sweep { addresses, list } => {
            v.push(("Count", addresses.to_string()));
            v.push(("Asked for", list.join(", ")));
        }
        What::Impostor { router, was, now } => {
            v.push(("Router", router.clone()));
            v.push(("Was", was.clone()));
            v.push(("Now", now.clone()));
        }
        What::Skipped { count: n } => v.push(("Count", n.to_string())),
        What::Raw {
            data,
            seconds,
            received,
            sent,
        } => {
            v.push(("Stayed", span(*seconds)));
            v.push(("Received", count(*received as u32, "byte", "bytes")));
            v.push(("Answered", count(*sent as u32, "byte", "bytes")));
            more(&mut v, &printable(data));
        }
    }
    v.retain(|(_, value)| !value.is_empty());
    v
}

/// Bytes as text where they are text, `\xff` where they aren't.
fn printable(data: &str) -> String {
    let mut out = String::new();
    for c in data.chars() {
        match c {
            '\r' => {}
            '\n' | ' '..='~' => out.push(c),
            c => out.push_str(&format!("\\x{:02x}", c as u32)),
        }
    }
    out.trim_end().into()
}

/// All that is known of a person.
pub fn facts(p: &Person, time: impl Fn(u64) -> String) -> Facts {
    let text = |v: &Option<String>| v.clone().unwrap_or_default();
    let number = |n: u32| match n {
        0 => String::new(),
        n => thousands(n),
    };
    let d = &p.did;
    let mut v = vec![
        ("To do", advice(p).to_string()),
        ("Address", p.ip.clone()),
        ("Name", text(&p.net_name)),
        ("Maker", text(&p.maker)),
        ("Hardware", text(&p.mac)),
        ("System", text(&p.system)),
        ("First seen", time(p.first)),
        ("Last seen", time(p.last)),
        ("Services", all_services(&p.ports)),
        ("Logins", number(d.logins)),
        ("Got in", if d.inside { "Yes" } else { "" }.into()),
        ("SSH keys", number(d.keys)),
        ("Commands", number(d.commands)),
        ("Queries", number(d.queries)),
        ("Attacks", number(d.attacks)),
        ("Ports", number(d.scanned)),
        ("Addresses", number(d.swept)),
    ];
    v.retain(|(_, value)| !value.is_empty());
    v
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

/// The logins tried, the most tried first.
fn tried(timeline: &[Event]) -> Vec<(u32, String)> {
    let mut all: BTreeMap<String, u32> = BTreeMap::new();
    for e in timeline {
        if let What::Login { user, password, .. } = &e.what {
            let with = password.as_deref().unwrap_or("(scrambled)");
            let on = services(&[e.port]);
            *all.entry(format!("{user} / {with}  ({on})")).or_default() += 1;
        }
    }
    let mut all: Vec<(u32, String)> = all.into_iter().map(|(s, n)| (n, s)).collect();
    all.sort_by_key(|(n, _)| Reverse(*n));
    all
}

/// Everything about one person, for a file.
pub fn report(p: &Person, timeline: &[Event], time: impl Fn(u64) -> String) -> String {
    let title = headline(p);
    let mut s = format!("{title}\n{}\n\n", "=".repeat(title.chars().count()));
    let row = |s: &mut String, indent: &str, k: &str, v: &str| {
        let mut lines = v.lines();
        let first = lines.next().unwrap_or_default();
        s.push_str(&format!("{indent}{k:<12}{first}\n"));
        for l in lines {
            s.push_str(&format!("{indent}{:<12}{l}\n", ""));
        }
    };
    if let Some(name) = &p.name {
        row(&mut s, "", "Your name", name);
    }
    for (k, v) in facts(p, &time) {
        row(&mut s, "", k, &v);
    }
    let tried = tried(timeline);
    if !tried.is_empty() {
        s.push_str("\nLogins tried\n------------\n");
        for (n, login) in tried {
            s.push_str(&format!("{n:>5} x {login}\n"));
        }
    }
    s.push_str("\nTimeline\n--------\n");
    for e in timeline {
        s.push_str(&format!("{}  {}\n", time(e.at), kind(e)));
        for (k, v) in details(e) {
            row(&mut s, "    ", k, &v);
        }
    }
    s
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
             Take it off the network, change its password, update it"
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
            from: "192.168.1.37:50412".into(),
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
            from: String::new(),
            what: What::raw(&[0xff, b'a', 10]),
        };
        let r = report(&person(), &[e, raw], |t| format!("t{t}"));
        for part in [
            "t5  Login\n    Service     SSH, port 22\n    From        192.168.1.37:50412\n",
            "    User        root\n    Password    s3cret\"\n    Result      Refused\n",
            "    1 x root / s3cret\"  (SSH)\n",
            "t6  Disconnect\n    Service     Telnet, port 23\n",
            "    Data        \\xffa\n",
        ] {
            assert!(r.contains(part), "{part}\n---\n{r}");
        }
        assert!(!alert(&person()).contains("s3cret"));
    }

    #[test]
    fn ports_read_as_a_list_or_a_count() {
        assert_eq!(list(&[80], 1), "port 80");
        assert_eq!(list(&[80, 81, 82], 3), "ports 80, 81 and 82");
        assert_eq!(list(&[1, 2, 3], 900), "900 ports");
    }
}
