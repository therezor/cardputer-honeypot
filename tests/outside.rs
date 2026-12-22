//! The programs the app runs, stood in for by scripts: `curl`, `sudo` and
//! `nmcli`.

mod common;

use common::{Rig, SERVICES, SSH, TELEGRAM, lint, rig_with};
use honeypot::decoy::Kind;
use honeypot::engine::{Problem, State};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

const TOKEN: &str = "123456789:AAFakeFakeFakeFakeFakeFakeFakeFake12";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("honeypot-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A script in `dir` that runs `tests/fake-NAME.sh` with `vars` set.
fn stand_in(dir: &Path, name: &str, vars: &str) -> String {
    let path = dir.join(name);
    let new = dir.join(format!("{name}.new"));
    let root = env!("CARGO_MANIFEST_DIR");
    std::fs::write(
        &new,
        format!("#!/bin/sh\n{vars} exec {root}/tests/fake-{name}.sh \"$@\"\n"),
    )
    .unwrap();
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A rename: a script being run can't be written over.
    std::fs::rename(&new, &path).unwrap();
    path.display().to_string()
}

fn read(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(name)).unwrap_or_default()
}

#[test]
fn telegram_pairs_sends_and_recovers() {
    let dir = scratch("telegram");
    let (log, start) = (dir.join("log"), dir.join("start"));
    let script = |mood: &str| {
        let (log, start) = (log.display(), start.display());
        let vars = format!("FAKE_TELEGRAM={mood} FAKE_CURL_LOG={log} FAKE_START_FILE={start}");
        stand_in(&dir, "curl", &vars)
    };
    let fake = script("ok");
    let mut r = rig_with("telegram", |e| e.curl = fake);
    r.setting(TELEGRAM);
    lint(&mut r.d, "telegram");
    // Typed wrong, then right.
    r.press("6\ntype nonsense\nenter");
    assert_eq!(r.d.dialog().unwrap().1, Some("That isn't a bot token"));
    lint(&mut r.d, "token");
    r.d.set_clipboard(TOKEN.as_bytes());
    r.press("esc\n6\nctrl+v\nenter").jobs(4000);
    assert_eq!(r.d.title(), "Pair");
    lint(&mut r.d, "pair");
    assert!(r.hive.engine().account.is_none());

    // Whoever has the code on the screen pairs.
    let polled = std::fs::read_to_string(&log).unwrap();
    assert!(polled.contains("/getUpdates"));
    let code = r
        .hive
        .qr()
        .unwrap()
        .split_once("start=")
        .unwrap()
        .1
        .to_string();
    std::fs::write(&start, &code).unwrap();
    r.d.jobs(2500).wait(1200).jobs(2500);
    r.d.pump(50);
    r.d.jobs(2000);
    assert_eq!(r.hive.engine().account.as_ref().map(|a| a.chat), Some(42));
    let sent = std::fs::read_to_string(&log).unwrap();
    assert!(sent.contains("text=🍯 This is a test"), "{sent}");
    lint(&mut r.d, "connected");
    // The first row sends another test.
    let tests = |log: &Path| {
        let sent = std::fs::read_to_string(log).unwrap();
        sent.matches("This is a test").count()
    };
    let before = tests(&log);
    r.press("home\nenter").pump(50);
    r.d.jobs(2000);
    assert_eq!(tests(&log), before + 1);
    r.press("esc\nesc");

    // Offline, an alert waits, then goes.
    script("offline");
    let mut s = r.connect(Kind::Ftp);
    r.say(&mut s, "USER admin\r\n");
    r.say(&mut s, "PASS s3cret\r\n");
    r.pass(6);
    assert_eq!(r.hive.engine().outbox.len(), 1);
    script("ok");
    r.pass(20);
    assert!(r.hive.engine().outbox.is_empty());
    let sent = std::fs::read_to_string(&log).unwrap();
    assert!(
        sent.contains("is guessing passwords") && !sent.contains("s3cret"),
        "{sent}"
    );

    // Disconnect asks for a second press, and moving away takes it back.
    r.setting(TELEGRAM);
    r.press("end\nenter\nhome\nend\nenter").pump(20);
    assert!(r.hive.engine().account.is_some());
    lint(&mut r.d, "disconnect");
    r.press("enter").pump(20);
    assert!(r.hive.engine().account.is_none());
    assert_eq!(r.d.title(), "Settings");
    let _ = std::fs::remove_dir_all(&dir);
}

fn ssh_rig(dir: &Path) -> Rig {
    let up = dir.join("on");
    let sudo = stand_in(dir, "sudo", &format!("FAKE_SSH={}", dir.display()));
    rig_with("ssh", |e| {
        e.sudo = sudo;
        e.ssh_is_up = Rc::new(move || up.exists());
    })
}

#[test]
fn ssh_is_left_alone_until_asked_and_always_comes_back() {
    let dir = scratch("ssh");
    std::fs::write(dir.join("on"), "").unwrap();
    let mut r = ssh_rig(&dir);
    assert!(r.hive.engine().port_of(Kind::Ssh).is_none());
    assert_eq!(
        r.hive.engine().problems(),
        [Problem::NoHelper, Problem::SshIsReal]
    );
    assert_eq!(
        read(&dir, "calls"),
        "",
        "SSH isn't touched without the switch"
    );

    // The switch: a warning, then the swap.
    r.setting(SSH);
    r.press("esc");
    assert!(!r.hive.engine().setup.replace_ssh);
    r.press("enter\nenter").pump(30).jobs(4000);
    assert!(!dir.join("on").exists());
    assert!(r.hive.engine().port_of(Kind::Ssh).is_some());
    lint(&mut r.d, "ssh replaced");
    r.press("esc");

    // A new disguise keeps SSH stopped, with no second prompt.
    for d in ["home\ndown\nenter", "home\nenter"] {
        r.setting(SERVICES);
        r.press(d).pump(30).jobs(4000);
        r.press("esc");
    }
    assert_eq!(r.hive.engine().state, State::On);

    // Stop gives it back, and so does closing the app.
    r.press("6").jobs(4000);
    assert!(dir.join("on").exists());
    r.press("enter").jobs(4000);
    assert!(!dir.join("on").exists());
    r.d.terminate();
    assert!(dir.join("on").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_refused_password_leaves_ssh_and_the_rest_running() {
    let dir = scratch("ssh-refused");
    std::fs::write(dir.join("on"), "").unwrap();
    std::fs::write(dir.join("refuse"), "").unwrap();
    let mut r = ssh_rig(&dir);
    r.setting(SSH);
    r.press("enter").pump(30).jobs(4000);
    let e = r.hive.engine();
    assert_eq!(e.state, State::On);
    assert!(e.problems().contains(&Problem::SshStayed));
    assert!(e.port_of(Kind::Telnet).is_some());
    assert!(dir.join("on").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_router_gets_the_name_and_loses_it_again() {
    let dir = scratch("nm");
    std::fs::write(dir.join("name"), "").unwrap();
    std::fs::write(dir.join("send"), "-1 (default)").unwrap();
    let nmcli = stand_in(&dir, "nmcli", &format!("FAKE_NM={}", dir.display()));
    let mut r = rig_with("nm", |e| e.nmcli = nmcli);
    r.d.jobs(4000);
    assert_eq!(
        (read(&dir, "name").as_str(), read(&dir, "send").as_str()),
        ("NAS-BACKUP\n", "yes\n")
    );

    // A new name: the old one off, the new one on.
    r.setting(SERVICES);
    r.press("home\ndown\nenter").pump(30).jobs(4000).jobs(4000);
    assert_eq!(read(&dir, "name"), "FINANCE-DB\n");
    let calls = read(&dir, "calls");
    assert!(
        calls.contains("--temporary") && !calls.contains("connection up"),
        "{calls}"
    );

    // Stop, start, then close: the profile is as it was.
    r.press("esc");
    r.press("6").jobs(4000);
    assert_eq!(
        (read(&dir, "name").as_str(), read(&dir, "send").as_str()),
        ("\n", "default\n")
    );
    r.press("enter").jobs(4000);
    assert_eq!(read(&dir, "name"), "FINANCE-DB\n");
    r.d.terminate();
    assert_eq!(read(&dir, "name"), "\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_phone_page_sends_the_token_scrambled() {
    let dir = scratch("phone");
    let log = dir.join("log");
    let curl = stand_in(&dir, "curl", &format!("FAKE_CURL_LOG={}", log.display()));
    let mut r = rig_with("phone", |e| e.curl = curl);
    r.setting(TELEGRAM);
    let url = r.hive.qr().unwrap();
    assert!(!url.split('#').next().unwrap().contains(TOKEN));

    // A guess at the path gets nothing, and the page stays.
    let host = url.split('/').nth(2).unwrap().to_string();
    let mut s = std::net::TcpStream::connect(&host).unwrap();
    std::io::Write::write_all(&mut s, b"GET / HTTP/1.1\r\n\r\n").unwrap();
    r.d.pump(50);
    let mut answer = String::new();
    std::io::Read::read_to_string(&mut s, &mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
    assert_eq!(r.d.title(), "Telegram");

    // The page's own script, in Node, which GitHub's runners have too.
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/phone.mjs");
    let node = std::process::Command::new("node")
        .args([script, &url, TOKEN])
        .stdout(std::process::Stdio::piped())
        .spawn();
    let Ok(mut node) = node else {
        return eprintln!("no node: the page's script is not tested");
    };
    // Its end is the end of its output: the app reaps every child.
    let out = node.stdout.take().unwrap();
    let said = std::thread::spawn(|| std::io::read_to_string(out).unwrap());
    while !said.is_finished() {
        r.d.pump(20);
    }
    let said = said.join().unwrap();
    assert_eq!(said, "200 Sent. Look at the device.\n");
    r.d.pump(50).jobs(4000);
    assert_eq!(r.d.title(), "Pair");
    assert!(read(&dir, "log").contains(&format!("bot{TOKEN}/getMe")));
    let _ = std::fs::remove_dir_all(&dir);
}
