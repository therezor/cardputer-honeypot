//! Real clients against the decoys, on this machine's loopback. A client
//! that isn't installed is skipped, and says so.

use honeypot::decoy::{Host, Io, Kind, Look, ssh::HostKey};
use honeypot::event::What;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

/// One decoy on a free port, for one connection. The third login gets in,
/// so `tries` 2 opens the door at once.
fn serve(kind: Kind, tries: u32) -> (u16, Receiver<What>) {
    let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        talk(kind, tries, s, &tx);
    });
    (port, rx)
}

fn talk(kind: Kind, mut tries: u32, mut s: TcpStream, tx: &Sender<What>) {
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let host = Host {
        name: "NAS-BACKUP".into(),
        look: Look::Nas,
    };
    let mut decoy = kind.decoy(&HostKey::from_seed([7; 32]));
    let mut buf = [0u8; 4096];
    let mut io = Io::new(&host, &mut tries);
    decoy.open(&mut io);
    loop {
        for w in io.seen.drain(..) {
            let _ = tx.send(w);
        }
        if s.write_all(&std::mem::take(&mut io.out)).is_err() || io.close {
            return;
        }
        match s.read(&mut buf) {
            Ok(n) if n > 0 => decoy.input(&buf[..n], &mut io),
            _ => return,
        }
    }
}

fn have(program: &str) -> bool {
    let there = Command::new("which")
        .arg(program)
        .output()
        .is_ok_and(|o| o.status.success());
    if !there {
        eprintln!("skipped: no {program} here");
    }
    there
}

#[test]
fn openssh_runs_a_command() {
    if !have("ssh") {
        return;
    }
    let dir = std::env::temp_dir().join(format!("honeypot-ssh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ask = dir.join("ask.sh");
    std::fs::write(&ask, "#!/bin/sh\necho letmein\n").unwrap();
    std::fs::set_permissions(&ask, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (port, seen) = serve(Kind::Ssh, 2);
    let out = Command::new("ssh")
        .args(["-F", "/dev/null", "-p", &port.to_string()])
        .args(["-o", "StrictHostKeyChecking=no"])
        .args(["-o", "UserKnownHostsFile=/dev/null"])
        .args(["-o", "IdentityAgent=none", "-o", "ConnectTimeout=10"])
        .args(["root@127.0.0.1", "id; ls /srv"])
        .env("SSH_ASKPASS", &ask)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("uid=0(root)"), "{out:?}");
    assert!(text.contains("payroll"), "{out:?}");
    let seen: Vec<What> = seen.try_iter().collect();
    assert!(matches!(&seen[0], What::Client { name } if name.starts_with("OpenSSH")));
    assert_eq!(
        seen[1..],
        [
            What::Login {
                user: "root".into(),
                password: Some("letmein".into()),
                scrambled: None,
                inside: true,
            },
            What::Command {
                line: "id; ls /srv".into()
            },
        ]
    );
}

fn curl(port: u16, args: &[&str]) -> String {
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "10"])
        .args(args)
        .arg(format!("http://127.0.0.1:{port}/login"))
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn curl_logs_in_to_the_web_page() {
    if !have("curl") {
        return;
    }
    let (port, seen) = serve(Kind::Web, 0);
    let page = curl(
        port,
        &[
            "--data-urlencode",
            "username=admin",
            "--data-urlencode",
            "password=a&b c",
        ],
    );
    assert!(page.contains("Wrong user name"), "{page}");
    let seen: Vec<What> = seen.try_iter().collect();
    assert!(seen.iter().any(|w| matches!(w, What::Login { user, password: Some(p), .. } if user == "admin" && p == "a&b c")), "{seen:?}");
}
