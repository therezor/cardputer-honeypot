//! Every decoy on its port plus 10000, on this machine alone, printing what
//! each stranger does. For trying real clients against them.
//!
//!     cargo run --example serve

use honeypot::decoy::{Host, Io, Kind, Look, ssh::HostKey};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

fn main() {
    let tries: Arc<Mutex<HashMap<Kind, u32>>> = Arc::default();
    let mut threads = Vec::new();
    for kind in Kind::ALL {
        let port = 10_000 + kind.port();
        let listener = match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("{port}: {e}");
                continue;
            }
        };
        println!("{:<16} {port}", kind.name());
        let tries = tries.clone();
        threads.push(std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let tries = tries.clone();
                std::thread::spawn(move || talk(kind, stream, &tries));
            }
        }));
    }
    for t in threads {
        let _ = t.join();
    }
}

fn talk(kind: Kind, mut s: std::net::TcpStream, tries: &Mutex<HashMap<Kind, u32>>) {
    let host = Host {
        name: "NAS-BACKUP".into(),
        look: Look::Nas,
    };
    let mut decoy = kind.decoy(&HostKey::from_seed([7; 32]));
    let mut buf = [0u8; 4096];
    let mut n = None;
    loop {
        let mut t = *tries.lock().unwrap().entry(kind).or_default();
        let mut io = Io::new(&host, &mut t);
        match n {
            None => decoy.open(&mut io),
            Some(n) => decoy.input(&buf[..n], &mut io),
        }
        for w in &io.seen {
            println!("{}: {}", kind.name(), serde_json::to_string(w).unwrap());
        }
        let (out, close) = (std::mem::take(&mut io.out), io.close);
        tries.lock().unwrap().insert(kind, t);
        if s.write_all(&out).is_err() || close {
            return;
        }
        match s.read(&mut buf) {
            Ok(got) if got > 0 => n = Some(got),
            _ => return,
        }
    }
}
