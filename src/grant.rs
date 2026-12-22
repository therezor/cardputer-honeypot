//! What the app asks its helper for, and the app's side of asking.
//!
//! The sandbox can't bind a port below 1024 or read other hosts' ARP. The
//! helper does those two things and no others. The app makes the sockets
//! and the helper only binds them, so a port lands in the app's own network:
//! an app whose network the user turned off gains nothing.

use crate::sys::{self, Proto};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::Path;

pub const SOCKET: &str = "/run/cardputer-honeypot/helper.sock";

/// The low ports the helper binds. Any other is refused.
pub const LOW_PORTS: &[(Proto, u16)] = &[
    (Proto::Tcp, 21),
    (Proto::Tcp, 22),
    (Proto::Tcp, 23),
    (Proto::Tcp, 80),
    (Proto::Tcp, 445),
    (Proto::Udp, 137),
];

pub const MAX_REQUEST: usize = 512;

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    /// One socket comes beside it for each port.
    Bind(Vec<(Proto, u16)>),
    /// One socket comes beside it, to show which network the app is in.
    Capture,
}

impl Request {
    pub fn encode(&self) -> String {
        match self {
            Request::Capture => "capture".into(),
            Request::Bind(ports) => {
                let mut s = String::from("bind");
                for (proto, port) in ports {
                    let p = match proto {
                        Proto::Tcp => "tcp",
                        Proto::Udp => "udp",
                    };
                    s.push_str(&format!("\t{p}:{port}"));
                }
                s
            }
        }
    }

    /// None for anything but a whole, allowed request.
    pub fn parse(text: &[u8]) -> Option<Request> {
        let text = std::str::from_utf8(text).ok()?;
        let mut words = text.split('\t');
        match words.next()? {
            "capture" => words.next().is_none().then_some(Request::Capture),
            "bind" => {
                let ports = words
                    .map(|w| {
                        let (proto, port) = w.split_once(':')?;
                        let proto = match proto {
                            "tcp" => Proto::Tcp,
                            "udp" => Proto::Udp,
                            _ => return None,
                        };
                        let want = (proto, port.parse().ok()?);
                        LOW_PORTS.contains(&want).then_some(want)
                    })
                    .collect::<Option<Vec<_>>>()?;
                (!ports.is_empty() && ports.len() <= LOW_PORTS.len())
                    .then_some(Request::Bind(ports))
            }
            _ => None,
        }
    }
}

/// `ok` and an errno for each port, 0 for one that is bound.
pub fn encode_bound(results: &[i32]) -> String {
    let mut s = String::from("ok");
    for r in results {
        s.push_str(&format!("\t{r}"));
    }
    s
}

pub fn parse_bound(text: &[u8], ports: usize) -> Option<Vec<i32>> {
    let text = std::str::from_utf8(text).ok()?;
    let rest = text.strip_prefix("ok\t")?;
    let v = rest
        .split('\t')
        .map(|w| w.parse().ok())
        .collect::<Option<Vec<i32>>>()?;
    (v.len() == ports).then_some(v)
}

#[derive(Debug)]
pub enum Refused {
    /// No helper answers: stock firmware without systemd, or a host.
    NoHelper(io::Error),
    /// It answered no, and why.
    Said(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::NoHelper(e) => write!(f, "helper: {e}"),
            Refused::Said(why) => write!(f, "helper: {why}"),
        }
    }
}

/// How long the app waits: the helper answers in a few ms once it runs, and
/// systemd takes some hundred to start it.
const WAIT_SECS: i64 = 5;

fn connect(path: &Path) -> io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: socket returns a new fd or -1; an all-zero sockaddr_un is
    // valid and the path is checked to fit with its NUL.
    unsafe {
        let fd = sys::check(libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0))?;
        let fd = OwnedFd::from_raw_fd(fd);
        sys::check(libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC))?;
        let wait = libc::timeval {
            tv_sec: WAIT_SECS as _,
            tv_usec: 0,
        };
        for name in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            sys::check(libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                name,
                (&raw const wait).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            ))?;
        }
        let mut a: libc::sockaddr_un = std::mem::zeroed();
        a.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let path = path.as_os_str().as_bytes();
        if path.len() >= a.sun_path.len() {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        for (to, from) in a.sun_path.iter_mut().zip(path) {
            *to = *from as libc::c_char;
        }
        sys::check(libc::connect(
            fd.as_raw_fd(),
            (&raw const a).cast(),
            size_of::<libc::sockaddr_un>() as libc::socklen_t,
        ))?;
        Ok(fd)
    }
}

fn ask(path: &Path, req: &Request, fds: &[RawFd]) -> Result<(Vec<u8>, Vec<OwnedFd>), Refused> {
    let sock = connect(path).map_err(Refused::NoHelper)?;
    let mut buf = vec![0u8; MAX_REQUEST];
    let (n, got) = sys::send_with_fds(sock.as_raw_fd(), req.encode().as_bytes(), fds)
        .and_then(|()| sys::recv_with_fds(sock.as_raw_fd(), &mut buf))
        .map_err(Refused::NoHelper)?;
    buf.truncate(n);
    if buf.starts_with(b"ok") {
        return Ok((buf, got));
    }
    let said = String::from_utf8_lossy(&buf);
    let why = said.strip_prefix("error\t").unwrap_or("no answer");
    Err(Refused::Said(why.to_string()))
}

/// Has the helper bind each socket to its port. One errno a port, 0 for
/// bound: a port in use is no failure of the rest.
pub fn bind(path: &Path, want: &[(Proto, u16, RawFd)]) -> Result<Vec<i32>, Refused> {
    let ports = want.iter().map(|w| (w.0, w.1)).collect();
    let fds: Vec<RawFd> = want.iter().map(|w| w.2).collect();
    let (text, _) = ask(path, &Request::Bind(ports), &fds)?;
    parse_bound(&text, want.len()).ok_or_else(|| Refused::Said("garbled answer".into()))
}

/// The filtered capture (`packet.rs`), non-blocking.
pub fn capture(path: &Path) -> Result<OwnedFd, Refused> {
    let probe = sys::socket(Proto::Udp).map_err(Refused::NoHelper)?;
    let (_, mut fds) = ask(path, &Request::Capture, &[probe.as_raw_fd()])?;
    let fd = fds
        .pop()
        .ok_or_else(|| Refused::Said("no capture came".into()))?;
    sys::set_nonblocking(fd.as_raw_fd()).map_err(Refused::NoHelper)?;
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_survive_the_trip() {
        for r in [Request::Capture, Request::Bind(LOW_PORTS.to_vec())] {
            assert_eq!(Request::parse(r.encode().as_bytes()), Some(r));
        }
    }

    #[test]
    fn only_listed_ports_pass() {
        for bad in [
            "bind",
            "bind\t",
            "bind\ttcp:25",
            "bind\tudp:22",
            "bind\ttcp:22\ttcp:99999",
            "bind\ttcp:-1",
            "bind\ttcp:22\ttcp:22\ttcp:22\ttcp:22\ttcp:22\ttcp:22\ttcp:22",
            "capture\tall",
            "run\tsh",
            "",
        ] {
            assert_eq!(Request::parse(bad.as_bytes()), None, "{bad}");
        }
        assert_eq!(Request::parse(b"bind\ttcp:\xff"), None);
    }

    #[test]
    fn an_answer_names_every_port_or_nothing() {
        let s = encode_bound(&[0, 98]);
        assert_eq!(parse_bound(s.as_bytes(), 2), Some(vec![0, 98]));
        assert_eq!(parse_bound(s.as_bytes(), 3), None);
        assert_eq!(parse_bound(b"error\tno", 1), None);
    }

    #[test]
    fn a_missing_helper_is_said_plainly() {
        let e = capture(Path::new("/nonexistent/helper.sock")).unwrap_err();
        assert!(matches!(e, Refused::NoHelper(_)));
    }
}
