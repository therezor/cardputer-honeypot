//! The honeypot's helper: binds the low ports and opens the capture.
//!
//! systemd starts it when the app connects to its socket. It runs as a
//! user of its own with two capabilities, answers fixed requests
//! (`honeypot::grant`), and exits once nobody has asked for a while.

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(linux::main());
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cardputer-honeypot-helper runs on the device only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use honeypot::grant::{self, Request};
    use honeypot::packet;
    use honeypot::sys::{self, Proto};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    /// The first fd systemd passes.
    const LISTENER: RawFd = 3;
    const IDLE_MS: i32 = 10_000;
    /// Two or three ARP requests a second for a few seconds, and a scan's
    /// first burst. More is dropped by the kernel, not queued.
    const CAPTURE_BUF: i32 = 128 * 1024;

    pub fn main() -> i32 {
        let ours = std::process::id().to_string();
        if std::env::var("LISTEN_PID").ok() != Some(ours) {
            eprintln!("start me from cardputer-honeypot-helper.socket");
            return 1;
        }
        loop {
            let mut p = libc::pollfd {
                fd: LISTENER,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: p is one valid pollfd.
            match unsafe { libc::poll(&raw mut p, 1, IDLE_MS) } {
                0 => return 0,
                n if n < 0 => return 1,
                _ => {}
            }
            // SAFETY: accept4 with no address to fill.
            let fd = unsafe {
                libc::accept4(
                    LISTENER,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            if fd >= 0 {
                // SAFETY: accept4 gave a new fd that is ours alone.
                serve(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }

    fn serve(conn: OwnedFd) {
        let sock = conn.as_raw_fd();
        if !person(sock) || patience(sock).is_err() {
            return;
        }
        let mut buf = [0u8; grant::MAX_REQUEST];
        let Ok((n, fds)) = sys::recv_with_fds(sock, &mut buf) else {
            return;
        };
        let sent = match (Request::parse(&buf[..n]), &fds[..]) {
            (Some(Request::Bind(ports)), fds) if ports.len() == fds.len() => {
                let r: Vec<i32> = ports
                    .iter()
                    .zip(fds)
                    .map(|(&(proto, port), fd)| errno(bind(proto, port, fd.as_raw_fd())))
                    .collect();
                sys::send_with_fds(sock, grant::encode_bound(&r).as_bytes(), &[])
            }
            (Some(Request::Capture), [probe]) => match capture(probe.as_raw_fd()) {
                Ok(fd) => sys::send_with_fds(sock, b"ok", &[fd.as_raw_fd()]),
                Err(e) => sys::send_with_fds(sock, format!("error\t{e}").as_bytes(), &[]),
            },
            _ => sys::send_with_fds(sock, b"error\tunknown request", &[]),
        };
        if let Err(e) = sent {
            eprintln!("answer: {e}");
        }
    }

    fn errno(r: io::Result<()>) -> i32 {
        r.err().map_or(0, |e| e.raw_os_error().unwrap_or(libc::EIO))
    }

    /// People, and root for a stock image whose launcher runs as it: not
    /// system services.
    fn person(sock: RawFd) -> bool {
        // SAFETY: an all-zero ucred is valid, and the kernel fills it.
        unsafe {
            let mut c: libc::ucred = std::mem::zeroed();
            let mut len = size_of::<libc::ucred>() as libc::socklen_t;
            libc::getsockopt(
                sock,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut c).cast(),
                &raw mut len,
            ) == 0
                && (c.uid == 0 || (1000..60000).contains(&c.uid))
        }
    }

    /// A client that says nothing can't hold the helper.
    fn patience(sock: RawFd) -> io::Result<()> {
        let wait = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        for name in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            // SAFETY: wait is a timeval of the length given.
            sys::check(unsafe {
                libc::setsockopt(
                    sock,
                    libc::SOL_SOCKET,
                    name,
                    (&raw const wait).cast(),
                    size_of::<libc::timeval>() as libc::socklen_t,
                )
            })?;
        }
        Ok(())
    }

    /// Binds the app's own socket, so the port opens in the app's network: a
    /// sandbox with its network off gets a port no one can reach.
    fn bind(proto: Proto, port: u16, fd: RawFd) -> io::Result<()> {
        let (kind, number) = match proto {
            Proto::Tcp => (libc::SOCK_STREAM, libc::IPPROTO_TCP),
            Proto::Udp => (libc::SOCK_DGRAM, libc::IPPROTO_UDP),
        };
        if sys::get_int(fd, libc::SOL_SOCKET, libc::SO_TYPE)? != kind
            || sys::get_int(fd, libc::SOL_SOCKET, libc::SO_PROTOCOL)? != number
        {
            return Err(io::Error::from_raw_os_error(libc::EPROTOTYPE));
        }
        sys::bind_any(fd, port)
    }

    fn netns(fd: RawFd) -> io::Result<u64> {
        let mut cookie = 0u64;
        let mut len = size_of::<u64>() as libc::socklen_t;
        // SAFETY: cookie and len are valid for the kernel to write.
        sys::check(unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NETNS_COOKIE,
                (&raw mut cookie).cast(),
                &raw mut len,
            )
        })?;
        Ok(cookie)
    }

    /// The packet socket. It is made for no protocol and hears nothing until
    /// the filter is on and locked.
    fn capture(probe: RawFd) -> io::Result<OwnedFd> {
        // SAFETY: socket returns a new fd or -1.
        let fd = unsafe {
            let fd = sys::check(libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            ))?;
            OwnedFd::from_raw_fd(fd)
        };
        let raw = fd.as_raw_fd();
        if netns(probe)? != netns(raw)? {
            return Err(io::Error::other("the app's network is off"));
        }
        let mut prog = packet::filter();
        let f = libc::sock_fprog {
            len: prog.len() as u16,
            filter: prog.as_mut_ptr().cast(),
        };
        // SAFETY: Insn is laid out as sock_filter, and prog outlives the call.
        sys::check(unsafe {
            libc::setsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&raw const f).cast(),
                size_of::<libc::sock_fprog>() as libc::socklen_t,
            )
        })?;
        sys::set_int(raw, libc::SOL_SOCKET, libc::SO_LOCK_FILTER, 1)?;
        sys::set_int(raw, libc::SOL_SOCKET, libc::SO_RCVBUF, CAPTURE_BUF)?;
        // SAFETY: an all-zero sockaddr_ll is every interface.
        unsafe {
            let mut a: libc::sockaddr_ll = std::mem::zeroed();
            a.sll_family = libc::AF_PACKET as u16;
            a.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            sys::check(libc::bind(
                raw,
                (&raw const a).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            ))?;
        }
        for index in radios() {
            // Not fatal: without it a radio hears probes, and no sweeps.
            if let Err(e) = hear_all(raw, index) {
                eprintln!("interface {index}: {e}");
            }
        }
        Ok(fd)
    }

    /// The Wi-Fi interfaces' numbers.
    fn radios() -> Vec<i32> {
        let Ok(dir) = std::fs::read_dir("/sys/class/net") else {
            return Vec::new();
        };
        dir.flatten()
            .filter(|e| e.path().join("phy80211").exists())
            .filter_map(|e| std::fs::read_to_string(e.path().join("ifindex")).ok())
            .filter_map(|s| s.trim().parse().ok())
            .collect()
    }

    /// The radio's firmware answers ARP by itself and keeps it from the
    /// kernel, unless its interface is promiscuous. The filter still passes
    /// ARP and probes to us alone, and this ends when the socket closes.
    fn hear_all(fd: RawFd, index: i32) -> io::Result<()> {
        // SAFETY: an all-zero packet_mreq is valid and lives across the call.
        unsafe {
            let mut m: libc::packet_mreq = std::mem::zeroed();
            m.mr_ifindex = index;
            m.mr_type = libc::PACKET_MR_PROMISC as u16;
            sys::check(libc::setsockopt(
                fd,
                libc::SOL_PACKET,
                libc::PACKET_ADD_MEMBERSHIP,
                (&raw const m).cast(),
                size_of::<libc::packet_mreq>() as libc::socklen_t,
            ))?;
        }
        Ok(())
    }
}
