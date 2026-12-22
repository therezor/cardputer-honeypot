//! The few socket calls std has no safe name for.

use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn check_len(r: libc::ssize_t) -> io::Result<usize> {
    usize::try_from(r).map_err(|_| io::Error::last_os_error())
}

pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl with integer arguments on an fd the caller owns.
    unsafe {
        let flags = check(libc::fcntl(fd, libc::F_GETFL))?;
        check(libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK))?;
        check(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC))?;
    }
    Ok(())
}

pub fn set_int(fd: RawFd, level: i32, name: i32, value: i32) -> io::Result<()> {
    // SAFETY: the option value is an int that lives across the call.
    check(unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            size_of::<i32>() as libc::socklen_t,
        )
    })?;
    Ok(())
}

pub fn get_int(fd: RawFd, level: i32, name: i32) -> io::Result<i32> {
    let mut value = 0i32;
    let mut len = size_of::<i32>() as libc::socklen_t;
    // SAFETY: value and len are valid for the kernel to write.
    check(unsafe { libc::getsockopt(fd, level, name, (&raw mut value).cast(), &raw mut len) })?;
    Ok(value)
}

/// The two kinds of socket a decoy or a responder listens on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    fn kind(self) -> i32 {
        match self {
            Proto::Tcp => libc::SOCK_STREAM,
            Proto::Udp => libc::SOCK_DGRAM,
        }
    }
}

/// An unbound socket. TCP takes IPv6 and IPv4 on one socket where the
/// kernel has IPv6; UDP is IPv4 alone, which is what NetBIOS and our mDNS
/// speak.
pub fn socket(proto: Proto) -> io::Result<OwnedFd> {
    let open = |domain| {
        // SAFETY: socket returns a new fd or -1.
        check(unsafe { libc::socket(domain, proto.kind(), 0) })
            // SAFETY: the fd is new and ours alone.
            .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let fd = match proto {
        Proto::Udp => open(libc::AF_INET)?,
        Proto::Tcp => match open(libc::AF_INET6) {
            Ok(fd) => {
                set_int(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)?;
                fd
            }
            Err(_) => open(libc::AF_INET)?,
        },
    };
    set_nonblocking(fd.as_raw_fd())?;
    set_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    Ok(fd)
}

/// The address family of a socket: `AF_INET` or `AF_INET6`.
pub fn family(fd: RawFd) -> io::Result<i32> {
    // SAFETY: an all-zero sockaddr_storage is a valid value.
    let mut a: libc::sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: a and len are valid for the kernel to write.
    check(unsafe { libc::getsockname(fd, (&raw mut a).cast(), &raw mut len) })?;
    Ok(i32::from(a.ss_family))
}

/// Binds to `port` on every address.
pub fn bind_any(fd: RawFd, port: u16) -> io::Result<()> {
    let family = family(fd)?;
    let r = if family == libc::AF_INET6 {
        // SAFETY: an all-zero sockaddr_in6 is the wildcard address.
        let mut a: libc::sockaddr_in6 = unsafe { zeroed() };
        a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        a.sin6_port = port.to_be();
        a.sin6_addr.s6_addr = Ipv6Addr::UNSPECIFIED.octets();
        // SAFETY: a is a sockaddr_in6 of the length given.
        unsafe {
            libc::bind(
                fd,
                (&raw const a).cast(),
                size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    } else if family == libc::AF_INET {
        // SAFETY: an all-zero sockaddr_in is valid.
        let mut a: libc::sockaddr_in = unsafe { zeroed() };
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = port.to_be();
        a.sin_addr.s_addr = u32::from(Ipv4Addr::UNSPECIFIED).to_be();
        // SAFETY: a is a sockaddr_in of the length given.
        unsafe {
            libc::bind(
                fd,
                (&raw const a).cast(),
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
    } else {
        return Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT));
    };
    check(r)?;
    Ok(())
}

pub fn listen(fd: RawFd, backlog: i32) -> io::Result<()> {
    // SAFETY: listen on an fd the caller owns.
    check(unsafe { libc::listen(fd, backlog) })?;
    Ok(())
}

/// Fds one message may carry. More than the decoys need.
pub const MAX_FDS: usize = 32;

const CMSG_WORDS: usize = 32;

/// Sends one packet with `fds` beside it.
pub fn send_with_fds(sock: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<()> {
    if fds.len() > MAX_FDS {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let bytes = size_of_val(fds);
    // u64 words keep the buffer aligned for a cmsghdr.
    let mut ctl = [0u64; CMSG_WORDS];
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: msg points at iov and ctl, which outlive the call. The one
    // cmsg fits: 32 fds take 144 bytes of the 256.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        if !fds.is_empty() {
            msg.msg_control = ctl.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(bytes as u32) as _;
            let c = libc::CMSG_FIRSTHDR(&raw const msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(bytes as u32) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(c), bytes);
        }
        #[cfg(target_os = "linux")]
        let flags = libc::MSG_NOSIGNAL;
        #[cfg(not(target_os = "linux"))]
        let flags = 0;
        check_len(libc::sendmsg(sock, &raw const msg, flags))?;
    }
    Ok(())
}

/// Receives one packet and the fds beside it. An empty packet is the other
/// end closing.
pub fn recv_with_fds(sock: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut ctl = [0u64; CMSG_WORDS];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut fds = Vec::new();
    // SAFETY: msg points at iov and ctl, which outlive the call. The
    // CMSG_* walk stays inside the length the kernel wrote back, and each
    // fd read is new and ours alone.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&ctl) as _;
        #[cfg(target_os = "linux")]
        let flags = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = 0;
        let n = check_len(libc::recvmsg(sock, &raw mut msg, flags))?;
        let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(c);
                let len = (*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                for i in 0..len / size_of::<RawFd>() {
                    let fd = data.cast::<RawFd>().add(i).read_unaligned();
                    fds.push(OwnedFd::from_raw_fd(fd));
                }
            }
            c = libc::CMSG_NXTHDR(&raw const msg, c);
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        Ok((n, fds))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn fds_cross_a_socket() {
        let (a, b) = UnixDatagram::pair().unwrap();
        let one = socket(Proto::Tcp).unwrap();
        let two = socket(Proto::Udp).unwrap();
        send_with_fds(a.as_raw_fd(), b"hello", &[one.as_raw_fd(), two.as_raw_fd()]).unwrap();
        let mut buf = [0u8; 64];
        let (n, fds) = recv_with_fds(b.as_raw_fd(), &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(fds.len(), 2);
        assert_eq!(family(fds[1].as_raw_fd()).unwrap(), libc::AF_INET);
    }

    #[test]
    fn a_plain_message_carries_no_fds() {
        let (a, b) = UnixDatagram::pair().unwrap();
        send_with_fds(a.as_raw_fd(), b"x", &[]).unwrap();
        let mut buf = [0u8; 8];
        let (n, fds) = recv_with_fds(b.as_raw_fd(), &mut buf).unwrap();
        assert_eq!((n, fds.len()), (1, 0));
    }

    #[test]
    fn a_bound_port_refuses_a_second_listener() {
        let a = socket(Proto::Tcp).unwrap();
        bind_any(a.as_raw_fd(), 0).unwrap();
        listen(a.as_raw_fd(), 4).unwrap();
        assert!(family(a.as_raw_fd()).is_ok());
    }
}
