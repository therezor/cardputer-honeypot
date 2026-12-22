//! Times of day, in the device's time zone.

fn local(at: u64) -> libc::tm {
    // The cast's type is time_t, whose name libc deprecates on musl.
    let at = at as _;
    // SAFETY: an all-zero tm is valid, and localtime_r writes it from at.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&raw const at, &raw mut tm);
        tm
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Now, as HTTP's Date header has it.
pub fn http() -> String {
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    http_at(at)
}

fn http_at(at: u64) -> String {
    let at = at as _;
    // SAFETY: as in local.
    let t = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::gmtime_r(&raw const at, &raw mut tm);
        tm
    };
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        DAYS[t.tm_wday.clamp(0, 6) as usize],
        t.tm_mday,
        MONTHS[t.tm_mon.clamp(0, 11) as usize],
        t.tm_year + 1900,
        t.tm_hour,
        t.tm_min,
        t.tm_sec
    )
}

/// `14:32` today, `12 Dec` before.
pub fn short(at: u64, now: u64) -> String {
    let (t, n) = (local(at), local(now));
    if (t.tm_year, t.tm_yday) == (n.tm_year, n.tm_yday) {
        format!("{:02}:{:02}", t.tm_hour, t.tm_min)
    } else {
        format!("{} {}", t.tm_mday, MONTHS[t.tm_mon.clamp(0, 11) as usize])
    }
}

/// `14:32:05`, for events close together.
pub fn clock(at: u64) -> String {
    let t = local(at);
    format!("{:02}:{:02}:{:02}", t.tm_hour, t.tm_min, t.tm_sec)
}

/// `12 Dec, 14:32`.
pub fn day(at: u64) -> String {
    let t = local(at);
    let month = MONTHS[t.tm_mon.clamp(0, 11) as usize];
    format!("{} {month}, {:02}:{:02}", t.tm_mday, t.tm_hour, t.tm_min)
}

/// `2026-12-22 14:32:05`.
pub fn full(at: u64) -> String {
    let t = local(at);
    format!(
        "{}-{:02}-{:02} {}",
        t.tm_year + 1900,
        t.tm_mon + 1,
        t.tm_mday,
        clock(at)
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_header_date_is_gmt() {
        assert_eq!(super::http_at(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
    }
}
