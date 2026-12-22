//! Reading what strangers send: every read is checked, nothing panics.

/// Walks a buffer. Each read is None once the bytes run out.
#[derive(Clone)]
pub struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Reader<'a> {
        Reader { b }
    }

    pub fn left(&self) -> usize {
        self.b.len()
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.b.split_at_checked(n)?;
        self.b = tail;
        Some(head)
    }

    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    pub fn be16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub fn be32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    pub fn le16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub fn le32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    /// Up to a NUL, which is taken too.
    pub fn cstr(&mut self) -> Option<&'a [u8]> {
        let at = self.b.iter().position(|&b| b == 0)?;
        let s = self.take(at)?;
        self.take(1)?;
        Some(s)
    }

    /// A big-endian u16 length, then that many bytes.
    pub fn be16_bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.be16()?;
        self.take(n.into())
    }

    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.b)
    }
}

/// The longest text kept from one field a stranger sent.
pub const TEXT_MAX: usize = 400;

/// A stranger's bytes as text fit for a screen, a log line and a message:
/// one line, no control or direction-changing characters, bounded.
pub fn clean(b: &[u8]) -> String {
    let text = String::from_utf8_lossy(&b[..b.len().min(TEXT_MAX * 4)]);
    let mut out = String::new();
    for (i, c) in text.trim_end_matches(['\r', '\n']).chars().enumerate() {
        if i == TEXT_MAX {
            out.push('…');
            break;
        }
        out.push(match c {
            '\t' | '\r' | '\n' => ' ',
            c if c.is_control() => '·',
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' => '·',
            c => c,
        });
    }
    out
}

/// UTF-16LE, as Windows protocols carry text.
pub fn clean_utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks()
        .0
        .iter()
        .take(TEXT_MAX + 1)
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    clean(String::from_utf16_lossy(&units).as_bytes())
}

pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

pub fn hex(b: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    b.iter()
        .flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]])
        .map(char::from)
        .collect()
}

/// Standard or URL-safe base64, padding optional.
pub fn base64(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3 + 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in s.iter().take_while(|&&c| c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6 | u32::from(v)) & 0xff_ffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// `%41` and `+`, as a web form sends them.
pub fn unescape_form(s: &[u8]) -> Vec<u8> {
    let digit = |b: Option<&u8>| b.and_then(|&b| (b as char).to_digit(16));
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while let Some(&b) = s.get(i) {
        i += 1;
        out.push(match b {
            b'+' => b' ',
            b'%' => match (digit(s.get(i)), digit(s.get(i + 1))) {
                (Some(h), Some(l)) => {
                    i += 2;
                    (h * 16 + l) as u8
                }
                _ => b'%',
            },
            b => b,
        });
    }
    out
}

/// Takes bytes in and gives whole lines out, without the line's end.
#[derive(Default)]
pub struct Lines {
    buf: Vec<u8>,
}

/// A longer line is given out cut at this length.
const LINE_MAX: usize = 4096;

impl Lines {
    pub fn push(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// One line, without its end, once it has come.
    pub fn line(&mut self) -> Option<Vec<u8>> {
        let at = self.buf.iter().position(|&b| b == b'\n');
        let (end, skip) = match at {
            Some(at) if at <= LINE_MAX => (at, at + 1),
            _ if self.buf.len() > LINE_MAX => (LINE_MAX, LINE_MAX),
            _ => return None,
        };
        let mut line: Vec<u8> = self.buf.drain(..skip).take(end).collect();
        while line.last() == Some(&b'\r') {
            line.pop();
        }
        Some(line)
    }

    /// Exactly `n` bytes, once they have come.
    pub fn take(&mut self, n: usize) -> Option<Vec<u8>> {
        (self.buf.len() >= n).then(|| self.buf.drain(..n).collect())
    }
}

/// Random bytes from the kernel, for challenges, ids and one-time keys.
pub fn random<const N: usize>() -> [u8; N] {
    use std::io::Read;
    let mut b = [0u8; N];
    // Every Linux and macOS has it, and a sandbox binds it.
    if let Err(e) = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)) {
        eprintln!("urandom: {e}");
        std::process::exit(1);
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleaned_text_is_one_safe_line() {
        assert_eq!(clean(b"root\r\n"), "root");
        assert_eq!(clean(b"a\x1b[2Jb\x00\xff"), "a·[2Jb·\u{fffd}");
        assert_eq!(clean("x\u{202e}gpj".as_bytes()), "x·gpj");
        let long = clean(&[b'a'; 9000]);
        assert_eq!(long.chars().count(), TEXT_MAX + 1);
        assert_eq!(clean_utf16(&utf16("sa")), "sa");
    }

    #[test]
    fn lines_come_whole_and_bounded() {
        let mut l = Lines::default();
        l.push(b"one\r\ntw");
        assert_eq!(l.line().as_deref(), Some(&b"one"[..]));
        assert_eq!(l.line(), None);
        l.push(b"o\n");
        assert_eq!(l.line().as_deref(), Some(&b"two"[..]));
        l.push(&[b'x'; LINE_MAX + 10]);
        assert_eq!(l.line().map(|v| v.len()), Some(LINE_MAX));
        assert_eq!(l.line(), None);
    }

    #[test]
    fn decodes_base64_and_forms() {
        assert_eq!(
            base64(b"YWRtaW46MTIzNA==").as_deref(),
            Some(&b"admin:1234"[..])
        );
        assert_eq!(base64(b"a*b"), None);
        assert_eq!(unescape_form(b"p%40ss+w%zz%4"), b"p@ss w%zz%4");
        assert_eq!(hex(&[0, 0xaf]), "00af");
    }

    #[test]
    fn a_reader_never_runs_past_the_end() {
        let mut r = Reader::new(&[0, 9, 1]);
        assert_eq!(r.be16_bytes(), None);
        assert_eq!(Reader::new(b"ab").cstr(), None);
        assert_eq!(r.left(), 1);
    }
}
