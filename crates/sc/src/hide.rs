//! Hides the values of secrets in text that is kept or shown: logs of
//! commands, transcripts, what an agent's tools answer (T192).
//!
//! A value is found as it is, and as it stands in a JSON text (also one
//! inside another), an address, HTML, a shell's quotes, or base64, in lines
//! too. A program that changes a secret in another way before it prints it
//! gets past this.

use crate::env::SECRET_MIN;
use std::io::{self, Read};

/// The ways one character of a value may be written.
type Place = Vec<Vec<u8>>;

/// One value, in one kind of writing.
#[derive(Debug, Clone)]
struct Word {
    name: String,
    places: Vec<Place>,
    /// The end of a line may come between any two characters.
    wraps: bool,
}

/// How data stands to a word that would begin where it begins.
enum Fit {
    No,
    /// So far it is one, and the data ends.
    Part,
    /// It is one, this long.
    Whole(usize),
}

/// Values to hide, and the names shown in their place.
#[derive(Debug, Clone, Default)]
pub struct Hide {
    words: Vec<Word>,
    /// Words by the first byte they can begin with.
    first: Vec<Vec<u32>>,
    /// Which two bytes one can begin with: nearly all text stops here.
    two: Vec<bool>,
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// Shortest piece of base64 that is told from ordinary text.
const B64_MIN: usize = 7;
const BREAKS: [&[u8]; 6] = [b"\n", b"\r\n", b"\\n", b"\\r\\n", b"\\\\n", b"\\\\r\\\\n"];

/// The letters of `v` in base64 that are the same whatever stands around
/// it, when it starts `skip` bytes into a group of three.
fn base64_core(v: &[u8], skip: usize) -> Vec<u8> {
    let mut bits = vec![0u8; skip];
    bits.extend_from_slice(v);
    let mut out = vec![];
    for c in bits.chunks(3) {
        let n = c.iter().fold(0u32, |a, b| a << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        for i in 0..4 {
            out.push(B64[(n >> (18 - 6 * i) & 63) as usize]);
        }
    }
    // Letters that also hold bits of a neighbour are left out.
    let from = (skip * 8).div_ceil(6);
    let to = bits.len() * 8 / 6;
    out[from..to].to_vec()
}

/// `b` as addresses write it.
fn percent(b: &[u8]) -> [Vec<u8>; 2] {
    let up: String = b.iter().map(|b| format!("%{b:02X}")).collect();
    let low = up.to_ascii_lowercase();
    [up.into_bytes(), low.into_bytes()]
}

/// Every way `c` is written where it cannot, or need not, stand as it is.
fn ways(c: char) -> Place {
    let mut buf = [0u8; 4];
    let raw = c.encode_utf8(&mut buf).as_bytes().to_vec();
    let mut v: Place = vec![raw.clone()];
    if c.is_ascii_alphanumeric() {
        return v;
    }
    v.extend(percent(&raw));
    let mut add = |s: String| v.push(s.into_bytes());
    // JSON, and JSON that stands inside JSON.
    let mut units = [0u16; 2];
    let hex: String = c
        .encode_utf16(&mut units)
        .iter()
        .map(|u| format!("\\u{u:04x}"))
        .collect();
    let up = hex.to_ascii_uppercase().replace("\\U", "\\u");
    for h in [hex, up] {
        add(h.replace('\\', "\\\\"));
        add(h);
    }
    let short = match c {
        '\n' => "\\n",
        '\r' => "\\r",
        '\t' => "\\t",
        '"' => "\\\"",
        '\\' => "\\\\",
        '/' => "\\/",
        _ => "",
    };
    if !short.is_empty() {
        add(short.into());
        add(short.replace('\\', "\\\\").replace('"', "\\\""));
    }
    if c.is_ascii_punctuation() || c == ' ' {
        // As a shell quotes it.
        add(format!("\\{c}"));
        add(format!("&#{};", u32::from(c)));
    }
    let named = match c {
        ' ' => "+",
        '\'' => "'\\''",
        '"' => "&quot;",
        '&' => "&amp;",
        '<' => "&lt;",
        '>' => "&gt;",
        _ => "",
    };
    if !named.is_empty() {
        add(named.into());
    }
    if c == '\n' {
        for s in ["\r\n", "%0D%0A", "%0d%0a", "\\r\\n"] {
            add(s.into());
        }
    }
    if !c.is_ascii() {
        add(raw.iter().map(|b| format!("\\x{b:02x}")).collect());
    }
    v.sort();
    v.dedup();
    v
}

impl Word {
    fn fit(&self, data: &[u8]) -> Fit {
        // Most of a value can only be written in one way.
        let mut n = 0;
        while let Some([w]) = self.places.get(n).map(Vec::as_slice) {
            match data.get(n) {
                None => return Fit::Part,
                Some(b) if *b == w[0] && w.len() == 1 => n += 1,
                Some(b'\n' | b'\r' | b'\\') if self.wraps => break,
                Some(_) => return Fit::No,
            }
        }
        // Every length the places so far may have.
        let mut at = vec![n];
        let mut next = vec![];
        let mut part = false;
        for (i, place) in self.places.iter().enumerate().skip(n) {
            if self.wraps && i > 0 {
                for n in 0..at.len() {
                    let rest = &data[at[n]..];
                    for b in BREAKS {
                        if rest.starts_with(b) {
                            at.push(at[n] + b.len());
                        } else if !rest.is_empty() && b.starts_with(rest) {
                            part = true;
                        }
                    }
                }
            }
            for n in &at {
                let rest = &data[*n..];
                for w in place {
                    if rest.starts_with(w) {
                        next.push(n + w.len());
                    } else if w.starts_with(rest) {
                        part = true;
                    }
                }
            }
            if next.is_empty() {
                return if part { Fit::Part } else { Fit::No };
            }
            next.sort_unstable();
            next.dedup();
            std::mem::swap(&mut at, &mut next);
            next.clear();
        }
        Fit::Whole(at.last().copied().unwrap_or(0))
    }
}

impl Hide {
    /// Hides each value, shown as `[secret NAME]`.
    pub fn new<'a>(secrets: impl Iterator<Item = (&'a str, &'a str)>) -> Hide {
        let mut words: Vec<Word> = vec![];
        let mut known = std::collections::HashSet::new();
        for (name, value) in secrets {
            let v = value.trim();
            let mut add = |places: Vec<Place>, wraps: bool, min: usize| {
                if places.len() >= min && known.insert((places.clone(), wraps)) {
                    words.push(Word {
                        name: name.into(),
                        places,
                        wraps,
                    });
                }
            };
            if v.len() < SECRET_MIN {
                continue;
            }
            add(v.chars().map(ways).collect(), false, 1);
            // One line at a time is how a key in a file is printed.
            if v.contains('\n') {
                for l in v.lines().map(str::trim) {
                    // Not the first and last lines, which every key has.
                    if !l.starts_with("-----") {
                        add(l.chars().map(ways).collect(), false, 12);
                    }
                }
            }
            for skip in 0..3 {
                let letters = base64_core(v.as_bytes(), skip)
                    .iter()
                    .map(|b| {
                        let mut p = ways(*b as char);
                        match b {
                            b'+' => p.push(b"-".to_vec()),
                            b'/' => p.push(b"_".to_vec()),
                            _ => {}
                        }
                        p
                    })
                    .collect();
                add(letters, true, B64_MIN);
            }
        }
        if words.is_empty() {
            return Hide::default();
        }
        let mut first = vec![vec![]; 256];
        let mut two = vec![false; 1 << 16];
        for (n, w) in words.iter().enumerate() {
            let mut then: Vec<u8> = w
                .places
                .get(1)
                .into_iter()
                .flatten()
                .map(|x| x[0])
                .collect();
            if w.wraps {
                then.extend(BREAKS.iter().map(|b| b[0]));
            }
            for x in &w.places[0] {
                let of = &mut first[usize::from(x[0])];
                if !of.contains(&(n as u32)) {
                    of.push(n as u32);
                }
                let mut pair = |b: u8| two[usize::from(x[0]) << 8 | usize::from(b)] = true;
                match x.get(1) {
                    Some(b) => pair(*b),
                    None => then.iter().for_each(|b| pair(*b)),
                }
            }
        }
        Hide { words, first, two }
    }

    /// Nothing to hide.
    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Goes through `data` and calls `found` with each value: where it
    /// starts, where it ends, its name. Gives where it stopped: at the end,
    /// or, unless this is the `last` of it, where a value may have begun
    /// that is not all there yet. `found` may end it by giving false.
    fn scan(
        &self,
        data: &[u8],
        last: bool,
        found: &mut dyn FnMut(usize, usize, &str) -> bool,
    ) -> usize {
        let mut i = 0;
        while i < data.len() {
            let a = usize::from(data[i]);
            let may = match data.get(i + 1) {
                Some(b) => self.two[a << 8 | usize::from(*b)],
                None => !self.first[a].is_empty(),
            };
            if !may {
                i += 1;
                continue;
            }
            let mut best: Option<(usize, &str)> = None;
            for n in &self.first[a] {
                let w = &self.words[*n as usize];
                match w.fit(&data[i..]) {
                    Fit::No => {}
                    Fit::Part if last => {}
                    // A longer one may come of it.
                    Fit::Part => return i,
                    Fit::Whole(n) => {
                        if best.is_none_or(|(m, _)| n > m) {
                            best = Some((n, &w.name));
                        }
                    }
                }
            }
            match best {
                None => i += 1,
                Some((n, name)) => {
                    if !found(i, i + n, name) {
                        return i;
                    }
                    i += n;
                }
            }
        }
        i
    }

    /// The part of `data` that is certain with every value hidden, how many
    /// there were, and where the uncertain part starts.
    fn hidden(&self, data: &[u8], last: bool) -> (Vec<u8>, u64, usize) {
        if self.is_empty() {
            return (data.to_vec(), 0, data.len());
        }
        let mut n = 0;
        let mut out = Vec::with_capacity(data.len());
        let mut at = 0;
        let end = self.scan(data, last, &mut |from, to, name| {
            n += 1;
            out.extend_from_slice(&data[at..from]);
            out.extend_from_slice(format!("[secret {name}]").as_bytes());
            at = to;
            true
        });
        out.extend_from_slice(&data[at..end]);
        (out, n, end)
    }

    /// `data` with every value hidden, and how many there were.
    pub fn bytes(&self, data: &[u8]) -> (Vec<u8>, u64) {
        let (out, n, _) = self.hidden(data, true);
        (out, n)
    }

    /// The same for text.
    pub fn text(&self, s: &str) -> String {
        if self.is_empty() {
            return s.into();
        }
        String::from_utf8_lossy(&self.bytes(s.as_bytes()).0).into_owned()
    }

    /// The name of the first secret whose value is in what `from` gives.
    pub fn find_in(&self, mut from: impl Read) -> io::Result<Option<String>> {
        if self.is_empty() {
            return Ok(None);
        }
        let mut buf = vec![0u8; 1 << 20];
        let mut held: Vec<u8> = vec![];
        loop {
            let n = from.read(&mut buf)?;
            held.extend_from_slice(&buf[..n]);
            let mut name = None;
            let to = self.scan(&held, n == 0, &mut |_, _, n| {
                name = Some(n.to_string());
                false
            });
            if name.is_some() || n == 0 {
                return Ok(name);
            }
            held.drain(..to);
        }
    }

    /// Hides values in a file that was written before they were known.
    /// Nobody may be writing to it. It stays the same file: programs may
    /// hold a lock on it.
    pub fn file(&self, p: &std::path::Path) -> io::Result<()> {
        use std::io::Write;
        if self.is_empty() || self.find_in(std::fs::File::open(p)?)?.is_none() {
            return Ok(());
        }
        let mut name = p.file_name().unwrap_or_default().to_os_string();
        name.push(".new");
        let tmp = p.with_file_name(name);
        let mut from = std::fs::File::open(p)?;
        crate::env::write_private(&tmp, b"")?;
        let mut to = std::fs::OpenOptions::new().append(true).open(&tmp)?;
        let mut s = Stream::new(self);
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = from.read(&mut buf)?;
            if n == 0 {
                break;
            }
            to.write_all(&s.feed(&buf[..n]))?;
        }
        to.write_all(&s.end())?;
        drop((from, to));
        let mut from = std::fs::File::open(&tmp)?;
        let mut to = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(p)?;
        io::copy(&mut from, &mut to)?;
        std::fs::remove_file(tmp)
    }
}

/// Hides values in a stream that comes in pieces, also one cut in two.
#[derive(Debug)]
pub struct Stream<H: std::ops::Deref<Target = Hide>> {
    hide: H,
    held: Vec<u8>,
    /// How many were hidden.
    pub hidden: u64,
}

impl<H: std::ops::Deref<Target = Hide>> Stream<H> {
    /// A stream that hides what `hide` says.
    pub fn new(hide: H) -> Stream<H> {
        Stream {
            hide,
            held: vec![],
            hidden: 0,
        }
    }

    /// Takes the next piece and gives what is certain so far. A few bytes
    /// may wait, when they could be the beginning of a value.
    pub fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(data);
        let (out, n, end) = self.hide.hidden(&self.held, false);
        self.held.drain(..end);
        self.hidden += n;
        out
    }

    /// The end: gives what was held.
    pub fn end(&mut self) -> Vec<u8> {
        let (out, n) = self.hide.bytes(&std::mem::take(&mut self.held));
        self.hidden += n;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hide(v: &[(&str, &str)]) -> Hide {
        Hide::new(v.iter().map(|(a, b)| (*a, *b)))
    }

    fn b64(v: &[u8]) -> String {
        let mut s = String::new();
        for c in v.chunks(3) {
            let n = c.iter().fold(0u32, |a, b| a << 8 | u32::from(*b)) << (8 * (3 - c.len()));
            for i in 0..=c.len() {
                s.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            }
        }
        s
    }

    #[test]
    fn t192_a_value_is_hidden_in_every_form() {
        let v = "p@ss \"w\\rd\"/+é9";
        let h = hide(&[("DB", v)]);
        let j = serde_json::json!({ "x": v }).to_string();
        assert_eq!(h.text(&j), r#"{"x":"[secret DB]"}"#);
        assert_eq!(h.text(&format!("a {v} b")), "a [secret DB] b");
        assert_eq!(
            h.text("https://x/?p=p%40ss%20%22w%5Crd%22%2F%2B%C3%A99&b"),
            "https://x/?p=[secret DB]&b"
        );
        for before in ["", "u", "us", "user:"] {
            let e = b64(format!("{before}{v}").as_bytes());
            assert!(h.text(&e).contains("[secret DB]"), "{before:?} {e}");
        }
    }

    #[test]
    fn t192_a_key_of_many_lines_is_hidden_line_by_line() {
        let v = "-----BEGIN X-----\nabcdefghijklmnop\nqrstuvwxyz012345\n-----END X-----";
        let h = hide(&[("KEY", v)]);
        assert_eq!(h.text("got qrstuvwxyz012345"), "got [secret KEY]");
        assert_eq!(h.text("-----BEGIN X-----"), "-----BEGIN X-----");
    }

    #[test]
    fn t192_a_value_cut_anywhere_is_hidden() {
        // One value inside another, and one that begins with another's end.
        let h = hide(&[("A", "hunter2hunter3"), ("B", "hunter2"), ("C", "ter3xyzw")]);
        let text = b"x hunter2hunter3 hunter2 hunter2hunter hunter2hunter3xyzw end";
        let whole = h.bytes(text).0;
        for size in 1..text.len() {
            let mut s = Stream::new(&h);
            let mut out = vec![];
            for c in text.chunks(size) {
                out.extend(s.feed(c));
            }
            out.extend(s.end());
            assert_eq!(
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&whole),
                "{size}"
            );
        }
        assert!(!String::from_utf8_lossy(&whole).contains("hunter2"));
    }

    #[test]
    fn ordinary_output_does_not_wait() {
        let h = hide(&[("A", "hunter2hunter3")]);
        let mut s = Stream::new(&h);
        assert_eq!(s.feed(b"password? "), b"password? ");
        assert_eq!(s.feed(b"hun"), b"");
        assert_eq!(s.feed(b"gry"), b"hungry");
    }

    #[test]
    fn t193_a_value_is_found_across_reads() {
        let h = hide(&[("A", "hunter2hunter3")]);
        let mut big = vec![b'x'; (1 << 20) - 5];
        big.extend(b"hunter2hunter3");
        assert_eq!(h.find_in(&big[..]).unwrap().as_deref(), Some("A"));
        assert_eq!(h.find_in(&b"nothing"[..]).unwrap(), None);
    }

    /// What programs and pages make of a value before they print it (red
    /// team, December 22).
    #[test]
    fn t192_a_value_is_hidden_however_it_is_written() {
        let v = "/Ab c/d+e!*'(x)&\"é\"/longer-than-one-line-of-base64-is-at-76-letters/0123456789";
        let h = hide(&[("K", v)]);
        let enc = |keep: &str, low: bool| -> String {
            v.bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || keep.as_bytes().contains(&b) {
                        (b as char).to_string()
                    } else if low {
                        format!("%{b:02x}")
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect()
        };
        let json = serde_json::Value::from(v).to_string();
        let json = &json[1..json.len() - 1];
        let twice = serde_json::Value::from(json).to_string();
        let lines = |n: usize, by: &str| -> String {
            b64(format!("user:{v}\n").as_bytes())
                .as_bytes()
                .chunks(n)
                .map(|c| String::from_utf8_lossy(c).into_owned())
                .collect::<Vec<_>>()
                .join(by)
        };
        for t in [
            v.to_string(),
            // encodeURIComponent, Python's quote, a form, small letters.
            enc("-_.!~*'()", false),
            enc("-_.~/", false),
            enc("-_.", false).replace("%20", "+"),
            enc("", true),
            json.to_string(),
            json.replace('/', "\\/"),
            json.replace('é', "\\u00e9").replace('&', "\\u0026"),
            twice[1..twice.len() - 1].to_string(),
            v.replace('&', "&amp;").replace('"', "&quot;"),
            v.replace('\'', "'\\''"),
            lines(76, "\n"),
            lines(64, "\r\n"),
            lines(76, "\\n"),
            lines(1000, ""),
        ] {
            let got = h.text(&format!("<{t}>"));
            assert!(got.contains("[secret K]"), "{t}\n{got}");
            assert!(
                !got.contains("longer") && !got.contains("0123456789"),
                "{got}"
            );
            assert_eq!(h.find_in(t.as_bytes()).unwrap().as_deref(), Some("K"));
            // However it is cut.
            for n in [1, 7, 50] {
                let mut s = Stream::new(&h);
                let mut out = vec![];
                for c in format!("<{t}>").as_bytes().chunks(n) {
                    out.extend(s.feed(c));
                }
                out.extend(s.end());
                assert_eq!(String::from_utf8_lossy(&out), got, "{n}");
            }
        }
    }

    #[test]
    fn hiding_is_quick() {
        // A key of 4 KB and ten tokens, in 2 MB of a build's output.
        let key: String = (0..64)
            .map(|i| format!("{}{i:04}\n", "k3y/".repeat(15)))
            .collect();
        let mut v = vec![("KEY".to_string(), key)];
        v.extend((0..10).map(|i| (format!("T{i}"), format!("tok{i}-abcdefghijklmnop"))));
        let t = std::time::Instant::now();
        let h = Hide::new(v.iter().map(|(a, b)| (a.as_str(), b.as_str())));
        let made = t.elapsed();
        let line = b"   Compiling tokio v1.40.0 (/home/me/k3y/project) kind of token k\n";
        let data = line.repeat((2 << 20) / line.len());
        let t = std::time::Instant::now();
        assert_eq!(h.bytes(&data).1, 0);
        eprintln!("made in {made:?}, 2 MB in {:?}", t.elapsed());
    }

    #[test]
    fn t192_a_file_from_before_is_cleaned() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("log");
        std::fs::write(&p, "a hunter2hunter3 b").unwrap();
        hide(&[("A", "hunter2hunter3")]).file(&p).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "a [secret A] b");
    }
}
