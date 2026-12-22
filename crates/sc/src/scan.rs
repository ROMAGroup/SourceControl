//! Secret scanner. Finds credentials and server details before they reach a
//! public view. Pattern-based, so it misses secrets with no recognisable
//! shape; it is a safety net, not a guarantee. Findings never contain the
//! secret itself, only its kind and position.

use regex::{Regex, bytes};
use serde::Serialize;
use std::borrow::Cow;
use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// How bad a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Probably a server detail; a person should look.
    Warn,
    /// Almost certainly a secret. Never allowed in public content.
    Block,
}

/// One suspected secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Short machine name, for example `github-token`.
    pub kind: &'static str,
    /// 1-based line.
    pub line: usize,
    /// 1-based byte column.
    pub column: usize,
    /// Block or warn.
    pub severity: Severity,
}

struct Rule {
    kind: &'static str,
    severity: Severity,
    re: Regex,
    /// Capture group holding the secret value, checked against placeholders.
    value_group: Option<usize>,
    min_entropy: f64,
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let r = |kind, severity, pat: &str, value_group, min_entropy| Rule {
            kind,
            severity,
            // The patterns are constants tested below; a typo is a programmer error.
            re: Regex::new(pat).expect("built-in secret pattern must compile"),
            value_group,
            min_entropy,
        };
        use Severity::*;
        vec![
            r("private-key", Block, r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----", None, 0.0),
            r("aws-access-key", Block, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", None, 0.0),
            r("github-token", Block, r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b", None, 0.0),
            r("slack-token", Block, r"\bxox[abposr]-[A-Za-z0-9-]{10,}", None, 0.0),
            r("anthropic-key", Block, r"\bsk-ant-[A-Za-z0-9_-]{20,}", None, 0.0),
            r("openai-key", Block, r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}", None, 0.0),
            r("google-api-key", Block, r"\bAIza[0-9A-Za-z_-]{35}\b", None, 0.0),
            r("stripe-key", Block, r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}", None, 0.0),
            r("jwt", Block, r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", None, 0.0),
            r(
                "url-credentials",
                Block,
                r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@]+:([^\s/@]{3,})@[^\s/]+",
                Some(1),
                0.0,
            ),
            r(
                "assigned-secret",
                Block,
                // Keyword may follow `_` (DB_PASSWORD) and carry a suffix (SECRET_ACCESS_KEY);
                // `:=`, `::=` and `?=` assign too (Go, Make).
                r#"(?i)(?:\b|_)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|client[_-]?secret|private[_-]?key)[a-z0-9_]*["']?\s*(?:==?|::?=|\?=|:\s|:["'])\s*["']?([^\s"',;]{12,})"#,
                Some(1),
                3.5,
            ),
            r("sc-vault-key", Block, r"sc-(?:vault|recovery|approver|runner)-key-v1:[0-9a-fA-F]{64}", None, 0.0),
            r(
                "aws-secret-key",
                Block,
                r#"(?i)aws.{0,20}secret.{0,20}[:=]\s*["']?([A-Za-z0-9/+]{40})\b"#,
                Some(1),
                0.0,
            ),
            r("ipv6-address", Warn, r"\[?[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*\]?", Some(0), 0.0),
            r("ipv4-address", Warn, r"\b(?:\d{1,3}\.){3}\d{1,3}\b", Some(0), 0.0),
        ]
    })
}

/// What a line must contain, in its raw bytes, to have a finding of each
/// rule, in the order of [`rules`]. A line without any of these is not read
/// further, so a trigger may be too broad but never too narrow
/// (`triggers_miss_nothing`).
const TRIGGERS: [(&str, &str); 15] = [
    ("private-key", "-----BEGIN "),
    ("aws-access-key", "AKIA|ASIA"),
    ("github-token", "gh[pousr]_|github_pat_"),
    ("slack-token", "xox[abposr]-"),
    ("anthropic-key", "sk-ant-"),
    ("openai-key", "sk-"),
    ("google-api-key", "AIza"),
    ("stripe-key", "[sr]k_live_"),
    ("jwt", "eyJ"),
    ("url-credentials", "://"),
    // Also the two letters outside ASCII that are an `s` and a `k` when case
    // is ignored.
    (
        "assigned-secret",
        r"(?i:passw|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|private[_-]?key)|\xC5\xBF|\xE2\x84\xAA",
    ),
    ("sc-vault-key", "-key-v1:"),
    ("aws-secret-key", r"(?i:aws)|\xC5\xBF"),
    // Three groups in a row, as `is_server_ipv6` wants.
    (
        "ipv6-address",
        "[0-9A-Fa-f]::?[0-9A-Fa-f]{1,4}::?[0-9A-Fa-f]",
    ),
    ("ipv4-address", r"[0-9]\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]"),
];

fn trigger_patterns() -> Vec<String> {
    TRIGGERS.iter().map(|t| format!("(?-u:{})", t.1)).collect()
}

/// Finds the next line to read. Most files have none, and then the rules
/// themselves are never built.
fn any_trigger() -> &'static bytes::Regex {
    static RE: OnceLock<bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        bytes::Regex::new(&trigger_patterns().join("|"))
            .expect("built-in secret triggers must compile")
    })
}

/// Tells which rules to read a line with, by their number.
fn each_trigger() -> &'static bytes::RegexSet {
    static RE: OnceLock<bytes::RegexSet> = OnceLock::new();
    RE.get_or_init(|| {
        bytes::RegexSet::new(trigger_patterns()).expect("built-in secret triggers must compile")
    })
}

/// Values that are obviously placeholders, not secrets.
fn is_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    const WORDS: [&str; 12] = [
        "example",
        "changeme",
        "change-me",
        "placeholder",
        "your",
        "dummy",
        "fake",
        "xxxx",
        "redacted",
        "<",
        "${",
        "env(",
    ];
    WORDS.iter().any(|w| l.contains(w)) || l.chars().all(|c| c == '*' || c == 'x')
}

/// Addresses safe to publish: loopback, unspecified, and the documentation
/// ranges from RFC 5737. Anything else might be a real server.
fn is_safe_ip(v: &str) -> bool {
    let parts: Vec<u32> = v.split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 4 || parts.iter().any(|&p| p > 255) {
        return true; // not an address at all (for example a version number like 1.2.300.4)
    }
    matches!(
        (parts[0], parts[1], parts[2]),
        (127, _, _) | (0, 0, 0) | (192, 0, 2) | (198, 51, 100) | (203, 0, 113) | (255, 255, 255)
    )
}

/// IPv6 addresses that could be a real server: parses, at least three
/// non-empty groups (so `a::b` in code does not count), and not loopback,
/// unspecified, or the documentation range 2001:db8::/32 (RFC 3849).
fn is_server_ipv6(v: &str) -> bool {
    let v = v.trim_start_matches('[').trim_end_matches(']');
    if v.split(':').filter(|g| !g.is_empty()).count() < 3 {
        return false;
    }
    match v.parse::<std::net::Ipv6Addr>() {
        Ok(a) => {
            let s = a.segments();
            !(a.is_loopback() || a.is_unspecified() || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
        Err(_) => false,
    }
}

/// Required entropy for a value: the rule's floor, scaled down for short
/// values (a 12-character random string cannot reach 3.5 bits per char).
fn entropy_floor(rule_floor: f64, v: &str) -> f64 {
    rule_floor.min(0.8 * (v.len() as f64).log2())
}

/// Shannon entropy in bits per character.
fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Scans text and returns findings in order of position.
pub fn scan_text(text: &str) -> Vec<Finding> {
    let mut hits = Vec::new();
    scan_block(text.as_bytes(), Place::default(), usize::MAX, &mut hits);
    in_order(hits)
}

/// Where a block of text sits in its file.
#[derive(Clone, Copy, Default)]
struct Place {
    /// Lines before the block.
    line: usize,
    /// Bytes of the block's first line that came before the block.
    column: usize,
    /// Matches in the first line start here or later. What is before it was
    /// covered with the block before, and is here only so a rule can see
    /// what a match follows.
    from: usize,
    /// The file is large: see [`readable`].
    large: bool,
}

/// A finding and the number of its rule, which orders findings that start
/// at one place.
type Hit = (Finding, usize);

fn in_order(mut hits: Vec<Hit>) -> Vec<Finding> {
    hits.sort_by_key(|(f, rule)| (f.line, f.column, *rule));
    hits.into_iter().map(|(f, _)| f).collect()
}

/// Runs every rule over the lines of `block`, for matches that start before
/// `until`. A rule only ever matches inside one line.
///
/// The whole block is searched once for the [`TRIGGERS`], and only lines
/// that hold one are read rule by rule: many times faster than starting
/// every rule on every line. Bytes that are not UTF-8 read as U+FFFD, so
/// columns after them on a line are those of the line read that way.
fn scan_block(block: &[u8], at: Place, until: usize, hits: &mut Vec<Hit>) {
    let mut pos = at.from;
    // Line ends before `counted`.
    let (mut lines, mut counted) = (0, 0);
    while let Some(m) = any_trigger().find_at(block, pos) {
        let is_end = |b: &u8| *b == b'\n';
        let start = block[..m.start()]
            .iter()
            .rposition(is_end)
            .map_or(0, |i| i + 1);
        let end = block[m.start()..]
            .iter()
            .position(is_end)
            .map(|i| m.start() + i);
        // As `str::lines`: a `\r` is part of the line end only before `\n`.
        let raw = match end {
            Some(e) => block[start..e]
                .strip_suffix(b"\r")
                .unwrap_or(&block[start..e]),
            None => &block[start..],
        };
        lines += count_lines(&block[counted..start]);
        counted = start;
        // Only the first line can have begun in the block before.
        let (from, before) = if start == 0 {
            (at.from, at.column)
        } else {
            (0, 0)
        };
        let (line, from, until) = read_line(raw, from, until.saturating_sub(start));
        for n in &each_trigger().matches(raw) {
            let rule = &rules()[n];
            for column in matches_in(rule, &line, from, at.large) {
                if column < until {
                    let finding = Finding {
                        kind: rule.kind,
                        line: at.line + lines + 1,
                        column: before + column + 1,
                        severity: rule.severity,
                    };
                    hits.push((finding, n));
                }
            }
        }
        match end {
            Some(e) => pos = e + 1,
            None => break,
        }
    }
}

/// A line as text, and where its bytes `from` and `until` are in it.
fn read_line(raw: &[u8], from: usize, until: usize) -> (Cow<'_, str>, usize, usize) {
    if from == 0 && until >= raw.len() {
        return (String::from_utf8_lossy(raw), 0, usize::MAX);
    }
    if let Ok(t) = std::str::from_utf8(raw) {
        return (Cow::Borrowed(t), from, until);
    }
    let until = until.min(raw.len());
    let mut text = String::from_utf8_lossy(&raw[..from]).into_owned();
    let from_text = text.len();
    text.push_str(&String::from_utf8_lossy(&raw[from..until]));
    let until_text = text.len();
    text.push_str(&String::from_utf8_lossy(&raw[until..]));
    (Cow::Owned(text), from_text, until_text)
}

fn count_lines(b: &[u8]) -> usize {
    b.iter().filter(|b| **b == b'\n').count()
}

/// Where `rule` finds a secret in `line`, from byte `from` on.
fn matches_in(rule: &Rule, line: &str, from: usize, large: bool) -> Vec<usize> {
    let mut out = Vec::new();
    let mut pos = from;
    while pos <= line.len()
        && let Some(caps) = rule.re.captures_at(line, pos)
    {
        let m = caps.get(0).expect("a match has a whole");
        // No rule matches nothing, but never loop on one that would.
        pos = m.end().max(pos + 1);
        while !line.is_char_boundary(pos.min(line.len())) {
            pos += 1;
        }
        let whole = m.start();
        // `regex` has no look-ahead: keep Anthropic keys out of the OpenAI rule here.
        if rule.kind == "openai-key" && line[whole..].starts_with("sk-ant-") {
            continue;
        }
        if let Some(g) = rule.value_group {
            let Some(v) = caps.get(g) else { continue };
            let Some(v) = readable(rule, line, whole, v, large) else {
                continue;
            };
            if rule.kind == "ipv4-address" {
                if is_safe_ip(v) {
                    continue;
                }
            } else if rule.kind == "ipv6-address" {
                if !is_server_ipv6(v) {
                    continue;
                }
            } else if is_placeholder(v) || entropy(v) < entropy_floor(rule.min_entropy, v) {
                continue;
            }
        }
        out.push(whole);
    }
    out
}

/// The value a match found, or none if a large file should not count it.
///
/// Two rules take any character but white space in a value, so in enough
/// compressed or random bytes they match by chance: about once in a
/// gigabyte, which would refuse every large commit of game assets. In a file
/// over [`MAX_SCAN`] they count only what a person could read: a value ends
/// at the first byte that is not text, and what is left of it must still be
/// one. Smaller files are judged as before.
fn readable<'a>(
    rule: &Rule,
    line: &'a str,
    start: usize,
    value: regex::Match<'a>,
    large: bool,
) -> Option<&'a str> {
    let least = match rule.kind {
        "assigned-secret" if large => 12,
        // What follows the value is part of the match, so all of it counts.
        "url-credentials" if large => value.as_str().len(),
        _ => return Some(value.as_str()),
    };
    let garbage = |c: char| c == char::REPLACEMENT_CHARACTER || c.is_control();
    if line[start..value.start()].contains(garbage) {
        return None;
    }
    let v = value.as_str();
    let v = &v[..v.find(garbage).unwrap_or(v.len())];
    (v.len() >= least).then_some(v)
}

/// Outcome of scanning raw bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanResult {
    /// Findings, if the content was scanned.
    pub findings: Vec<Finding>,
    /// Why the content was not (fully) scanned, if it wasn't.
    pub skipped: Option<&'static str>,
}

/// Largest file scanned in one piece. A larger one is scanned in full too,
/// in pieces ([`Scanner`]). Audits that need a whole file in memory
/// (`builtin:risky-code`, `builtin:mutants`) stop here and say so.
pub const MAX_SCAN: usize = 8 << 20;

/// Threads worth using on this machine, for one large file.
pub fn cores() -> usize {
    std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .clamp(1, 8)
}

/// Bytes of a large file scanned at a time.
const BLOCK: usize = 1 << 20;
/// How much of a line longer than [`BLOCK`] two pieces share: longer than
/// any secret, so one that a piece cuts is whole in the next.
const OVERLAP: usize = 64 << 10;
/// Bytes kept in front of where a piece's matches start, so a rule sees
/// what a match follows.
const CONTEXT: usize = 16;

/// Scans contents handed over piece by piece, in memory that does not grow
/// with them. Contents up to [`MAX_SCAN`] are kept and scanned whole, so the
/// result is what [`scan_bytes`] gives. Larger ones are scanned in blocks of
/// whole lines, and a line longer than a block in overlapping pieces; only a
/// secret longer than [`OVERLAP`] inside such a line could be missed.
pub struct Scanner {
    /// Bytes not scanned yet.
    rest: Vec<u8>,
    /// Bytes seen so far.
    seen: u64,
    /// A NUL in the first 8 KiB.
    binary: bool,
    at: Place,
    hits: Vec<Hit>,
    threads: usize,
    /// [`MAX_SCAN`], [`BLOCK`] and [`OVERLAP`]; smaller in tests.
    whole: usize,
    block: usize,
    overlap: usize,
}

impl Default for Scanner {
    fn default() -> Scanner {
        Scanner::new(1)
    }
}

const BINARY: &str = "binary file: only readable text was checked";

impl Scanner {
    /// A scanner that uses `threads` threads for large contents.
    pub fn new(threads: usize) -> Scanner {
        Scanner {
            rest: Vec::new(),
            seen: 0,
            binary: false,
            at: Place {
                large: true,
                ..Place::default()
            },
            hits: Vec::new(),
            threads: threads.max(1),
            whole: MAX_SCAN,
            block: BLOCK,
            overlap: OVERLAP,
        }
    }

    /// Adds the next bytes.
    pub fn feed(&mut self, data: &[u8]) {
        if self.seen < 8192 {
            let head = data.len().min(8192 - self.seen as usize);
            self.binary |= data[..head].contains(&0);
        }
        self.seen += data.len() as u64;
        self.rest.extend_from_slice(data);
        if self.seen > self.whole as u64 && self.rest.len() > 4 * self.threads * self.block {
            self.scan(false);
        }
    }

    /// Ends the contents and gives the result.
    pub fn finish(mut self) -> ScanResult {
        if self.seen > self.whole as u64 {
            self.scan(true);
        } else {
            scan_block(&self.rest, Place::default(), usize::MAX, &mut self.hits);
        }
        ScanResult {
            findings: in_order(self.hits),
            skipped: self.binary.then_some(BINARY),
        }
    }

    /// Scans what has arrived, in blocks; all of it when `last`.
    fn scan(&mut self, last: bool) {
        // Cutting is quick and in order, so every block knows its place;
        // the blocks are then scanned side by side.
        let mut blocks: Vec<(&[u8], Place, usize)> = Vec::new();
        let mut at = self.at;
        let mut done = 0;
        while self.rest.len() - done > self.block {
            let rest = &self.rest[done..];
            if let Some(nl) = rest[..self.block].iter().rposition(|b| *b == b'\n') {
                let block = &rest[..=nl];
                blocks.push((block, at, usize::MAX));
                at = Place {
                    line: at.line + count_lines(block),
                    column: 0,
                    from: 0,
                    ..at
                };
                done += nl + 1;
            } else {
                // One line longer than a block.
                let until = char_start(rest, self.block - self.overlap);
                blocks.push((&rest[..char_start(rest, self.block)], at, until));
                let next = char_start(rest, until - CONTEXT);
                at.column += next;
                at.from = until - next;
                done += next;
            }
        }
        if last {
            blocks.push((&self.rest[done..], at, usize::MAX));
            done = self.rest.len();
        }
        let next = AtomicUsize::new(0);
        let work = || {
            let mut hits = Vec::new();
            while let Some((block, at, until)) = blocks.get(next.fetch_add(1, Relaxed)) {
                scan_block(block, *at, *until, &mut hits);
            }
            hits
        };
        let helpers = self.threads.min(blocks.len()).saturating_sub(1);
        let found: Vec<Vec<Hit>> = std::thread::scope(|s| {
            let others: Vec<_> = (0..helpers).map(|_| s.spawn(work)).collect();
            let mut found = vec![work()];
            for h in others {
                found.push(h.join().expect("scan thread panicked"));
            }
            found
        });
        self.at = at;
        self.hits.extend(found.into_iter().flatten());
        self.rest.drain(..done);
    }
}

/// The start of the UTF-8 character that byte `i` is in (`i` itself in
/// bytes that are not UTF-8).
fn char_start(b: &[u8], i: usize) -> usize {
    (i.saturating_sub(3)..=i)
        .rev()
        .find(|k| b.get(*k).is_none_or(|c| c & 0xC0 != 0x80))
        .unwrap_or(i)
}

/// Scans bytes. Binary content is reported as skipped, so the caller can
/// decide (public content that cannot be read as text should be reviewed by
/// a person), but every rule still runs over the readable text in it, so one
/// NUL byte cannot hide a known token. Encoded or compressed secrets are
/// missed.
pub fn scan_bytes(data: &[u8]) -> ScanResult {
    if data.len() > MAX_SCAN {
        let mut s = Scanner::default();
        for piece in data.chunks(BLOCK) {
            s.feed(piece);
        }
        return s.finish();
    }
    let mut hits = Vec::new();
    scan_block(data, Place::default(), usize::MAX, &mut hits);
    ScanResult {
        findings: in_order(hits),
        skipped: data[..data.len().min(8192)].contains(&0).then_some(BINARY),
    }
}

/// [`scan_bytes`] of everything `r` yields, in memory that does not grow,
/// on up to `threads` threads.
pub fn scan_reader(mut r: impl io::Read, threads: usize) -> io::Result<ScanResult> {
    let mut s = Scanner::new(threads);
    let mut buf = vec![0u8; 256 << 10];
    loop {
        match r.read(&mut buf)? {
            0 => return Ok(s.finish()),
            n => s.feed(&buf[..n]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(t: &str) -> Vec<&'static str> {
        scan_text(t).into_iter().map(|f| f.kind).collect()
    }

    // Test strings are assembled at run time so this file does not itself
    // look like it contains secrets to other scanners.
    fn fake(prefix: &str, n: usize) -> String {
        let body: String = (0..n)
            .map(|i| (b'A' + (i * 7 % 26) as u8) as char)
            .collect();
        format!("{prefix}{body}")
    }

    #[test]
    fn finds_known_token_shapes() {
        let pem = format!("-----BEGIN {}PRIVATE KEY-----", "RSA ");
        assert_eq!(kinds(&pem), ["private-key"]);
        assert_eq!(kinds(&fake("AKIA", 16)), ["aws-access-key"]);
        assert_eq!(kinds(&fake("ghp_", 36)), ["github-token"]);
        assert_eq!(kinds(&fake("sk-ant-", 30)), ["anthropic-key"]);
        assert_eq!(
            kinds(&format!("x = {}", fake("AIza", 35))),
            ["google-api-key"]
        );
        let url = format!("postgres://admin:{}@db.internal/app", "Zq8!wLp2");
        assert_eq!(kinds(&url), ["url-credentials"]);
    }

    #[test]
    fn assigned_secret_needs_entropy_and_no_placeholder() {
        assert_eq!(
            kinds("password = \"k9#Fq2!zLp0@xW7v\""),
            ["assigned-secret"]
        );
        assert!(kinds("password = \"changeme-please-now\"").is_empty());
        assert!(kinds("api_key = \"your-api-key-here\"").is_empty());
        assert!(kinds("password = aaaaaaaaaaaaaaaa").is_empty());
        // Go, Make and Pascal assignments.
        for op in [":=", "::=", "?="] {
            let line = format!("password {op} \"k9#Fq2!zLp0@xW7v\"");
            assert_eq!(kinds(&line), ["assigned-secret"], "{line}");
        }
        assert!(kinds("let password = read_password_from_env();").is_empty());
        assert!(
            kinds("PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()))").is_empty()
        );
    }

    #[test]
    fn ip_addresses_warn_except_safe_ranges() {
        let f = scan_text(&format!("server: {}.1.2.3", 10));
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(kinds("bind 127.0.0.1 and 192.0.2.10").is_empty());
        assert!(kinds("version 1.2.300.4").is_empty());
    }

    #[test]
    fn approver_keys_are_blocked() {
        let k = format!("{}{}", "sc-approver-key-v1:", "ab".repeat(32));
        assert_eq!(kinds(&k), ["sc-vault-key"]);
    }

    #[test]
    fn positions_are_one_based() {
        let f = scan_text(&format!("ok\n  {}", fake("AKIA", 16)));
        assert_eq!((f[0].line, f[0].column), (2, 3));
    }

    #[test]
    fn binary_checked_as_text() {
        let mut data = vec![0u8, 1, 2];
        data.extend_from_slice(fake("AKIA", 16).as_bytes());
        let r = scan_bytes(&data);
        assert!(r.findings.len() == 1 && r.skipped.is_some());
        let mut key = vec![0u8];
        key.extend_from_slice(format!("-----BEGIN {}-----", "PRIVATE KEY").as_bytes());
        assert_eq!(scan_bytes(&key).findings.len(), 1);
    }

    /// The scanner as it was before it searched for triggers and before it
    /// read large files: every rule started on every line.
    mod plain {
        use super::super::*;

        pub fn scan(data: &[u8]) -> Vec<Finding> {
            let text = String::from_utf8_lossy(data);
            let mut out = Vec::new();
            for (li, line) in text.lines().enumerate() {
                for rule in rules() {
                    for caps in rule.re.captures_iter(line) {
                        let whole = caps.get(0).map_or(0, |m| m.start());
                        if rule.kind == "openai-key" && line[whole..].starts_with("sk-ant-") {
                            continue;
                        }
                        if let Some(g) = rule.value_group {
                            let v = caps.get(g).unwrap().as_str();
                            let fine = match rule.kind {
                                "ipv4-address" => is_safe_ip(v),
                                "ipv6-address" => !is_server_ipv6(v),
                                _ => {
                                    is_placeholder(v)
                                        || entropy(v) < entropy_floor(rule.min_entropy, v)
                                }
                            };
                            if fine {
                                continue;
                            }
                        }
                        out.push(Finding {
                            kind: rule.kind,
                            line: li + 1,
                            column: whole + 1,
                            severity: rule.severity,
                        });
                    }
                }
            }
            out.sort_by_key(|f| (f.line, f.column));
            out
        }
    }

    #[test]
    fn every_rule_has_its_trigger() {
        let rules: Vec<_> = rules().iter().map(|r| r.kind).collect();
        assert_eq!(TRIGGERS.map(|t| t.0).to_vec(), rules);
    }

    /// Text made of secrets, near misses and the characters around them.
    fn pieces() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
        use proptest::prelude::*;
        let value = "k9#Fq2!zLp0@xW7v";
        let secrets: Vec<Vec<u8>> = [
            format!("-----BEGIN {}PRIVATE KEY-----", "RSA "),
            fake("AKIA", 16),
            fake("ASIA", 16),
            fake("ghp_", 36),
            fake("github_pat_", 30),
            fake("xoxb-", 12),
            fake("sk-ant-", 30),
            fake("sk-proj-", 40),
            fake("sk-", 34),
            fake("AIza", 35),
            fake("rk_live_", 24),
            format!("{}.{}.{}", fake("eyJ", 12), fake("eyJ", 12), fake("", 12)),
            format!("postgres://admin:{}@db.internal/app", "Zq8!wLp2"),
            format!("DB_PASSWORD = \"{value}\""),
            format!("Client-Secret: {value}8"),
            format!("pa\u{17F}\u{17F}word={value}"),
            format!("api_\u{212A}ey={value}"),
            format!("{}{}", "sc-vault-key-v1:", "ab".repeat(32)),
            format!("aws_secret_access_key = {}", fake("", 40)),
            format!("aws x secret y: {}/", fake("", 39)),
            format!("{}.1.2.3", 10),
            format!("[{}:1:2::3]:80", "fe80"),
            "a::b::c d::e 1:2 ::".into(),
            "password=your-secret-here".into(),
        ]
        .into_iter()
        .map(String::into_bytes)
        .collect();
        let glue: Vec<Vec<u8>> = [
            &b" "[..],
            b"\n",
            b"\r\n",
            b"\r",
            b"x",
            b"_",
            b"=",
            b":",
            b"\"",
            b"/",
            b".",
            b"9",
            b"A",
            b"-",
            b"sk-",
            b"://",
            b"@",
            b"\0",
            b"\xFF",
            b"\xE2\x82",
            b"\xC3",
            "\u{E9}".as_bytes(),
            "\u{2026}".as_bytes(),
            b"let x = 1;",
            b"\n\n",
        ]
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect();
        let one = prop_oneof![
            2 => proptest::sample::select(secrets),
            5 => proptest::sample::select(glue),
        ];
        proptest::collection::vec(one, 0..60).prop_map(|v| v.concat())
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(400))]

        /// Searching for triggers first finds exactly what starting every
        /// rule on every line finds.
        #[test]
        fn triggers_miss_nothing(data in pieces()) {
            proptest::prop_assert_eq!(plain::scan(&data), scan_bytes(&data).findings);
        }

        /// Cutting contents into blocks changes nothing, whatever the size
        /// of the pieces they arrive in and the number of threads.
        #[test]
        fn blocks_find_the_same(data in pieces(), piece in 1usize..700, threads in 1usize..4) {
            let mut s = Scanner::new(threads);
            (s.whole, s.block, s.overlap) = (100, 700, 300);
            s.at.large = false;
            for p in data.chunks(piece) {
                s.feed(p);
            }
            let cut = s.finish();
            let whole = scan_bytes(&data);
            proptest::prop_assert_eq!(cut.skipped, whole.skipped);
            let utf8 = std::str::from_utf8(&data).is_ok();
            let at = |f: &Finding| (f.kind, f.line, if utf8 { f.column } else { 0 });
            let cut: Vec<_> = cut.findings.iter().map(at).collect();
            for f in &whole.findings {
                proptest::prop_assert!(cut.contains(&at(f)), "{:?} not in {:?}", f, cut);
            }
        }
    }

    /// A large file is read to its end: a secret past [`MAX_SCAN`], one
    /// across the edge of a block, and one in a line longer than a block are
    /// all found, each once and at its place.
    #[test]
    fn large_files_are_scanned_in_full() {
        let secret = fake("AKIA", 16);
        // Blocks end at the last line end before 1 MiB; without line ends
        // every piece starts OVERLAP + CONTEXT before the last one ended.
        let mut long = vec![b' '; MAX_SCAN + 3 * BLOCK];
        let mut want = Vec::new();
        let step = BLOCK - OVERLAP - CONTEXT;
        for k in [0, 1, 2, 5, 9] {
            // Across the end of a piece, and across where its matches stop.
            // And between the two, which both pieces hold.
            let shared = k * step + BLOCK - OVERLAP / 2;
            for edge in [k * step + BLOCK - OVERLAP, shared, k * step + BLOCK] {
                let start = edge - 7;
                if long[start..start + 20].iter().all(|b| *b == b' ') {
                    long[start..start + 20].copy_from_slice(secret.as_bytes());
                    want.push((1, start + 1));
                }
            }
        }
        want.sort_unstable();
        let places = |r: ScanResult| -> Vec<(usize, usize)> {
            r.findings.iter().map(|f| (f.line, f.column)).collect()
        };
        let r = scan_bytes(&long);
        assert_eq!(r.skipped, None);
        assert_eq!(places(r), want);

        let mut lines = "0123456789abcde\n".repeat((MAX_SCAN + BLOCK) / 16);
        let n = lines.len() / 16;
        lines.push_str(&format!("x {secret}"));
        let r = scan_reader(lines.as_bytes(), 3).unwrap();
        assert_eq!(places(r), [(n + 1, 3)]);
        // Binary: found, and still for a person to look at.
        lines.replace_range(0..1, "\0");
        let r = scan_bytes(lines.as_bytes());
        assert!(r.skipped.is_some());
        assert_eq!(places(r), [(n + 1, 3)]);
    }

    /// Bytes that are no text must not look like a secret by chance, or no
    /// large asset could be committed; a readable secret among them counts.
    #[test]
    fn large_binaries_count_only_readable_values() {
        let big = |middle: &[u8]| {
            let mut d = vec![0u8; MAX_SCAN];
            d.extend_from_slice(middle);
            d.extend_from_slice(&[0xC1; 9]);
            let r = scan_bytes(&d);
            assert!(r.skipped.is_some());
            r.findings.iter().map(|f| f.kind).collect::<Vec<_>>()
        };
        // Seen in random data.
        // (In two parts, or this file would look like one that holds a secret.)
        let url = [&b"\nh:/"[..], b"/\x8F\x02:\x99\xFE\x81\x03@\xEE"].concat();
        assert!(big(&url).is_empty());
        assert!(big(b"\npWd=\x8F\x02\x99\xFE\x81\x03\xEE\x91\x11\x92\x7F\xC0\xC1").is_empty());
        assert_eq!(
            big(format!("\npostgres://admin:{}@db.internal/app", "Zq8!wLp2").as_bytes()),
            ["url-credentials"]
        );
        assert_eq!(
            big(format!("\npassword={}", "k9#Fq2!zLp0@xW7v").as_bytes()),
            ["assigned-secret"]
        );
        assert_eq!(big(fake("AKIA", 16).as_bytes()), ["aws-access-key"]);
    }
}
