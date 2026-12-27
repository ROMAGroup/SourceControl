//! Visibility policy: decides, per path, what may appear in the public view of
//! a repository, what is stored only as ciphertext on the server, and what
//! must never enter SourceControl at all. See `docs/security/data-placement.md`.
//!
//! Rules live in `.sc-visibility` at the repository root, one per line:
//!
//! ```text
//! # class   glob             (last matching line wins)
//! public    **
//! private   design/**
//! never     notes/personal/**
//! ```
//!
//! A path no rule matches is `private`: forgetting a rule never publishes a
//! file. A short built-in list (keys, `.env` files) is always `never`, and no
//! rule can override it.

use crate::pattern::{Pattern, other_cases};
use crate::scan::{self, Finding, Severity};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

mod opened;
mod stored;

/// File name of the policy file at the repository root.
pub const POLICY_FILE: &str = ".sc-visibility";

/// Where a file's contents may live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    /// Plaintext in the public view of the repository.
    Public,
    /// Encrypted in the vault; the server stores ciphertext only.
    Private,
    /// Never stored by SourceControl, not even encrypted.
    Never,
}

/// Paths that are always `never`, whatever the policy says.
const HARD_NEVER: &[&str] = &[
    "**/.env",
    "**/.env.*",
    "**/*.env",
    "**/.envrc",
    "**/.netrc",
    "**/_netrc",
    "**/.git-credentials",
    "**/.aws/credentials",
    "**/.docker/config.json",
    "**/.npmrc",
    "**/.pypirc",
    "**/.pgpass",
    "**/.htpasswd",
    "**/*.ppk",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/id_rsa*",
    "**/id_ecdsa*",
    "**/id_ed25519*",
    "**/*.keystore",
    "**/*.jks",
];
/// Exceptions to [`HARD_NEVER`]: example files with fake values.
const HARD_ALLOW: &[&str] = &["**/.env.example", "**/*.example.pem"];
/// Directories never walked: `.git` anywhere; build output only at the root,
/// so a `docs/target/` folder is still checked.
/// `.sc` is SourceControl's own repository data (a nested one is another
/// repository, like a nested `.git`).
pub(crate) const SKIP_ANYWHERE: &[&str] = &[".git", ".sc"];
pub(crate) const SKIP_AT_ROOT: &[&str] = &["target", "node_modules"];

/// What the name of a file or folder on its way into the working tree
/// starts with (`repo/stream.rs`): then 16 hex digits, `-` and a number. No
/// commit can hold such a name: `~` and a digit is refused in one
/// (`repo::bad_component`), by older `sc`s too.
pub(crate) const STAGED: &str = ".sc-stage~0-";

/// Whether `name` is that of a staged file or folder: not the user's, so
/// never listed, classified, scanned or committed.
pub fn is_staged(name: &str) -> bool {
    name.strip_prefix(STAGED)
        .and_then(|n| n.split_once('-'))
        .is_some_and(|(id, n)| {
            id.len() == 16
                && id.bytes().all(|b| b.is_ascii_hexdigit())
                && !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
        })
}

/// Opens a file that was listed as a plain file. If a pipe, a device or a
/// link has taken its place since, that is `NotFound`: the file is gone.
/// Never waits for the other end of a pipe, as a plain open would.
pub(crate) fn open_plain(path: &Path) -> io::Result<fs::File> {
    let mut how = fs::OpenOptions::new();
    how.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut how, libc::O_NONBLOCK | libc::O_NOFOLLOW);
    let gone = || {
        let what = format!("{} is no longer a plain file", path.display());
        io::Error::new(io::ErrorKind::NotFound, what)
    };
    match how.open(path) {
        Ok(f) if f.metadata()?.is_file() => Ok(f),
        Ok(_) => Err(gone()),
        // A link, a socket or a folder does not open at all.
        Err(_) if fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) => Err(gone()),
        Err(e) => Err(e),
    }
}

/// Refuses rule forms that would match no path, so a `private` or `never`
/// rule can never silently fail open (paths are stored `/`-separated from
/// the root, with no `.`, `..` or empty folder names). A backslash is
/// refused too: it separates folders on Windows but escapes on Unix, so the
/// same rule would mean different things on different machines.
pub(crate) fn check_rule_form(glob: &str, class: Class) -> Result<(), String> {
    if glob.len() > MAX_RULE_LEN {
        return Err(format!(
            "a rule of {} bytes is longer than {MAX_RULE_LEN}; split it into several rules",
            glob.len()
        ));
    }
    if glob.contains('\\') {
        return Err(format!(
            "{glob:?}: use / between folders, not \\ (to match [ or * literally, write [[] or [*])"
        ));
    }
    // globset reads `[:alpha:]` inside a class as one item; the brace scan
    // does not, so refuse it rather than misread a class (review of #62).
    if glob.contains("[:") {
        return Err(format!(
            "{glob:?}: [:name:] classes are not supported; list the characters, like [a-z]"
        ));
    }
    // No file name on any OS holds NUL, so a rule with one (even inside a
    // class, like `never [.\0]/secret/**`) is refused outright (review of
    // #68). Other control characters stay allowed in a `never` rule: Unix
    // names can hold them, and `sc commit` tells people to mark such a
    // file `never`; a `private` rule refuses them, since none is stored.
    if glob.contains('\0') {
        return Err(format!(
            "{glob:?}: a rule cannot hold NUL, which no file name holds"
        ));
    }
    if let Some(problem) = outside_class_problem(glob, class) {
        return Err(format!("{glob:?} would match nothing: {problem}"));
    }
    // Each `{a,b}` alternative is its own path: `{./secret}/**` is
    // `./secret/**` (review of #50). Trim the rule's edge `/` once, as
    // `user_glob` does; a `/` at an alternative's edge stays, so
    // `{/secret}` is refused like `//secret` (review of #62).
    let glob_inner = glob.trim_start_matches('/').trim_end_matches('/');
    if glob.bytes().filter(|&c| c == b'{').count() > MAX_BRACES {
        return Err(format!(
            "{glob:?} has more than {MAX_BRACES} {{ groups; split it into several rules"
        ));
    }
    // Each class is read once for what it can match: `[.]` is `.`, so
    // `[.]/secret` is `./secret`; `[/]` matches nothing, because a class
    // never matches `/` (review of #62), nor `[é]`, because a class only
    // matches ASCII (review of #68). In a `private` rule, members no
    // stored path holds are ignored: `[.:]` is `.` too (red team of #68).
    // Done once for the whole rule, before `{a,b}` is spelled out, so the
    // check stays linear in the rule's length (red team of #68): the brace
    // scan reads a class as one character, and what replaces it holds no
    // `{`, `,` or `}`.
    let (written, classes) = match classes_as_written(
        glob_inner,
        class == Class::Private,
        class != Class::Public,
    ) {
        Ok(w) => w,
        Err(ClassError::Unclosed) => {
            return Err(format!(
                "{glob:?}: a [ is never closed by ]; to match [ literally, write [[]"
            ));
        }
        Err(ClassError::MatchesNothing) => {
            return Err(format!(
                "{glob:?} would match nothing: a [...] class never matches / or a character outside ASCII, and in a private rule never :, \\ or a control or format character, which no stored path holds; write the path from the repository root, like `secret/**`"
            ));
        }
    };
    let Some(alternatives) = brace_alternatives(&written, MAX_ALTERNATIVES) else {
        return Err(format!(
            "{glob:?} has more than {MAX_ALTERNATIVES} {{a,b}} alternatives; split it into several rules"
        ));
    };
    for inner in &alternatives {
        // An empty alternative (`{}`, `{,}`) is the empty path, which names
        // no file either (review of #68).
        if inner.split('/').any(|seg| matches!(seg, "" | "." | "..")) {
            return Err(format!(
                "{glob:?} would match nothing: write the path from the repository root, without ./, ../ or //, like `secret/**`"
            ));
        }
        // No stored name ends in `.` or a space, holds a Windows short name
        // or is a device name (`repo::bad_component`), so a private part
        // that can only match such names protects nothing (#73, #84). A
        // `never` rule may still name such a working-tree file.
        if class != Class::Private {
            continue;
        }
        for seg in inner.split('/') {
            if let Some(why) = stored::never_stored(seg, &classes) {
                return Err(unstorable_part(glob, seg, &classes, why));
            }
        }
    }
    Ok(())
}

/// The message for a part of the `private` rule `glob` that no stored name
/// can match: what is wrong, and what to write instead.
fn unstorable_part(
    glob: &str,
    seg: &str,
    classes: &[stored::ClassSet],
    why: stored::Never,
) -> String {
    let part: String = seg
        .chars()
        .map(|c| match stored::class_of(c, classes) {
            Some(class) => class.text.clone(),
            None => c.to_string(),
        })
        .collect();
    match why {
        stored::Never::ShortName => format!(
            "{glob:?}: {part:?} can never match, since no stored file or folder name holds ~ and a digit, as Windows short names like SECRE~1 do; write the full name (`dir /x` on Windows shows both), like `secret-plans/**`"
        ),
        stored::Never::Device => format!(
            "{glob:?}: {part:?} can never match, since no stored file or folder can have a name Windows keeps for devices (con, prn, aux, nul, com0 to com9, lpt0 to lpt9, with any extension); rename it and write the new name, or write `never` instead of `private` to leave it out of SourceControl"
        ),
        stored::Never::OwnFolder => format!(
            "{glob:?}: {part:?} can never match, since .git and .sc folders are never stored; there is nothing in them to protect, so drop this rule"
        ),
        stored::Never::Ending => format!(
            "{glob:?}: part of this rule can never match, since no stored file or folder name can end in . or a space; drop the trailing dot, like `secret/**`"
        ),
    }
}

/// What, outside its `[...]` classes, makes an NFC rule match no stored
/// path, if anything (review of #68). Stored paths are NFC, so a combining
/// mark right after a class's `]` or a `{`, `,` or `}` would join what came
/// before it in a real name and never stands alone there: `[e]\u{301}`
/// needs `e` then U+0301, but a stored name holds `é`. A `private` rule's
/// literal also cannot hold what no stored path holds, like `:`.
fn outside_class_problem(glob: &str, class: Class) -> Option<&'static str> {
    use unicode_normalization::char::canonical_combining_class;
    use unicode_normalization::{IsNormalized, is_nfc_quick};
    let joins_before = |c: char| {
        canonical_combining_class(c) != 0 || is_nfc_quick(std::iter::once(c)) != IsNormalized::Yes
    };
    let b = glob.as_bytes();
    let mut i = 0;
    let mut prev_construct = false;
    while i < b.len() {
        let c = glob[i..].chars().next()?;
        if prev_construct && joins_before(c) {
            return Some(
                "a combining mark right after ], {, , or } never stands alone in a stored name; put the whole letter in the class or the alternatives, like [éè] or {é,è}",
            );
        }
        if c == '[' {
            // An unclosed class is refused later, with its own message.
            i = class_end(b, i)? + 1;
            prev_construct = true;
            continue;
        }
        if class == Class::Private && crate::repo::unstorable_char(c) {
            return Some(
                "a private rule cannot name :, \\ or a control or format character, which no stored path holds",
            );
        }
        prev_construct = matches!(c, '{' | ',' | '}');
        i += c.len_utf8();
    }
    None
}

/// Most `{a,b}` alternatives one rule may spell out.
pub(crate) const MAX_ALTERNATIVES: usize = 1024;

/// Longest rule, in bytes. Bounds the time and memory the form check
/// spends on a rule from an imported commit (review of #62).
const MAX_RULE_LEN: usize = 4096;

/// Most `{` one rule may hold. Bounds the brace scan's recursion, so a
/// crafted rule (from an imported commit, say) is refused, never a crash.
const MAX_BRACES: usize = 64;

/// Index of the `]` that closes the `[...]` class opening at `b[open]`,
/// read the way globset reads it: after `[`, then an optional `!` or `^`,
/// a `]` is a member, not the end. `None` when the class never closes.
pub(crate) fn class_end(b: &[u8], open: usize) -> Option<usize> {
    let mut i = open + 1;
    if matches!(b.get(i), Some(b'!' | b'^')) {
        i += 1;
    }
    if b.get(i) == Some(&b']') {
        i += 1;
    }
    (i..b.len()).find(|&k| b[k] == b']')
}

/// The characters a `[...]` class body (between `[` and its closing `]`)
/// can match, read as globset reads it: an optional leading `!` or `^`
/// negates, a leading `]` or `-` is a member, `a-z` is a range and a
/// trailing `-` is a member. `[:name:]` is refused before this is called.
pub(crate) fn class_members(body: &str) -> (bool, Vec<(char, char)>) {
    let mut chars = body.chars().peekable();
    let negated = matches!(chars.peek(), Some('!' | '^'));
    if negated {
        chars.next();
    }
    let mut ranges: Vec<(char, char)> = Vec::new();
    let mut first = true;
    let mut in_range = false;
    for c in chars {
        if c == '-' && !first && !in_range {
            in_range = true;
        } else if in_range {
            match ranges.last_mut() {
                // `9-/-z`: the part that runs backwards stays to be seen.
                Some(r) if r.0 <= r.1 => r.1 = c,
                _ => ranges.push((c, c)),
            }
            in_range = false;
        } else {
            ranges.push((c, c));
        }
        first = false;
    }
    if in_range {
        ranges.push(('-', '-'));
    }
    (negated, ranges)
}

/// The ASCII characters a `[...]` class body (between `[` and its closing
/// `]`) can match in a path part: bit `c` for character `c`. A class
/// never matches `/`: globset drops it from classes with literal_separator.
/// With `storable_only` (a `private` rule), members no stored path can hold
/// ([`crate::repo::unstorable_char`]: `:`, `\`, control and format
/// characters) are left out too, so `[.:]` reads as `.` (red team of #68).
/// A `never` rule keeps them: it may rightly name a working-tree file with
/// `:` in it, which `sc commit` tells people to mark `never`.
///
/// Only ASCII characters count, which may refuse a rule but never accepts
/// one that protects nothing. So `private s/[é]/**` is refused, as it was
/// when a class matched one byte and protected nothing there (review of
/// #68): an older `sc` in the same project still reads it so.
///
/// With `ignore_case` (`private` and `never` rules), a class also holds the
/// other case of each member: `[!-\0-,0-@B-\u{10ffff}]` leaves only `.`,
/// since `a` is a member and so `A` goes too (review of #68). Members
/// outside ASCII only take away: `[!\u{212a}]`, the Kelvin sign, leaves out
/// `k`, but `[\u{17f}]`, a long s, is not taken for one that matches `s`.
fn class_matches(body: &str, storable_only: bool, ignore_case: bool) -> u128 {
    let (negated, ranges) = class_members(body);
    let holds = |c: char| ranges.iter().any(|&(lo, hi)| lo <= c && c <= hi);
    let member = |c: char| {
        holds(c)
            || (ignore_case
                && other_cases(c)
                    .iter()
                    .any(|o| (negated || o.is_ascii()) && holds(*o)))
    };
    // NUL is in no file name on any OS, so it never counts, even in a
    // `never` rule (review of #68).
    let possible =
        |c: char| c != '/' && c != '\0' && !(storable_only && crate::repo::unstorable_char(c));
    (0u8..=0x7f)
        .filter(|&b| {
            let c = char::from(b);
            negated != member(c) && possible(c)
        })
        .fold(0, |set, b| set | 1 << b)
}

/// Why [`classes_as_written`] refused a rule.
enum ClassError {
    /// A `[` with no closing `]`; globset refuses it too.
    Unclosed,
    /// A class that can match nothing ([`class_matches`]).
    MatchesNothing,
}

/// `glob` with each `[...]` class replaced by what it stands for in the
/// form check ([`class_matches`]): `.` for a class that can only match `.`,
/// else a single character: one that names the class in the returned list
/// ([`stored::class_char`]) for a `private` rule (`storable_only`), or `x`.
/// So a `/` inside a class is not read as a folder break. One pass: it stops
/// at the first `[` that never closes, since no later one can close either.
fn classes_as_written(
    glob: &str,
    storable_only: bool,
    ignore_case: bool,
) -> Result<(String, Vec<stored::ClassSet>), ClassError> {
    let b = glob.as_bytes();
    let mut out = String::with_capacity(glob.len());
    let mut classes = Vec::new();
    // A literal that looks like a class would be read as one; to the form
    // check it is an ordinary character, like any other outside ASCII.
    let literal = |out: &mut String, text: &str| {
        out.extend(
            text.chars()
                .map(|c| if stored::looks_like_class(c) { 'x' } else { c }),
        );
    };
    let mut last = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'[' {
            let end = class_end(b, i).ok_or(ClassError::Unclosed)?;
            literal(&mut out, &glob[last..i]);
            let set = class_matches(&glob[i + 1..end], storable_only, ignore_case);
            if set == 0 {
                return Err(ClassError::MatchesNothing);
            } else if set == 1 << b'.' {
                out.push('.');
            } else if storable_only {
                out.push(stored::class_char(classes.len()));
                classes.push(stored::ClassSet::new(&glob[i..=end], set));
            } else {
                out.push('x');
            }
            last = end + 1;
            i = end;
        }
        i += 1;
    }
    literal(&mut out, &glob[last..]);
    Ok((out, classes))
}

/// Every path `{a,b}` alternatives in `glob` spell out (`{x,y}/z` gives
/// `x/z` and `y/z`), so a rule's form is checked per alternative. Braces
/// inside a `[...]` class are literal ([`class_end`]). `None` beyond `limit` alternatives.
/// An unclosed `{` is left as written: the glob parser refuses it.
pub(crate) fn brace_alternatives(glob: &str, limit: usize) -> Option<Vec<String>> {
    let b = glob.as_bytes();
    let mut open = None;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'[' => {
                if let Some(end) = class_end(b, i) {
                    i = end;
                }
            }
            b'{' => {
                open = Some(i);
                break;
            }
            _ => {}
        }
        i += 1;
    }
    let Some(open) = open else {
        return Some(vec![glob.to_string()]);
    };
    // The matching `}`, splitting on `,` at this level; groups may nest.
    let mut alts = Vec::new();
    let mut start = open + 1;
    let mut close = None;
    let mut depth = 0usize;
    let mut j = open + 1;
    while j < b.len() {
        match b[j] {
            b'[' => {
                if let Some(end) = class_end(b, j) {
                    j = end;
                }
            }
            b'{' => depth += 1,
            b'}' if depth > 0 => depth -= 1,
            b',' if depth == 0 => {
                alts.push(&glob[start..j]);
                start = j + 1;
            }
            b'}' => {
                alts.push(&glob[start..j]);
                close = Some(j);
                break;
            }
            _ => {}
        }
        j += 1;
    }
    let Some(close) = close else {
        return Some(vec![glob.to_string()]);
    };
    let rest = brace_alternatives(&glob[close + 1..], limit)?;
    let mut out = Vec::new();
    for a in alts {
        for a in brace_alternatives(a, limit)? {
            for r in &rest {
                if out.len() == limit {
                    return None;
                }
                out.push(format!("{}{a}{r}", &glob[..open]));
            }
        }
    }
    Some(out)
}

/// Errors loading a policy.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// I/O error.
    #[error("{0}")]
    Io(#[from] io::Error),
    /// A line in the policy file is invalid.
    #[error("{POLICY_FILE} line {line}: {msg}")]
    Parse {
        /// 1-based line.
        line: usize,
        /// What is wrong.
        msg: String,
    },
}

struct Rule {
    class: Class,
    /// `private` and `never` ignore case, because Windows and macOS do;
    /// `public` does not, so a case mismatch errs towards private.
    pattern: Pattern,
    line: usize,
    text: String,
}

/// Why a path has the class it has: the answer to `sc why <path>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Explanation {
    /// Path as asked, `/`-separated.
    pub path: String,
    /// The class that applies.
    pub class: Class,
    /// `builtin-never`, `rule` or `default`.
    pub source: &'static str,
    /// 1-based line in `.sc-visibility` of the deciding rule, if a rule decided.
    pub line: Option<usize>,
    /// The deciding rule as written, if a rule decided.
    pub rule: Option<String>,
    /// Earlier rules that also matched but were overridden (line numbers).
    pub overridden: Vec<usize>,
    /// Plain-language reason.
    pub reason: String,
}

/// A parsed policy.
pub struct Policy {
    /// The text it was read from.
    text: String,
    rules: Vec<Rule>,
    never: &'static GlobSet,
    allow: &'static GlobSet,
}

fn set(globs: &[&str]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for g in globs {
        // Case-insensitive: on Windows and macOS `.ENV` is the same file as `.env`.
        // Built-in constants, covered by tests.
        b.add(
            GlobBuilder::new(g)
                .case_insensitive(true)
                .build()
                .expect("built-in glob must parse"),
        );
    }
    b.build().expect("built-in glob set must build")
}

impl Policy {
    /// Parses policy text.
    pub fn parse(text: &str) -> Result<Policy, PolicyError> {
        // The same for every text, and a command reads many.
        static NEVER: OnceLock<GlobSet> = OnceLock::new();
        static ALLOW: OnceLock<GlobSet> = OnceLock::new();
        let mut rules = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let err = |msg: String| PolicyError::Parse { line: i + 1, msg };
            let mut parts = line.split_whitespace();
            let class = match parts.next() {
                Some("public") => Class::Public,
                Some("private") => Class::Private,
                Some("never") => Class::Never,
                Some(other) => {
                    return Err(err(format!(
                        "unknown class {other:?} (use public, private or never)"
                    )));
                }
                None => continue,
            };
            let glob = parts.next().ok_or_else(|| err("missing glob".into()))?;
            if parts.next().is_some() {
                return Err(err("expected `<class> <glob>`".into()));
            }
            // Checked in the form globset gets: user_glob NFC-normalizes the
            // rule first, so `[e\u{301}]` is `[é]` (review of #68).
            check_rule_form(&glob.nfc().collect::<String>(), class).map_err(err)?;
            let pattern = Pattern::path(glob, class != Class::Public)
                .map_err(|e| err(format!("{glob:?}: {e}")))?;
            rules.push(Rule {
                class,
                pattern,
                line: i + 1,
                text: line.to_string(),
            });
        }
        Ok(Policy {
            text: text.to_string(),
            rules,
            never: NEVER.get_or_init(|| set(HARD_NEVER)),
            allow: ALLOW.get_or_init(|| set(HARD_ALLOW)),
        })
    }

    /// Loads `.sc-visibility` from `root`. A missing file means every path is
    /// private (except the built-in `never` list).
    pub fn load(root: &Path) -> Result<Policy, PolicyError> {
        let text = crate::within::read_rules(root, POLICY_FILE, |t| Policy::parse(t).is_ok())
            .and_then(|t| {
                String::from_utf8(t).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
            });
        match text {
            Ok(t) => Policy::parse(&t),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Policy::parse(""),
            Err(e) => Err(e.into()),
        }
    }

    /// The text of these rules: what to compare the file with, so that one
    /// read decides (the file can change at any time).
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// Whether both hold the same rules in the same order.
    pub(crate) fn same_rules(&self, other: &Policy) -> bool {
        self.rules
            .iter()
            .map(|r| &r.text)
            .eq(other.rules.iter().map(|r| &r.text))
    }

    /// What these rules let everyone read that `old` kept private or never
    /// stored, whether or not such a file is there: a line for people about
    /// each rule that does it. Not what a person `agreed` to in the commits
    /// that bring it. In a merge, `old` are the rules of this side, and what
    /// the other one closed since they parted counts too.
    pub(crate) fn opens(
        &self,
        old: &Policy,
        merged: Option<&Merged>,
        agreed: &[Agreed],
    ) -> Vec<String> {
        match self.same_rules(old) && merged.is_none_or(|m| self.same_rules(&m.theirs)) {
            true => vec![],
            false => opened::opened(old, merged, agreed, self),
        }
    }

    /// Class of a path relative to the repository root, with `/` separators.
    pub fn classify(&self, rel: &str) -> Class {
        let rel: String = rel.nfc().collect();
        let rel = rel.as_str();
        if self.never.is_match(rel) && !self.allow.is_match(rel) {
            return Class::Never;
        }
        self.rules
            .iter()
            .rev()
            .find(|r| r.pattern.is_match(rel))
            .map_or(Class::Private, |r| r.class)
    }

    /// Explains [`Policy::classify`]: which rule decided, and which it overrode.
    pub fn explain(&self, rel: &str) -> Explanation {
        let norm: String = rel.nfc().collect();
        let class = self.classify(&norm);
        let matched: Vec<&Rule> = self
            .rules
            .iter()
            .filter(|r| r.pattern.is_match(&norm))
            .collect();
        let base = Explanation {
            path: rel.to_string(),
            class,
            source: "default",
            line: None,
            rule: None,
            overridden: matched.iter().map(|r| r.line).collect(),
            reason: String::new(),
        };
        if self.never.is_match(&norm) && !self.allow.is_match(&norm) {
            return Explanation {
                source: "builtin-never",
                reason:
                    "built-in never list (keys, .env and credential files); no rule can change this"
                        .into(),
                ..base
            };
        }
        match matched.split_last() {
            Some((last, earlier)) => Explanation {
                source: "rule",
                line: Some(last.line),
                rule: Some(last.text.clone()),
                overridden: earlier.iter().map(|r| r.line).collect(),
                reason: format!(
                    "{POLICY_FILE} line {} is the last rule that matches",
                    last.line
                ),
                ..base
            },
            None => Explanation {
                reason: format!("no rule in {POLICY_FILE} matches, so it is private by default"),
                ..base
            },
        }
    }
}

/// The rules of the branch that is merged in, and those where it left this
/// one (`None`: it never was part of it).
pub(crate) struct Merged {
    pub theirs: Policy,
    pub base: Option<Policy>,
}

/// A commit for which a person said yes to what its rules open: from which
/// rules (one set for each parent) to which. And the commits after it whose
/// rules closed something, in the same form: those take the yes back. Commits
/// can share a step, and steps their rules: then each is looked at once.
#[derive(Default)]
pub(crate) struct Agreed {
    pub yes: Rc<Step>,
    pub closed_after: Vec<Rc<Step>>,
    /// For each repository that knew the commit before: the branches there
    /// that the yes opened. It stands for what one of them still opens.
    pub given_at: Vec<Vec<GivenAt>>,
}

/// A branch that a yes opened: the rules at its end now. With `opened`, what
/// that move of the branch closed before and opened after is all it speaks for.
#[derive(Clone)]
pub(crate) struct GivenAt {
    pub now: Rc<Policy>,
    pub opened: Option<(Rc<Policy>, Rc<Policy>)>,
}

/// The rules of a commit's parents, and its own.
#[derive(Default)]
pub(crate) struct Step {
    pub from: Vec<Rc<Policy>>,
    pub to: Option<Rc<Policy>>,
}

/// What to do with one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Fine as classified.
    Ok,
    /// Allowed, but a person should look (unscanned public file, possible
    /// server detail, or a secret inside a private file).
    Review,
    /// Must not be committed as is.
    Block,
    /// Never stored. Fine to have on disk; the commit step must leave it out.
    Excluded,
}

/// Result for one file.
#[derive(Debug, Clone, Serialize)]
pub struct FileReport {
    /// Path relative to the root, `/`-separated.
    pub path: String,
    /// Visibility class.
    pub class: Class,
    /// Overall verdict.
    pub verdict: Verdict,
    /// Suspected secrets (never the secret itself): the first
    /// [`scan::MAX_FINDINGS`] of each severity.
    pub findings: Vec<Finding>,
    /// How many more there were.
    pub more: usize,
    /// Plain-language reason for the verdict.
    pub reason: String,
}

/// Classifies and scans one file's contents.
pub fn check_file(policy: &Policy, rel: &str, data: Option<&[u8]>) -> FileReport {
    check_scanned(policy, rel, data.map(scan::scan_bytes))
}

/// [`check_file`] with the scan already done, for contents read piece by
/// piece. No scan: not a regular file.
pub fn check_scanned(policy: &Policy, rel: &str, scan: Option<scan::ScanResult>) -> FileReport {
    let class = policy.classify(rel);
    let (findings, more, skipped) = match scan {
        Some(r) => (r.findings, r.more.total(), r.skipped),
        None => (vec![], 0, Some("not a regular file")),
    };
    let worst = findings.iter().map(|f| f.severity).max();
    let (verdict, reason) = match (class, worst, skipped) {
        (Class::Never, _, _) => (
            Verdict::Excluded,
            "never stored, not even encrypted; it stays on this machine only".to_string(),
        ),
        (Class::Public, Some(Severity::Block), _) => (
            Verdict::Block,
            "public file contains what looks like a secret; move it to the vault".to_string(),
        ),
        (Class::Public, Some(Severity::Warn), _) => (
            Verdict::Review,
            "public file may contain a server address".to_string(),
        ),
        (Class::Public, None, Some(why)) => (Verdict::Review, format!("public file not fully scanned: {why}")),
        (Class::Private, Some(_), _) => (
            Verdict::Review,
            "private file contains what looks like a secret; it will be encrypted, but secrets belong in `sc vault`".to_string(),
        ),
        (Class::Public, None, None) => (Verdict::Ok, "public, no secrets found".to_string()),
        (Class::Private, None, _) => (Verdict::Ok, "private, stored encrypted".to_string()),
    };
    FileReport {
        path: rel.to_string(),
        class,
        verdict,
        findings,
        more,
        reason,
    }
}

fn rel_path(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Walks `root` and checks every file. Symlinks are reported, not followed.
pub fn check_tree(root: &Path, policy: &Policy) -> io::Result<Vec<FileReport>> {
    let mut out = Vec::new();
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let ft = e.file_type()?;
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if is_staged(&name) {
                continue;
            }
            if ft.is_dir() {
                let skip = SKIP_ANYWHERE.contains(&name.as_str())
                    || (dir == root && SKIP_AT_ROOT.contains(&name.as_str()));
                if !skip {
                    stack.push(path);
                }
                continue;
            }
            let rel = rel_path(root, &path);
            if ft.is_file() {
                // Nothing is said of what is in a file that is never stored,
                // so it is not read: it can be a disk image of many GB.
                let scan = match policy.classify(&rel) {
                    Class::Never => None,
                    _ => Some(scan::scan_reader(open_plain(&path)?, scan::cores())?),
                };
                out.push(check_scanned(policy, &rel, scan));
            } else {
                out.push(check_file(policy, &rel, None));
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// True as soon as one file under `root` is not public. Reads names only.
/// Build output at the root is left out, as it is from commits.
pub(crate) fn any_not_public(root: &Path, policy: &Policy) -> io::Result<bool> {
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            let skip = SKIP_ANYWHERE.contains(&name.as_str())
                || (dir == root && SKIP_AT_ROOT.contains(&name.as_str()));
            if skip {
                continue;
            }
            // Left by a crash, or being written now: it may be private.
            if is_staged(&name) {
                return Ok(true);
            }
            if e.file_type()?.is_dir() {
                stack.push(e.path());
            } else if policy.classify(&rel_path(root, &e.path())) != Class::Public {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Most files looked at by [`secret_files_near`].
const NEAR_MAX: usize = 100_000;

/// True when a file that is never stored (an `.env`, a key) lies in `dir`,
/// or in the Git checkout it is part of. For folders that are no
/// SourceControl repository, where nothing else says what is private. Too
/// many files to look at count as yes.
pub fn secret_files_near(dir: &Path) -> io::Result<bool> {
    let root = dir
        .ancestors()
        .find(|d| d.join(".git").exists())
        .unwrap_or(dir);
    let policy = Policy::parse("public **").expect("a fixed rule");
    let mut left = NEAR_MAX;
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match fs::read_dir(&d) {
            Ok(e) => e,
            // What cannot be listed here cannot be read by an agent either.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && d != root => continue,
            Err(e) => return Err(e),
        };
        for e in entries {
            let e = e?;
            left -= 1;
            if left == 0 {
                return Ok(true);
            }
            if e.file_type()?.is_dir() {
                if !SKIP_ANYWHERE.contains(&e.file_name().to_string_lossy().as_ref()) {
                    stack.push(e.path());
                }
            } else if policy.classify(&rel_path(root, &e.path())) != Class::Public {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Totals for a set of reports.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct Summary {
    /// Files checked.
    pub files: usize,
    /// Public files.
    pub public: usize,
    /// Private files.
    pub private: usize,
    /// Never-store files present (excluded, not stored).
    pub never: usize,
    /// Files needing review.
    pub review: usize,
    /// Files blocked.
    pub blocked: usize,
}

/// Counts reports by class and verdict.
pub fn summarize(reports: &[FileReport]) -> Summary {
    let mut s = Summary {
        files: reports.len(),
        ..Summary::default()
    };
    for r in reports {
        match r.class {
            Class::Public => s.public += 1,
            Class::Private => s.private += 1,
            Class::Never => s.never += 1,
        }
        match r.verdict {
            Verdict::Ok => {}
            Verdict::Review => s.review += 1,
            Verdict::Block => s.blocked += 1,
            Verdict::Excluded => {}
        }
    }
    s
}

/// What makes the policy `new` less strict than `old` for some path, in
/// words, or `None` when it surely is for none. A policy is a list where the
/// last rule that matches wins, so `new` is as strict when it is `old` with
/// nothing but strict rules put in: `never` anywhere, `private` where no
/// `never` comes before. Anything else counts as looser, even where it
/// happens not to be.
pub fn looser(old: &str, new: &str) -> Option<String> {
    if old == new {
        return None;
    }
    let (Ok(o), Ok(n)) = (Policy::parse(old), Policy::parse(new)) else {
        return Some("its rules changed, and one of the two versions cannot be read".into());
    };
    let words = |r: &Rule| r.text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut kept = o.rules.iter().peekable();
    let mut after_never = false;
    for r in &n.rules {
        if let Some(k) = kept.next_if(|k| words(k) == words(r)) {
            after_never |= k.class == Class::Never;
        } else if r.class == Class::Public || (r.class == Class::Private && after_never) {
            return Some(format!("line {} (`{}`) is new here", r.line, words(r)));
        }
    }
    kept.next()
        .map(|k| format!("`{}` is gone or moved", words(k)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_private_and_last_rule_wins() {
        let p = Policy::parse("public **\nprivate design/**\n").unwrap();
        assert_eq!(p.classify("src/main.rs"), Class::Public);
        assert_eq!(p.classify("design/plot.md"), Class::Private);
        let empty = Policy::parse("").unwrap();
        assert_eq!(empty.classify("anything.rs"), Class::Private);
    }

    /// Audit 2026-12-17 (B3): these forms matched nothing, so a file a
    /// `private` rule named fell through to `public **`. They are refused,
    /// naming the line, so a rule never silently fails open.
    #[test]
    fn rule_forms_that_match_nothing_are_refused() {
        for bad in [
            "./secret/**",
            "secret\\**",
            "secret\\a.txt",
            "./secret/a.txt",
            "secret//a.txt",
            "secret/../secret/a.txt",
            "secret/./a.txt",
            // The same forms inside `{a,b}` alternatives (review of #50).
            "{./secret}/**",
            "{./secret,./keys}/**",
            "{secret,../keys}/**",
            "{secret,keys//a}.txt",
            "secret/{.,x}/a.txt",
            "{{./secret}}/**",
        ] {
            let e = Policy::parse(&format!("public **\nprivate {bad}\n"))
                .err()
                .unwrap_or_else(|| panic!("{bad:?} was accepted"));
            assert!(e.to_string().contains("line 2"), "{bad:?}: {e}");
        }
        // The plain forms still work, and so do anchors and trailing slashes.
        for good in [
            "secret/**",
            "/secret/",
            "secret",
            "**/a.txt",
            "[[]x]/a",
            "{secret,keys}/**",
            "{.env.local,.npmrc}",
            "a,b.txt",
            "{a,b}/{c,d}.txt",
        ] {
            Policy::parse(&format!("public **\nprivate {good}\n")).unwrap();
        }
        let p = Policy::parse("public **\nprivate /secret/\n").unwrap();
        assert_eq!(p.classify("secret/a.txt"), Class::Private);
        // Alternatives are checked one by one, up to a limit that fails closed.
        let p = Policy::parse("public **\nprivate {secret,keys}/**\n").unwrap();
        assert_eq!(p.classify("keys/a"), Class::Private);
        Policy::parse(&format!("public **\nprivate {}\n", "{a,b}".repeat(10))).unwrap();
        assert!(Policy::parse(&format!("public **\nprivate {}\n", "{a,b}".repeat(11))).is_err());
    }

    /// Issue #73 (red team of #68): no stored name ends in `.`
    /// (`repo::bad_component`), so a `private` rule whose path part can only
    /// end in one, literal or spelled as a class, protects nothing.
    #[test]
    fn private_part_that_can_only_end_in_a_dot_is_refused() {
        for bad in [
            "secret./**",
            "secret[.]/**",
            "{secret[.],keys}/**",
            "secret[.]",
            "secret/[.][.][.]/**",
            "secret/a.",
            "*./**",
            "{secret.,keys}/**",
            "secret.{,x}/**",
            // A class that can only match `.` or a space, or only a space
            // (controls and `:` are ignored in a private rule): red team of #73.
            "secret[!!--/-~]/**",
            "secret[!!-~]/**",
            "{secret[!!-~],keys}/**",
            "secret/a[!!-~]",
        ] {
            let e = Policy::parse(&format!("public **\nprivate {bad}\n"))
                .err()
                .unwrap_or_else(|| panic!("{bad:?} was accepted"));
            assert!(e.to_string().contains("line 2"), "{bad:?}: {e}");
            assert!(e.to_string().contains("end in ."), "{bad:?}: {e}");
        }
        // A dot elsewhere, or a part that can also end in something else,
        // is fine; so is a `never` rule for such a working-tree name.
        for good in [
            "secret.txt",
            ".secret/**",
            "secret.*/**",
            "secret[.x]/**",
            "secret[!x]/**",
            "**/.env.*",
            "a.b/c",
            "secret[!!-~]x/**",
            "a[!!--/-~]b",
            "secret[--.]/**",
        ] {
            Policy::parse(&format!("public **\nprivate {good}\n"))
                .unwrap_or_else(|e| panic!("{good:?}: {e}"));
        }
        for never in ["secret./**", "secret[.]/**", "a."] {
            Policy::parse(&format!("public **\nnever {never}\n"))
                .unwrap_or_else(|e| panic!("never {never:?}: {e}"));
        }
        let p = Policy::parse("public **\nprivate secret[.x]/**\n").unwrap();
        assert_eq!(p.classify("secretx/a.txt"), Class::Private);
    }

    #[test]
    fn hard_never_cannot_be_overridden() {
        let p = Policy::parse("public **\npublic **/.env\n").unwrap();
        assert_eq!(p.classify(".env"), Class::Never);
        assert_eq!(p.classify("deploy/server.pem"), Class::Never);
        assert_eq!(p.classify("home/.ssh/id_ed25519.pub"), Class::Never);
        assert_eq!(p.classify(".env.example"), Class::Public);
    }

    #[test]
    fn explain_names_the_deciding_line() {
        let p = Policy::parse("# c\npublic **\nprivate design/**\n").unwrap();
        let e = p.explain("design/a.md");
        assert_eq!(
            (e.class, e.source, e.line),
            (Class::Private, "rule", Some(3))
        );
        assert_eq!(e.overridden, vec![2]);
        assert_eq!(p.explain("src/a.rs").line, Some(2));
        assert_eq!(p.explain(".env").source, "builtin-never");
        let empty = Policy::parse("").unwrap();
        assert_eq!(empty.explain("x").source, "default");
    }

    #[test]
    fn parse_errors_name_the_line() {
        let e = Policy::parse("public **\nsecret x/**\n").err().unwrap();
        assert!(e.to_string().contains("line 2"));
        assert!(Policy::parse("public").is_err());
        assert!(Policy::parse("public a b").is_err());
    }

    #[test]
    fn verdicts() {
        let p = Policy::parse("public **\nprivate private/**\n").unwrap();
        let key = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        assert_eq!(
            check_file(&p, "a.rs", Some(b"fn main() {}")).verdict,
            Verdict::Ok
        );
        assert_eq!(
            check_file(&p, "a.rs", Some(key.as_bytes())).verdict,
            Verdict::Block
        );
        assert_eq!(
            check_file(&p, "private/a", Some(key.as_bytes())).verdict,
            Verdict::Review
        );
        assert_eq!(check_file(&p, ".env", Some(b"")).verdict, Verdict::Excluded);
        assert_eq!(
            check_file(&p, "big.bin", Some(&[0, 1, 2])).verdict,
            Verdict::Review
        );
    }

    #[test]
    fn t173_a_looser_policy_is_seen() {
        let old = "public **\nprivate story/**\nnever *.psd\n";
        for same in [
            old,
            "# why\npublic   **\nprivate story/**\nnever *.psd",
            "public **\nprivate story/**\nnever *.psd\nnever art/**\n",
            "public **\nprivate story/**\nprivate plans/**\nnever *.psd\n",
        ] {
            assert_eq!(looser(old, same), None, "{same}");
        }
        for loose in [
            "",
            "public **\n",
            "public **\nnever *.psd\n",
            "private story/**\npublic **\nnever *.psd\n",
            "public **\nprivate story/**\nnever *.psd\npublic story/end.md\n",
            "public **\nprivate story/**\nnever *.psd\nprivate art/**\n",
            "public **\nprivate stories/**\nnever *.psd\n",
            "nonsense",
        ] {
            assert!(looser(old, loose).is_some(), "{loose}");
        }
        assert!(looser("", "public a\n").is_some());
        assert_eq!(looser("", "private a\n"), None);
    }
}
