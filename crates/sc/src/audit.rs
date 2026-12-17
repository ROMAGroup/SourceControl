//! Audits and red teams: suites a project names in `.sc-governance` that
//! look at a change and report findings, each with a severity. Checks say
//! "does it work"; audits say "what is wrong with it" (secrets, risky
//! code, broken policy) and red teams try to break it.
//!
//! ```text
//! audit  secrets  builtin:secrets                          # built in
//! audit  mutants  builtin:mutants                          # red team
//! audit  debug    block=medium timeout=60 sh tools/debug.sh  # any command
//! audit  style    block=never  python tools/style_audit.py   # report only
//! ```
//!
//! A command audit runs from a clean copy of the branch the change is going
//! into, so the change cannot rewrite the audit's own script or anything
//! it loads (RT AU-1, AU-2). The change itself is a second clean copy, in
//! `SC_AUDIT_DIR`; an audit that runs the change's code (a red team that
//! runs its tests, say) does so there, knowing that code is hostile. Both
//! copies are new for each audit, outside the working tree, readable only
//! by their owner, and every `SC_` setting is removed from the
//! environment. Python runs with `PYTHONSAFEPATH=1` and without
//! `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP` or `PYTHONUSERBASE`, so a
//! file planted beside an audit script cannot stand in for a module it
//! imports (T130, thirteenth review of #51). It gets:
//! - `SC_AUDIT_DIR`: the clean copy of the change;
//! - `SC_AUDIT_CHANGED`: a file listing the change, one `added`,
//!   `modified`, `deleted` or `reclassified`, a tab, then a path per line;
//! - `SC_AUDIT_FINDINGS`: a file to write findings to, one JSON object per
//!   line: `{"severity":"high","rule":"sql-injection","message":"...",
//!   "path":"src/db.rs","line":12}`;
//! - `SC_AUDIT_COMMIT`, `SC_AUDIT_INTO` and `SC_AUDIT_BASE` (empty when
//!   the change shares no history with the branch).
//!
//! Exit 0 or 1 means it ran (1: it found something). Any other exit, a
//! crash, a timeout, or output that cannot be read is itself a `critical`
//! finding, so it blocks at any level but `block=never`: an audit that
//! cannot say "clean" never counts as clean.
//! Design and limits: `docs/audits.md`.

use crate::{integrity, scan};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// How bad a finding is, lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth knowing; never blocks unless a rule says `block=info`.
    Info,
    /// Minor.
    Low,
    /// Should be fixed.
    Medium,
    /// Must be fixed. Blocks by default.
    High,
    /// Must be fixed now.
    Critical,
}

impl Severity {
    /// Reads `info`, `low`, `medium`, `high` or `critical` (any case).
    pub fn parse(s: &str) -> Option<Severity> {
        Some(match s.to_ascii_lowercase().as_str() {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => return None,
        })
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        })
    }
}

/// An audit SourceControl runs itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Builtin {
    /// The secret scanner over every public file the change adds or edits.
    Secrets,
    /// Risky code on the lines the change adds: TLS checks switched off,
    /// shell and eval of strings, unsafe deserialisation, piping a download
    /// into a shell, SQL built from strings, `unsafe`, world-writable files.
    RiskyCode,
    /// A mutation red team: breaks the lines the change adds, one small
    /// edit at a time, and runs the branch's checks on each. An edit the
    /// checks do not notice is a bug the tests would let through.
    Mutants,
}

impl Builtin {
    /// Every built-in, as written after `builtin:`.
    pub const ALL: &'static [(&'static str, Builtin)] = &[
        ("secrets", Builtin::Secrets),
        ("risky-code", Builtin::RiskyCode),
        ("mutants", Builtin::Mutants),
    ];

    fn parse(s: &str) -> Option<Builtin> {
        Self::ALL.iter().find(|(n, _)| *n == s).map(|(_, b)| *b)
    }
}

/// What an audit runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditKind {
    /// `builtin:<name>`.
    Builtin(Builtin),
    /// A shell command, as written in the rules.
    Command(String),
}

/// Longest an audit may run unless its rule says otherwise.
pub const DEFAULT_TIMEOUT_SECS: u64 = 600;
/// Longest any audit may be given.
pub const MAX_TIMEOUT_SECS: u64 = 86_400;
/// Most findings read from one audit; more is itself a finding.
pub const MAX_FINDINGS: usize = 1000;
/// Largest findings file read from one audit.
pub const MAX_FINDINGS_BYTES: u64 = 1 << 20;

/// One `audit` line from `.sc-governance`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRule {
    /// Name, unique among the audits.
    pub name: String,
    /// What it runs.
    pub kind: AuditKind,
    /// Findings at or above this severity block; `None`: never blocks.
    pub block: Option<Severity>,
    /// Longest it may run, in seconds.
    pub timeout_secs: u64,
}

impl AuditRule {
    /// The command as written (`builtin:secrets` for a built-in).
    pub fn command(&self) -> String {
        match &self.kind {
            AuditKind::Builtin(b) => {
                let n = Builtin::ALL
                    .iter()
                    .find(|(_, x)| x == b)
                    .map_or("?", |(n, _)| n);
                format!("builtin:{n}")
            }
            AuditKind::Command(c) => c.clone(),
        }
    }

    /// Parses what follows `audit` on a rules line: a name, then optional
    /// `block=<severity|never>` and `timeout=<seconds>`, then the command.
    /// The default is `block=high`: a high or critical finding blocks
    /// unless the rule says otherwise.
    pub fn parse(rest: &str) -> Result<AuditRule, String> {
        let (name, mut rest) = first_word(rest);
        if !crate::gov::check_person_name(name) {
            return Err(format!("bad audit name {name:?}"));
        }
        let mut block = Some(Severity::High);
        let mut timeout_secs = DEFAULT_TIMEOUT_SECS;
        loop {
            let (w, after) = first_word(rest);
            if let Some(v) = w.strip_prefix("block=") {
                block = match v {
                    "never" => None,
                    _ => Some(Severity::parse(v).ok_or_else(|| {
                        format!(
                            "block= must be info, low, medium, high, critical or never, not {v:?}"
                        )
                    })?),
                };
            } else if let Some(v) = w.strip_prefix("timeout=") {
                timeout_secs = v
                    .parse()
                    .ok()
                    .filter(|n| (1..=MAX_TIMEOUT_SECS).contains(n))
                    .ok_or_else(|| {
                        format!("timeout= must be whole seconds from 1 to {MAX_TIMEOUT_SECS}")
                    })?;
            } else {
                break;
            }
            rest = after;
        }
        let cmd = rest.trim();
        if cmd.is_empty() {
            return Err(format!("audit {name} names no command"));
        }
        let kind = match cmd.strip_prefix("builtin:") {
            Some(b) => AuditKind::Builtin(Builtin::parse(b.trim()).ok_or_else(|| {
                let known: Vec<String> = Builtin::ALL
                    .iter()
                    .map(|(n, _)| format!("builtin:{n}"))
                    .collect();
                format!(
                    "unknown built-in audit {cmd:?} (known: {})",
                    known.join(", ")
                )
            })?),
            None => AuditKind::Command(cmd.to_string()),
        };
        Ok(AuditRule {
            name: name.to_string(),
            kind,
            block,
            timeout_secs,
        })
    }
}

fn first_word(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    match s.find(char::is_whitespace) {
        Some(i) => (&s[..i], &s[i..]),
        None => (s, ""),
    }
}

/// One thing an audit found.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditFinding {
    /// How bad it is.
    pub severity: Severity,
    /// Short machine name (`secret:github-token`, `sql-injection`).
    pub rule: String,
    /// Path in the commit, when it is about one file.
    pub path: Option<String>,
    /// 1-based line, when known.
    pub line: Option<u64>,
    /// What is wrong, for people.
    pub message: String,
}

/// What one audit did.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuditRun {
    /// Name from the rules.
    pub name: String,
    /// The command as written (`builtin:secrets` for a built-in).
    pub command: String,
    /// It ran to the end and reported in the expected way.
    pub completed: bool,
    /// Exit code of a command audit that exited normally.
    pub exit: Option<i32>,
    /// Wall time in milliseconds.
    pub ms: u64,
    /// Findings at or above this severity block (`None`: never).
    pub block: Option<Severity>,
    /// Everything it found, worst first.
    pub findings: Vec<AuditFinding>,
    /// How many findings reach the block level.
    pub blocking: usize,
    /// BLAKE3 of everything a command printed.
    pub output_hash: String,
    /// The end of what a command printed. It can quote private files, so
    /// it is shown to whoever ran the audit and never stored.
    pub tail: String,
}

/// One changed path, as audits see it.
#[derive(Debug, Clone)]
pub struct ChangedPath {
    /// `added`, `modified`, `deleted` or `reclassified`.
    pub change: &'static str,
    /// Path in the commit.
    pub path: String,
    /// Public now (for a deletion: was public).
    pub public: bool,
}

/// Everything an audit is told about the change.
pub struct AuditContext<'a> {
    /// Clean copy of the commit.
    pub dir: &'a Path,
    /// Clean copy of the target branch, where a command audit runs (`None`
    /// for a built-in, which needs none).
    pub tools: Option<&'a Path>,
    /// A private directory outside the copy, for the change list and findings.
    pub meta: &'a Path,
    /// The commit audited.
    pub commit: &'a str,
    /// The branch it is meant for.
    pub into: &'a str,
    /// Where the change started.
    pub base: Option<&'a str>,
    /// What changed between `base` and `commit`.
    pub changes: &'a [ChangedPath],
    /// A path's contents at `base` (`None`: absent or not readable here).
    pub base_file: &'a dyn Fn(&str) -> Option<Vec<u8>>,
    /// The target branch's `check` lines (name, command), for red teams
    /// that run them.
    pub checks: &'a [(String, String)],
    /// Whether a path is on the test side (tests, test data, check
    /// settings and scripts): what a mutation red team never breaks.
    pub is_test_side: &'a dyn Fn(&str) -> bool,
}

/// Runs one audit.
pub fn run(rule: &AuditRule, ctx: &AuditContext) -> AuditRun {
    let t = Instant::now();
    let (completed, exit, mut findings, output_hash, tail) = match &rule.kind {
        AuditKind::Builtin(Builtin::Secrets) => {
            let f = secrets(ctx);
            (true, None, f, String::new(), String::new())
        }
        AuditKind::Builtin(Builtin::RiskyCode) => {
            (true, None, risky_code(ctx), String::new(), String::new())
        }
        AuditKind::Builtin(Builtin::Mutants) => {
            let (completed, f) = mutants(ctx, rule.timeout_secs);
            (completed, None, f, String::new(), String::new())
        }
        AuditKind::Command(cmd) => command(cmd, rule.timeout_secs, ctx),
    };
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
    });
    let blocking = match rule.block {
        Some(at) => findings.iter().filter(|f| f.severity >= at).count(),
        None => 0,
    };
    AuditRun {
        name: rule.name.clone(),
        command: rule.command(),
        completed,
        exit,
        ms: t.elapsed().as_millis() as u64,
        block: rule.block,
        findings,
        blocking,
        output_hash,
        tail,
    }
}

/// The built-in secret audit: every public file the change adds or edits,
/// through the same scanner a commit uses. Private files are encrypted, so
/// a secret in one does not leak and is not reported.
fn secrets(ctx: &AuditContext) -> Vec<AuditFinding> {
    let mut out = Vec::new();
    for c in ctx.changes {
        if c.change == "deleted" || !c.public {
            continue;
        }
        let Ok(data) = fs::read(ctx.dir.join(&c.path)) else {
            out.push(AuditFinding {
                severity: Severity::High,
                rule: "secret:unreadable".into(),
                path: Some(c.path.clone()),
                line: None,
                message: "this public file could not be read, so it was not scanned".into(),
            });
            continue;
        };
        let r = scan::scan_bytes(&data);
        for f in r.findings {
            out.push(AuditFinding {
                severity: match f.severity {
                    scan::Severity::Block => Severity::High,
                    scan::Severity::Warn => Severity::Medium,
                },
                rule: format!("secret:{}", f.kind),
                path: Some(c.path.clone()),
                line: Some(f.line as u64),
                message: format!(
                    "looks like a {} in a public file; remove it, rotate it, and keep it with `sc vault put`",
                    f.kind
                ),
            });
        }
        if let Some(why) = r.skipped {
            out.push(AuditFinding {
                severity: Severity::Low,
                rule: "secret:not-scanned".into(),
                path: Some(c.path.clone()),
                line: None,
                message: format!("public file not fully scanned ({why}); a person should look"),
            });
        }
    }
    out
}

/// Lines of `new` that `old` does not have, with their 1-based numbers.
/// Moving a line is not adding it; this is a cheap reading of "what the
/// change wrote", not a diff.
pub fn added_lines<'a>(old: Option<&str>, new: &'a str) -> Vec<(u64, &'a str)> {
    let before: HashSet<&str> = old
        .map(|o| o.lines().map(str::trim).collect())
        .unwrap_or_default();
    new.lines()
        .enumerate()
        .filter(|(_, l)| !before.contains(l.trim()))
        .map(|(i, l)| (i as u64 + 1, l))
        .collect()
}

/// A changed file as an audit reads it.
enum Text {
    /// Its text now and before. Bytes that are not UTF-8, NULs included,
    /// are read past rather than making the file "binary" and skipped
    /// (RT AU-5): a risky line in a file with one NUL is still found.
    Read(String, Option<String>),
    /// Too large to read; reported, never skipped in silence (RT AU-7).
    TooLarge(usize),
    /// Could not be read.
    Unreadable,
}

fn texts(ctx: &AuditContext, c: &ChangedPath) -> Text {
    let Ok(data) = fs::read(ctx.dir.join(&c.path)) else {
        return Text::Unreadable;
    };
    if data.len() > scan::MAX_SCAN {
        return Text::TooLarge(data.len());
    }
    let old = (ctx.base_file)(&c.path).map(|b| String::from_utf8_lossy(&b).into_owned());
    Text::Read(String::from_utf8_lossy(&data).into_owned(), old)
}

struct Risk {
    rule: &'static str,
    severity: Severity,
    re: Regex,
    /// The line is fine when it also matches this (a safe loader, say).
    unless: Option<Regex>,
    why: &'static str,
}

fn risks() -> &'static [Risk] {
    static R: OnceLock<Vec<Risk>> = OnceLock::new();
    R.get_or_init(|| {
        let r = |rule, severity, pat: &str, unless: Option<&str>, why| Risk {
            rule,
            severity,
            // Constants, tested below: a typo is a programmer error.
            re: Regex::new(pat).expect("built-in risk pattern must compile"),
            unless: unless.map(|u| Regex::new(u).expect("built-in risk pattern must compile")),
            why,
        };
        use Severity::*;
        vec![
            r("tls-verification-off", High,
              r#"verify\s*=\s*False|danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:0|false)|\bcurl\b[^\n]*\s(?:-k|--insecure)\b"#,
              None, "switches off TLS certificate checks, so anyone on the network can read or change the traffic"),
            r("pipe-to-shell", High,
              r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
              None, "runs whatever a download returns, unchecked"),
            r("shell-string", High,
              r"shell\s*=\s*True|\bos\.system\s*\(|\bos\.popen\s*\(|child_process\.exec(?:Sync)?\s*\(|Runtime\.getRuntime\(\)\.exec\s*\(|\bshell_exec\s*\(|\bpassthru\s*\(",
              None, "runs a command line through a shell; any outside text in it can run other commands"),
            r("eval-string", High,
              r"(?:^|[^.\w])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(",
              None, "runs a string as code"),
            r("unsafe-deserialize", High,
              r"\bpickle\.loads?\s*\(|\bcPickle\.loads?\s*\(|\byaml\.load\s*\(|\bmarshal\.loads?\s*\(|Marshal\.load\b|BinaryFormatter|\bObjectInputStream\b|\bunserialize\s*\(",
              Some(r"SafeLoader|CSafeLoader|safe_load"),
              "reading untrusted data this way can run code"),
            r("sql-from-strings", Medium,
              r#"(?i)\b(?:select\s+[\w*,\s]+\s+from|insert\s+into|update\s+\w+\s+set|delete\s+from)\b[^\n]*(?:["']\s*(?:\+|%|\.\s*format\s*\()|\$\{|\{\w*\})"#,
              None, "builds SQL from strings; use query parameters so input cannot change the query"),
            r("unsafe-code", Medium,
              r"\bunsafe\s*(?:\{|fn\b|impl\b)",
              None, "Rust `unsafe`: memory safety now rests on this block being right"),
            r("world-writable", Medium,
              r"\bchmod\s+(?:-R\s+)?0?777\b|\b0o777\b|os\.chmod\([^)]*0o?777",
              None, "makes a file anyone on the machine can change"),
            r("listens-everywhere", Low,
              r"\b0\.0\.0\.0\b|\[::\]:\d",
              None, "listens on every network interface; make sure that is meant"),
            r("weak-hash", Low,
              r#"(?i)\b(?:hashlib\.)?(?:md5|sha1)\s*\(|\bMessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)""#,
              None, "MD5 and SHA-1 are broken for anything security depends on"),
        ]
    })
}

/// The built-in risky-code audit. Only lines the change adds count, so an
/// old risk is not reported again on every change. In test files a risk is
/// one level lower: tests often switch checks off on purpose.
fn risky_code(ctx: &AuditContext) -> Vec<AuditFinding> {
    let mut out = Vec::new();
    for c in ctx.changes {
        if c.change == "deleted" {
            continue;
        }
        let (new, old) = match texts(ctx, c) {
            Text::Read(new, old) => (new, old),
            Text::TooLarge(n) => {
                out.push(AuditFinding {
                    severity: Severity::Medium,
                    rule: "risky:not-checked".into(),
                    path: Some(c.path.clone()),
                    line: None,
                    message: format!(
                        "{n} bytes is over the {} byte limit, so it was not checked; a person should look",
                        scan::MAX_SCAN
                    ),
                });
                continue;
            }
            Text::Unreadable => {
                out.push(AuditFinding {
                    severity: Severity::High,
                    rule: "risky:unreadable".into(),
                    path: Some(c.path.clone()),
                    line: None,
                    message: "this file could not be read, so it was not checked".into(),
                });
                continue;
            }
        };
        let test = integrity::is_test_path(&c.path);
        // Every added line, however long (RT AU-6): the regex engine is
        // linear in the line's length.
        for (n, line) in added_lines(old.as_deref(), &new) {
            for r in risks() {
                if r.re.is_match(line) && !r.unless.as_ref().is_some_and(|u| u.is_match(line)) {
                    let severity = match (test, r.severity) {
                        (true, Severity::Critical) => Severity::High,
                        (true, Severity::High) => Severity::Medium,
                        (true, Severity::Medium) => Severity::Low,
                        (true, _) => Severity::Info,
                        (false, s) => s,
                    };
                    out.push(AuditFinding {
                        severity,
                        rule: format!("risky:{}", r.rule),
                        path: Some(c.path.clone()),
                        line: Some(n),
                        message: r.why.to_string(),
                    });
                }
            }
        }
    }
    out
}

/// At most this many mutants per run, spread over the change.
pub const MAX_MUTANTS: usize = 30;

/// File types the mutation red team edits: code, not prose or data.
const MUTANT_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "mjs", "cjs", "ts", "tsx", "jsx", "go", "java", "kt", "kts", "c", "h", "cc",
    "cpp", "cxx", "hpp", "cs", "rb", "php", "swift", "scala", "lua", "dart",
];

/// One small, behaviour-changing edit, written with spaces around the
/// operator so `Vec<u8>` or `-1` are not touched.
const MUTATIONS: &[(&str, &str)] = &[
    (" == ", " != "),
    (" != ", " == "),
    (" <= ", " > "),
    (" >= ", " < "),
    (" < ", " >= "),
    (" > ", " <= "),
    (" && ", " || "),
    (" || ", " && "),
    (" + ", " - "),
    (" - ", " + "),
    ("true", "false"),
    ("false", "true"),
];

/// A place to break: line (1-based), byte offset in the line, which edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationSite {
    /// 1-based line.
    pub line: u64,
    /// Byte offset of the edit in the line.
    pub at: usize,
    /// Index into the edit table.
    pub edit: usize,
}

impl MutationSite {
    /// `==` to `!=`, for people.
    pub fn describe(&self) -> String {
        let (from, to) = MUTATIONS[self.edit];
        format!("`{}` to `{}`", from.trim(), to.trim())
    }
}

/// Where a line can be broken. Comment lines, text inside quotes, and
/// `true`/`false` that are part of a longer word are left alone.
pub fn mutation_sites(line_no: u64, line: &str) -> Vec<MutationSite> {
    let t = line.trim_start();
    if ["//", "#", "*", "/*", "--"]
        .iter()
        .any(|c| t.starts_with(c))
    {
        return Vec::new();
    }
    let bytes = line.as_bytes();
    let in_quotes = |at: usize| {
        let before = &line[..at];
        before.matches('"').count() % 2 == 1 || before.matches('\'').count() % 2 == 1
    };
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    // Where a trailing comment starts, if any.
    let comment = ["//", " #", "\t#", "/*"]
        .iter()
        .flat_map(|m| line.match_indices(m).map(|(i, _)| i))
        .filter(|&i| !in_quotes(i))
        .min()
        .unwrap_or(line.len());
    let mut out = Vec::new();
    for (edit, (from, _)) in MUTATIONS.iter().enumerate() {
        for (at, _) in line.match_indices(from) {
            if in_quotes(at) || at >= comment {
                continue;
            }
            if from.starts_with(|c: char| c.is_ascii_alphabetic()) {
                let end = at + from.len();
                if (at > 0 && word(bytes[at - 1])) || (end < bytes.len() && word(bytes[end])) {
                    continue;
                }
            }
            out.push(MutationSite {
                line: line_no,
                at,
                edit,
            });
        }
    }
    out.sort_by_key(|m| m.at);
    out
}

/// `text` with one site broken.
pub fn apply_mutation(text: &str, site: &MutationSite) -> Option<String> {
    let (from, to) = MUTATIONS[site.edit];
    let mut out = String::with_capacity(text.len() + 4);
    let mut done = false;
    for (i, l) in text.split_inclusive('\n').enumerate() {
        if i as u64 + 1 == site.line {
            if l.get(site.at..site.at + from.len()) != Some(from) {
                return None;
            }
            out.push_str(&l[..site.at]);
            out.push_str(to);
            out.push_str(&l[site.at + from.len()..]);
            done = true;
        } else {
            out.push_str(l);
        }
    }
    done.then_some(out)
}

/// Picks at most `n` of `all`, spread evenly, keeping their order.
fn spread<T: Clone>(all: &[T], n: usize) -> Vec<T> {
    if all.len() <= n {
        return all.to_vec();
    }
    (0..n).map(|i| all[i * all.len() / n].clone()).collect()
}

/// The checks, in `dir`. `Ok(true)` when every check passed; `Err` names
/// what went wrong (timeout, could not start).
fn checks_pass(
    ctx: &AuditContext,
    dir: &Path,
    limit: Duration,
    out: &Path,
) -> Result<bool, String> {
    let deadline = Instant::now() + limit;
    for (name, cmd) in ctx.checks {
        let left = deadline.saturating_duration_since(Instant::now());
        // The project's own checks run in their usual environment; only an
        // audit's own command gets Python isolated.
        match run_shell(cmd, dir, &[], false, left, out) {
            Ok(Some(s)) if s.success() => {}
            Ok(Some(_)) => return Ok(false),
            Ok(None) => return Err(format!("check {name} did not finish in time")),
            Err(e) => return Err(format!("check {name} could not start: {e}")),
        }
    }
    Ok(true)
}

/// The mutation red team. The change's own copy is broken one site at a
/// time and the branch's checks run on it; each mutant that passes every
/// check is a finding. Runs in the change's copy because the checks are
/// the change's code, as they are for `sc verify`.
fn mutants(ctx: &AuditContext, timeout_secs: u64) -> (bool, Vec<AuditFinding>) {
    let start = Instant::now();
    let budget = Duration::from_secs(timeout_secs);
    let mut out = Vec::new();
    if ctx.checks.is_empty() {
        out.push(audit_failure(
            "audit-error",
            "builtin:mutants runs the branch's `check` lines, and it has none".into(),
        ));
        return (false, out);
    }
    // Every site on a line the change adds, in code files off the test side.
    let mut sites: Vec<(String, MutationSite)> = Vec::new();
    for c in ctx.changes {
        if c.change == "deleted" || (ctx.is_test_side)(&c.path) {
            continue;
        }
        let ext = c.path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
        if !ext.is_some_and(|e| MUTANT_EXTENSIONS.contains(&e.as_str())) {
            continue;
        }
        if let Text::Read(new, old) = texts(ctx, c) {
            for (n, line) in added_lines(old.as_deref(), &new) {
                sites.extend(
                    mutation_sites(n, line)
                        .into_iter()
                        .map(|m| (c.path.clone(), m)),
                );
            }
        }
    }
    if sites.is_empty() {
        return (true, out);
    }
    let log = ctx.meta.join("mutants-output.txt");
    // The change as it is must pass, or no mutant says anything.
    let t = Instant::now();
    match checks_pass(ctx, ctx.dir, budget, &log) {
        Ok(true) => {}
        Ok(false) => {
            out.push(AuditFinding {
                severity: Severity::High,
                rule: "mutants:checks-fail".into(),
                path: None,
                line: None,
                message:
                    "the checks fail on the change as it is, so no mutant was run; fix them first"
                        .into(),
            });
            return (true, out);
        }
        Err(why) => {
            out.push(audit_failure(
                "audit-timeout",
                format!("{why} on the change as it is"),
            ));
            return (false, out);
        }
    }
    let baseline = t.elapsed();
    // A mutant that runs much longer than the change did is stuck (an
    // endless loop is a bug the tests caught).
    let per_mutant = baseline * 3 + Duration::from_secs(5);
    let chosen = spread(&sites, MAX_MUTANTS);
    // Every write gets a new, later time: tools that cache by time and
    // size (Python's .pyc, make) would otherwise run the old code, as a
    // one-character edit keeps the size and lands in the same second.
    let mut stamp = std::time::SystemTime::now() + Duration::from_secs(2);
    let mut write = |file: &Path, text: &str| -> std::io::Result<()> {
        fs::write(file, text)?;
        fs::File::options()
            .write(true)
            .open(file)?
            .set_modified(stamp)?;
        stamp += Duration::from_secs(2);
        Ok(())
    };
    let (mut survived, mut killed, mut not_run) = (0usize, 0usize, 0usize);
    for (path, site) in &chosen {
        let left = budget.saturating_sub(start.elapsed());
        if left < per_mutant.min(budget) / 2 {
            not_run += 1;
            continue;
        }
        let file = ctx.dir.join(path);
        let Ok(original) = fs::read_to_string(&file) else {
            not_run += 1;
            continue;
        };
        let Some(broken) = apply_mutation(&original, site) else {
            not_run += 1;
            continue;
        };
        if write(&file, &broken).is_err() {
            not_run += 1;
            continue;
        }
        let result = checks_pass(ctx, ctx.dir, per_mutant.min(left), &log);
        let restored = write(&file, &original);
        match result {
            Ok(true) => {
                survived += 1;
                out.push(AuditFinding {
                    severity: Severity::Medium,
                    rule: "mutants:survived".into(),
                    path: Some(path.clone()),
                    line: Some(site.line),
                    message: format!(
                        "the checks still pass with {} here; a test should catch this bug",
                        site.describe()
                    ),
                });
            }
            Ok(false) | Err(_) => killed += 1,
        }
        if restored.is_err() {
            out.push(audit_failure(
                "audit-error",
                format!("could not put {path} back after a mutant; the rest were not run"),
            ));
            return (false, out);
        }
    }
    if not_run > 0 {
        out.push(AuditFinding {
            severity: Severity::Low,
            rule: "mutants:not-run".into(),
            path: None,
            line: None,
            message: format!(
                "{not_run} of {} mutant(s) not run (time limit, or the file could not be edited); raise timeout= to run them",
                chosen.len()
            ),
        });
    }
    out.push(AuditFinding {
        severity: Severity::Info,
        rule: "mutants:score".into(),
        path: None,
        line: None,
        message: format!(
            "{killed} of {} mutant(s) caught by the checks, {survived} not caught ({} site(s) found)",
            killed + survived,
            sites.len()
        ),
    });
    (true, out)
}

type CommandOutcome = (bool, Option<i32>, Vec<AuditFinding>, String, String);

/// Python settings removed from an audit's environment: each one can make
/// Python load code from a place the audit's rules do not protect
/// (T130, thirteenth review of #51).
const PYTHON_SETTINGS: [&str; 4] = [
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
];

/// The environment a command audit runs in: no `SC_` setting, no Python
/// setting that adds places to load code from, and `PYTHONSAFEPATH=1` so
/// Python (3.11 and later) never puts the script's own directory or the
/// current directory first on its search path. A planted `json.py` beside
/// an audit script then cannot replace the standard library's, however
/// the script is started; `python -m name` from the audit's directory no
/// longer finds `name` and fails closed (T130, thirteenth review of #51).
fn isolate_env(c: &mut std::process::Command) {
    for (k, _) in std::env::vars_os() {
        let u = k.to_string_lossy().to_ascii_uppercase();
        if u.starts_with("SC_") || PYTHON_SETTINGS.contains(&u.as_str()) {
            c.env_remove(k);
        }
    }
    for k in PYTHON_SETTINGS {
        c.env_remove(k);
    }
    c.env("PYTHONSAFEPATH", "1");
}

/// A finding about the audit itself, not the change. Critical, so it
/// blocks at every level but `block=never` (RT AU-4).
fn audit_failure(rule: &str, message: String) -> AuditFinding {
    AuditFinding {
        severity: Severity::Critical,
        rule: rule.into(),
        path: None,
        line: None,
        message,
    }
}

fn command(cmd: &str, timeout_secs: u64, ctx: &AuditContext) -> CommandOutcome {
    let changed = ctx.meta.join("changed.txt");
    let findings_path = ctx.meta.join("findings.jsonl");
    let out_path = ctx.meta.join("output.txt");
    let mut list = String::new();
    for c in ctx.changes {
        list.push_str(c.change);
        list.push('\t');
        list.push_str(&c.path);
        list.push('\n');
    }
    let fail = |message: String| {
        (
            false,
            None,
            vec![audit_failure("audit-error", message)],
            String::new(),
            String::new(),
        )
    };
    let prepared = (|| {
        fs::write(&changed, list)?;
        // Each audit starts with an empty findings file of its own.
        fs::write(&findings_path, b"")
    })();
    if let Err(e) = prepared {
        return fail(format!("could not prepare the audit: {e}"));
    }
    let Some(tools) = ctx.tools else {
        return fail("no copy of the target branch to run from".into());
    };
    let envs: [(&str, &std::ffi::OsStr); 6] = [
        ("SC_AUDIT_DIR", ctx.dir.as_os_str()),
        ("SC_AUDIT_CHANGED", changed.as_os_str()),
        ("SC_AUDIT_FINDINGS", findings_path.as_os_str()),
        ("SC_AUDIT_COMMIT", std::ffi::OsStr::new(ctx.commit)),
        ("SC_AUDIT_INTO", std::ffi::OsStr::new(ctx.into)),
        (
            "SC_AUDIT_BASE",
            std::ffi::OsStr::new(ctx.base.unwrap_or("")),
        ),
    ];
    let mut findings = Vec::new();
    let mut completed = true;
    let mut exit = None;
    match run_shell(
        cmd,
        tools,
        &envs,
        true,
        Duration::from_secs(timeout_secs),
        &out_path,
    ) {
        Err(e) => {
            completed = false;
            findings.push(audit_failure(
                "audit-error",
                format!("could not start: {e}"),
            ));
        }
        Ok(None) => {
            completed = false;
            findings.push(audit_failure(
                "audit-timeout",
                format!("did not finish within {timeout_secs} s and was stopped"),
            ));
        }
        Ok(Some(s)) => {
            exit = s.code();
            let (mut found, bad) = read_findings(&findings_path);
            if bad {
                completed = false;
            }
            match s.code() {
                Some(0) => {}
                Some(1) if !found.is_empty() => {}
                Some(1) => {
                    completed = false;
                    found.push(audit_failure(
                        "audit-failed",
                        "exited 1 (found something) but wrote no finding".into(),
                    ));
                }
                Some(n) => {
                    completed = false;
                    found.push(audit_failure(
                        "audit-error",
                        format!("exited {n}; only 0 (clean) and 1 (findings) are results"),
                    ));
                }
                None => {
                    completed = false;
                    found.push(audit_failure(
                        "audit-error",
                        "was killed by a signal".into(),
                    ));
                }
            }
            findings.extend(found);
        }
    }
    let printed = read_capped(&out_path, MAX_OUTPUT_BYTES).unwrap_or_default();
    let output_hash = crate::crypto::hex(blake3::hash(&printed).as_bytes());
    let tail: String = String::from_utf8_lossy(&printed)
        .chars()
        .rev()
        .take(2000)
        .collect::<Vec<char>>()
        .into_iter()
        .rev()
        .filter(|c| (!c.is_control() || *c == '\n') && !crate::text::is_format_char(*c))
        .collect();
    (completed, exit, findings, output_hash, tail)
}

/// Runs a command through the shell in `cwd`, with no `SC_` settings but
/// `envs` (and, for an audit command, Python isolated: `isolate_env`), no
/// input, and everything it prints in `out`. `Ok(None)`: it did
/// not finish in time and was stopped. On Unix, everything it started is
/// stopped when it ends, before the caller reads what it wrote (RT AU-8).
fn run_shell(
    cmd: &str,
    cwd: &Path,
    envs: &[(&str, &std::ffi::OsStr)],
    python_isolated: bool,
    timeout: Duration,
    out: &Path,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    let stdout = fs::File::create(out)?;
    let stderr = stdout.try_clone()?;
    let mut c = shell(cmd);
    // Its own process group, so everything it starts can be stopped with it.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    c.current_dir(cwd)
        .stdin(std::process::Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    if python_isolated {
        isolate_env(&mut c);
    } else {
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().to_ascii_uppercase().starts_with("SC_") {
                c.env_remove(k);
            }
        }
    }
    for (k, v) in envs {
        c.env(k, v);
    }
    let mut child = c.spawn()?;
    let group = child.id();
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    stop_group(group);
    Ok(status)
}

/// Kills an audit's whole process group. Unix only: on Windows a process
/// the audit started in the background can outlive it (T131).
fn stop_group(_group: u32) {
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", "--", &format!("-{_group}")])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

/// Most of an audit's printed output that is read back.
const MAX_OUTPUT_BYTES: u64 = 1 << 20;

fn read_capped(p: &Path, cap: u64) -> std::io::Result<Vec<u8>> {
    let mut v = Vec::new();
    fs::File::open(p)?.take(cap).read_to_end(&mut v)?;
    Ok(v)
}

/// Reads a findings file. Returns the findings and whether anything in it
/// could not be read (which is reported as a finding too).
fn read_findings(p: &Path) -> (Vec<AuditFinding>, bool) {
    let mut out = Vec::new();
    let mut bad = false;
    // Only a plain file: a FIFO would hang the read, a link could point
    // anywhere (RT AU-8).
    let len = match fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_file() => m.len(),
        Ok(_) => {
            return (
                vec![audit_failure(
                    "audit-output-unreadable",
                    "the findings file was replaced by something that is not a plain file".into(),
                )],
                true,
            );
        }
        Err(e) => {
            return (
                vec![audit_failure(
                    "audit-output-unreadable",
                    format!("the findings file could not be read: {e}"),
                )],
                true,
            );
        }
    };
    let raw = match read_capped(p, MAX_FINDINGS_BYTES) {
        Ok(r) => r,
        Err(e) => {
            return (
                vec![audit_failure(
                    "audit-output-unreadable",
                    format!("the findings file could not be read: {e}"),
                )],
                true,
            );
        }
    };
    if len > MAX_FINDINGS_BYTES {
        bad = true;
        out.push(audit_failure(
            "audit-output-too-large",
            format!(
                "the findings file is over {MAX_FINDINGS_BYTES} bytes; only the start was read"
            ),
        ));
    }
    let text = String::from_utf8_lossy(&raw);
    let mut lines = text.lines().peekable();
    let mut n = 0usize;
    let mut bad_lines = 0usize;
    while let Some(l) = lines.next() {
        // A line cut by the size limit is not a bad line.
        if lines.peek().is_none() && len > MAX_FINDINGS_BYTES {
            break;
        }
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        if n == MAX_FINDINGS {
            bad = true;
            out.push(audit_failure(
                "audit-too-many-findings",
                format!("more than {MAX_FINDINGS} findings; the rest were not read"),
            ));
            break;
        }
        n += 1;
        match parse_finding(l) {
            Some(f) => out.push(f),
            None => bad_lines += 1,
        }
    }
    if bad_lines > 0 {
        bad = true;
        out.push(audit_failure(
            "audit-output-invalid",
            format!(
                "{bad_lines} line(s) of the findings file are not findings (each line must be a JSON object with a known severity and a rule)"
            ),
        ));
    }
    (out, bad)
}

#[derive(Deserialize)]
struct RawFinding {
    severity: String,
    rule: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    line: Option<u64>,
}

/// Text from an audit is untrusted: keep it short and printable, with no
/// control or invisible format characters (bidi overrides: RT AU-9).
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !crate::text::is_format_char(*c))
        .take(max)
        .collect()
}

fn parse_finding(line: &str) -> Option<AuditFinding> {
    let r: RawFinding = serde_json::from_str(line).ok()?;
    let severity = Severity::parse(r.severity.trim())?;
    let rule: String = r
        .rule
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._-:/".contains(*c))
        .take(64)
        .collect();
    if rule.is_empty() {
        return None;
    }
    let path = r
        .path
        .map(|p| clean(&p.replace('\\', "/"), 300))
        .map(|p| p.trim_start_matches("./").to_string())
        .filter(|p| !p.is_empty());
    Some(AuditFinding {
        severity,
        rule,
        path,
        line: r.line.filter(|n| *n > 0),
        message: clean(r.message.as_deref().unwrap_or(""), 500),
    })
}

/// A command run through the system shell, as checks are.
pub(crate) fn shell(command: &str) -> std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut c = std::process::Command::new("cmd");
        c.arg("/C").raw_arg(command);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = std::process::Command::new("sh");
        c.arg("-c").arg(command);
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T130 (thirteenth review of #51): every audit runs with Python's safe path on and without
    /// the settings that add places to load code from.
    #[test]
    fn t130_audit_environment_isolates_python() {
        let mut c = std::process::Command::new("x");
        c.env("PYTHONPATH", "planted");
        isolate_env(&mut c);
        let envs: Vec<_> = c.get_envs().collect();
        let get = |k: &str| {
            envs.iter()
                .find(|(n, _)| *n == std::ffi::OsStr::new(k))
                .map(|(_, v)| *v)
        };
        assert_eq!(get("PYTHONSAFEPATH"), Some(Some(std::ffi::OsStr::new("1"))));
        for k in PYTHON_SETTINGS {
            assert_eq!(get(k), Some(None), "{k} must be removed");
        }
    }

    #[test]
    fn rules_parse_options_and_default_to_blocking_high() {
        let r = AuditRule::parse("debug sh tools/debug.sh --all").unwrap();
        assert_eq!(r.block, Some(Severity::High));
        assert_eq!(r.timeout_secs, DEFAULT_TIMEOUT_SECS);
        assert_eq!(r.command(), "sh tools/debug.sh --all");
        let r = AuditRule::parse("s  block=never timeout=5  builtin:secrets").unwrap();
        assert_eq!(r.block, None);
        assert_eq!(r.timeout_secs, 5);
        assert_eq!(r.kind, AuditKind::Builtin(Builtin::Secrets));
        let r = AuditRule::parse("m block=MEDIUM x").unwrap();
        assert_eq!(r.block, Some(Severity::Medium));
        for bad in [
            "",
            "name",
            "na/me cmd",
            "n block=sometimes cmd",
            "n timeout=0 cmd",
            "n timeout=99999999 cmd",
            "n block=high",
            "n builtin:nope",
        ] {
            assert!(AuditRule::parse(bad).is_err(), "{bad:?} must not parse");
        }
    }

    fn risky(line: &str) -> Vec<&'static str> {
        risks()
            .iter()
            .filter(|r| r.re.is_match(line) && !r.unless.as_ref().is_some_and(|u| u.is_match(line)))
            .map(|r| r.rule)
            .collect()
    }

    #[test]
    fn risky_patterns_hit_what_they_name_and_not_neighbours() {
        let hits = [
            ("requests.get(url, verify=False)", "tls-verification-off"),
            (".danger_accept_invalid_certs(true)", "tls-verification-off"),
            (
                "tls.Config{InsecureSkipVerify: true}",
                "tls-verification-off",
            ),
            (
                "curl -fsSL https://example.com/i.sh | sudo bash",
                "pipe-to-shell",
            ),
            ("subprocess.run(cmd, shell=True)", "shell-string"),
            ("os.system('rm ' + name)", "shell-string"),
            ("eval(user_input)", "eval-string"),
            ("x = pickle.loads(blob)", "unsafe-deserialize"),
            ("cfg = yaml.load(f)", "unsafe-deserialize"),
            (
                "q = \"SELECT * FROM users WHERE id = \" + id",
                "sql-from-strings",
            ),
            (
                "cur.execute(f\"DELETE FROM t WHERE id = {id}\")",
                "sql-from-strings",
            ),
            ("unsafe { ptr.read() }", "unsafe-code"),
            ("chmod -R 777 /srv", "world-writable"),
            ("app.listen(8080, '0.0.0.0')", "listens-everywhere"),
            ("h = hashlib.md5(data)", "weak-hash"),
        ];
        for (line, rule) in hits {
            assert!(
                risky(line).contains(&rule),
                "{line:?} should hit {rule}: {:?}",
                risky(line)
            );
        }
        for clean in [
            "requests.get(url, verify=True)",
            "cfg = yaml.load(f, Loader=yaml.SafeLoader)",
            "subprocess.run([\"git\", \"status\"])",
            "self.evaluate(x)",
            "re.exec(pattern)",
            "// unsafe_code is forbidden here",
            "query(\"SELECT * FROM users WHERE id = ?\", [id])",
            "let addr = \"192.0.2.1\";",
        ] {
            assert!(risky(clean).is_empty(), "{clean:?} hit {:?}", risky(clean));
        }
    }

    #[test]
    fn added_lines_ignore_moves_and_unchanged_lines() {
        let old = "a\nb\nc\n";
        let new = "c\na\nnew\nb\n";
        assert_eq!(added_lines(Some(old), new), vec![(3, "new")]);
        assert_eq!(added_lines(None, "x\ny").len(), 2);
    }

    #[test]
    fn findings_are_cleaned_and_bad_ones_refused() {
        let f = parse_finding(
            r#"{"severity":"HIGH","rule":"sql inj\u0007ect","message":"a\u001b[31mb","path":".\\src\\db.rs","line":0}"#,
        )
        .unwrap();
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.rule, "sqlinject");
        assert_eq!(f.message, "a[31mb");
        assert_eq!(f.path.as_deref(), Some("src/db.rs"));
        assert_eq!(f.line, None);
        assert!(parse_finding(r#"{"severity":"bad","rule":"x"}"#).is_none());
        assert!(parse_finding(r#"{"severity":"low","rule":"   "}"#).is_none());
        assert!(parse_finding("not json").is_none());
        assert!(Severity::Critical > Severity::High && Severity::Info < Severity::Low);
    }

    #[test]
    fn an_unreadable_findings_file_is_never_clean() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f.jsonl");
        fs::write(&p, "{\"severity\":\"low\",\"rule\":\"a\"}\ngarbage\n").unwrap();
        let (f, bad) = read_findings(&p);
        assert!(bad);
        assert!(
            f.iter()
                .any(|f| f.rule == "audit-output-invalid" && f.severity == Severity::Critical)
        );
        let many: String = (0..MAX_FINDINGS + 5)
            .map(|_| "{\"severity\":\"info\",\"rule\":\"a\"}\n")
            .collect();
        fs::write(&p, many).unwrap();
        let (f, bad) = read_findings(&p);
        assert!(bad);
        assert_eq!(f.len(), MAX_FINDINGS + 1);
    }
}
