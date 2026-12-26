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

use crate::boxed::{Boxed, Cell};
use crate::repo::{Scratch, reopen};
use crate::{integrity, scan, started};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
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

    /// The same name running the same thing, whatever blocks.
    pub(crate) fn is_same_audit(&self, other: &AuditRule) -> bool {
        self.name == other.name && self.kind == other.kind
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
pub(crate) struct AuditContext<'a> {
    /// Clean copy of the commit.
    pub dir: &'a Path,
    /// Clean copy of the target branch, where a command audit runs (`None`
    /// for a built-in, which needs none).
    pub tools: Option<&'a Scratch>,
    /// A private directory outside the copy, for the change list and findings.
    pub meta: &'a Scratch,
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
    /// Makes a new copy for a red team that runs the checks: the change
    /// with the target branch's held-out tests.
    pub fresh_copy: &'a dyn Fn() -> std::io::Result<Scratch>,
    /// Set to end whatever runs. The result then means nothing.
    pub stop: &'a AtomicBool,
    /// Told why a command could not be started when nothing that the change
    /// brings can be the cause. The result then means nothing either.
    pub not_started: &'a dyn Fn(String, std::io::Error),
}

/// Runs one audit.
pub(crate) fn run(rule: &AuditRule, ctx: &AuditContext) -> AuditRun {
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
        let scan = crate::policy::open_plain(&ctx.dir.join(&c.path))
            .and_then(|f| scan::scan_reader(f, scan::cores()));
        let Ok(r) = scan else {
            out.push(AuditFinding {
                severity: Severity::High,
                rule: "secret:unreadable".into(),
                path: Some(c.path.clone()),
                line: None,
                message: "this public file could not be read, so it was not scanned".into(),
            });
            continue;
        };
        let grade = |s| match s {
            scan::Severity::Block => Severity::High,
            scan::Severity::Warn => Severity::Medium,
        };
        for f in r.findings {
            out.push(AuditFinding {
                severity: grade(f.severity),
                rule: format!("secret:{}", f.kind),
                path: Some(c.path.clone()),
                line: Some(f.line as u64),
                message: format!(
                    "looks like a {} in a public file; remove it, rotate it, and keep it with `sc vault put`",
                    f.kind
                ),
            });
        }
        for (s, more) in [
            (scan::Severity::Block, r.more.block),
            (scan::Severity::Warn, r.more.warn),
        ] {
            if more > 0 {
                out.push(AuditFinding {
                    severity: grade(s),
                    rule: "secret:more".into(),
                    path: Some(c.path.clone()),
                    line: None,
                    message: format!(
                        "{more} more like this in this file are not listed one by one"
                    ),
                });
            }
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
    TooLarge(u64),
    /// Could not be read.
    Unreadable,
}

fn texts(ctx: &AuditContext, c: &ChangedPath) -> Text {
    // Its size first: a file too large to judge is not read at all.
    let file = ctx.dir.join(&c.path);
    let size = fs::metadata(&file).map_or(0, |m| m.len());
    if size > scan::MAX_SCAN as u64 {
        return Text::TooLarge(size);
    }
    let Ok(data) = fs::read(&file) else {
        return Text::Unreadable;
    };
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

/// Code in a language the red team has no parser for. A changed file of
/// one of these types is listed in a `low` `mutants:unsupported` finding.
/// The types it edits are the ones `grammar` reads, so the two lists
/// cannot drift apart (review of #72: `.mts`, `.cts` and `.pyw` were
/// parsed but never picked). Any other changed file is named in an `info`
/// `mutants:not-code` finding, so nothing is passed over in silence.
const UNPARSED_CODE_EXTENSIONS: &[&str] = &[
    "go", "kt", "kts", "cc", "cpp", "cxx", "c++", "hh", "hpp", "hxx", "h++", "ino", "cs", "csx",
    "fs", "fsx", "vb", "rb", "rake", "php", "phtml", "swift", "m", "mm", "scala", "sc", "groovy",
    "gradle", "clj", "cljs", "cljc", "lua", "dart", "pyi", "pyx", "zig", "nim", "cr", "d", "v",
    "ex", "exs", "erl", "hrl", "hs", "lhs", "ml", "mli", "elm", "r", "jl", "pl", "pm", "sh",
    "bash", "zsh", "fish", "ps1", "psm1", "bat", "cmd", "vue", "svelte", "astro", "sol", "f",
    "f90", "f95", "for", "pas", "ada", "adb", "ads", "cob", "cbl", "asm", "s", "wat", "gd", "hx",
    "rkt", "scm", "lisp", "el", "tcl", "awk", "sql", "cu", "cuh", "metal", "glsl", "hlsl", "wgsl",
    "shader", "odin", "mojo", "gleam", "purs", "re", "res", "coffee", "ls",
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
/// `true`/`false` that are part of a longer word are left alone. Quotes
/// are read left to right with `\` escapes; a `'` counts only as a char
/// literal (`'x'`, `'\n'`) or when the line closes it later, so an
/// apostrophe or a Rust lifetime does not hide the rest (RT MU-4).
/// This reads one line alone; the red team itself reads the whole file
/// with its language's parser ([`parsed_sites`]).
pub fn mutation_sites(line_no: u64, line: &str) -> Vec<MutationSite> {
    let (mut code, comment) = code_mask(line);
    code[comment..].iter_mut().for_each(|c| *c = false);
    sites_where(line_no, line, &code)
}

/// The sites on `line` whose bytes are all code by `code`.
fn sites_where(line_no: u64, line: &str, code: &[bool]) -> Vec<MutationSite> {
    let t = line.trim_start();
    let comment_line = ["//", "#", "/*"].iter().any(|c| t.starts_with(c))
        // ` * text` continues a block comment; `*count` is code.
        || t == "*"
        || t.starts_with("* ")
        || t.starts_with("*/")
        // `-- text` is a Lua comment; `--left` is code.
        || t == "--"
        || t.starts_with("-- ");
    if comment_line {
        return Vec::new();
    }
    let bytes = line.as_bytes();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut out = Vec::new();
    for (edit, (from, _)) in MUTATIONS.iter().enumerate() {
        for (at, _) in line.match_indices(from) {
            let end = at + from.len();
            if !code.get(at..end).is_some_and(|c| c.iter().all(|&c| c)) {
                continue;
            }
            if from.starts_with(|c: char| c.is_ascii_alphabetic())
                && ((at > 0 && word(bytes[at - 1])) || (end < bytes.len() && word(bytes[end])))
            {
                continue;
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

/// The parser for a code file type, when the red team has one. Files in
/// any other language are not edited, and a finding lists them: hand-made
/// rules for comments and strings never got every language right
/// (reviews of #72), so only a real parser decides what is code.
fn grammar(ext: &str) -> Option<tree_sitter::Language> {
    Some(match ext {
        "rs" => tree_sitter_rust::LANGUAGE.into(),
        "py" | "pyw" => tree_sitter_python::LANGUAGE.into(),
        "c" | "h" => tree_sitter_c::LANGUAGE.into(),
        "java" => tree_sitter_java::LANGUAGE.into(),
        "js" | "mjs" | "cjs" | "jsx" => tree_sitter_javascript::LANGUAGE.into(),
        "ts" | "mts" | "cts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        "tsx" => tree_sitter_typescript::LANGUAGE_TSX.into(),
        _ => return None,
    })
}

/// Whether the red team can read files with this extension.
pub fn mutants_can_read(ext: &str) -> bool {
    grammar(ext).is_some()
}

/// Parse-tree parents whose operator child is a real binary operator in
/// the languages above, not part of a type, a tag or anything else.
const OPERATOR_PARENTS: &[&str] = &[
    "binary_expression",
    "binary_operator",
    "comparison_operator",
    "boolean_operator",
];

/// Whether `node` sits inside a type: TypeScript literal and conditional
/// types, type arguments and annotations, Rust const generics.
fn in_a_type(node: tree_sitter::Node) -> bool {
    let mut n = node.parent();
    while let Some(p) = n {
        if p.kind().contains("type") {
            return true;
        }
        n = p.parent();
    }
    false
}

/// What a parser found in a file.
#[derive(Debug)]
pub enum ParsedSites {
    /// No parser for this language.
    Unsupported,
    /// The parser found an error, so nothing in the file is edited.
    Unparsed,
    /// The places to break, by 1-based line.
    Sites(HashMap<u64, Vec<MutationSite>>),
}

/// Every place to break in `text`, read with its language's parser: an
/// edit is made only on an operator or `true`/`false` token that the
/// parser itself reports, so nothing inside a comment, a string, a
/// template, a heredoc, JSX text or a type is ever touched, and code is
/// found wherever it sits on its line.
pub fn parsed_sites(text: &str, ext: &str) -> ParsedSites {
    let Some(language) = grammar(ext) else {
        return ParsedSites::Unsupported;
    };
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(&language).is_err() {
        return ParsedSites::Unsupported;
    }
    let Some(tree) = parser.parse(text, None) else {
        return ParsedSites::Unparsed;
    };
    if tree.root_node().has_error() {
        // A `.h` file may be C++, which has no parser here: list it as
        // unsupported, as a `.cpp` file is, rather than as broken C.
        return if ext == "h" {
            ParsedSites::Unsupported
        } else {
            ParsedSites::Unparsed
        };
    }
    let starts: Vec<usize> = std::iter::once(0)
        .chain(text.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    let mut out: HashMap<u64, Vec<MutationSite>> = HashMap::new();
    let mut cursor = tree.walk();
    'walk: loop {
        let node = cursor.node();
        if node.child_count() == 0 && !node.is_extra() {
            let row = node.start_position().row;
            let line_start = starts.get(row).copied().unwrap_or(0);
            let line = text[line_start..].split('\n').next().unwrap_or("");
            let start = node.start_byte() - line_start;
            for (edit, (from, _)) in MUTATIONS.iter().enumerate() {
                let bare = from.trim();
                if node.kind() != bare || node.end_byte() - node.start_byte() != bare.len() {
                    continue;
                }
                let operator = from.starts_with(' ');
                if operator
                    && !node
                        .parent()
                        .is_some_and(|p| OPERATOR_PARENTS.contains(&p.kind()))
                {
                    continue;
                }
                // `true` inside a type (`type On = true`) is skipped: in
                // TypeScript the type is erased before the code runs, so no
                // test could catch the edit. The check is by node kind, so
                // some real code is skipped too (Rust const generics like
                // `g::<true>()`, `true as u8`); that only means fewer mutants.
                if !operator && in_a_type(node) {
                    continue;
                }
                let at = if operator {
                    start.checked_sub(1)
                } else {
                    Some(start)
                };
                if let Some(at) = at
                    && line.get(at..at + from.len()) == Some(*from)
                {
                    out.entry(row as u64 + 1).or_default().push(MutationSite {
                        line: row as u64 + 1,
                        at,
                        edit,
                    });
                }
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                continue 'walk;
            }
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    for sites in out.values_mut() {
        sites.sort_by_key(|m| m.at);
    }
    ParsedSites::Sites(out)
}

/// For each byte of `line`, whether it is code (not inside a string or
/// char literal), and where a trailing comment starts.
fn code_mask(line: &str) -> (Vec<bool>, usize) {
    let b = line.as_bytes();
    let mut code = vec![true; b.len()];
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let end = string_end(b, i, b'"').unwrap_or(b.len());
                code[i..end].iter_mut().for_each(|c| *c = false);
                i = end;
            }
            b'\'' => {
                // A char literal: `'x'`, `'\n'`, `'"'`.
                let char_end = if b.get(i + 1) == Some(&b'\\') {
                    (b.get(i + 3) == Some(&b'\'')).then_some(i + 4)
                } else {
                    let next = line[i + 1..].chars().next();
                    next.and_then(|c| {
                        let j = i + 1 + c.len_utf8();
                        (b.get(j) == Some(&b'\'')).then_some(j + 1)
                    })
                };
                match char_end.or_else(|| string_end(b, i, b'\'')) {
                    Some(end) => {
                        code[i..end].iter_mut().for_each(|c| *c = false);
                        i = end;
                    }
                    // An apostrophe or a lifetime: not a quote.
                    None => i += 1,
                }
            }
            b'/' if matches!(b.get(i + 1), Some(b'/') | Some(b'*')) => return (code, i),
            b'#' if i > 0 && matches!(b[i - 1], b' ' | b'\t') => return (code, i),
            _ => i += 1,
        }
    }
    (code, b.len())
}

/// The byte after the quote that closes the one at `start`, with `\`
/// escapes; `None` when the line does not close it.
fn string_end(b: &[u8], start: usize, q: u8) -> Option<usize> {
    let mut j = start + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            c if c == q => return Some(j + 1),
            _ => j += 1,
        }
    }
    None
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

/// Whether a path is test code for the mutation red team: under a test
/// directory, or named like a test. Narrower than
/// `integrity::is_test_path`, which also counts data directories
/// (`snapshots`) and any Java name ending in `it` (`Commit.java`), so
/// product code there is still broken (RT MU-5).
pub fn is_test_code(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    let (dirs, name) = parts.split_at(parts.len().saturating_sub(1));
    let name = name.first().copied().unwrap_or("");
    if dirs.iter().any(|d| {
        matches!(
            d.to_ascii_lowercase().as_str(),
            "test"
                | "tests"
                | "__tests__"
                | "spec"
                | "specs"
                | "e2e"
                | "testing"
                | "integration_tests"
        )
    }) {
        return true;
    }
    let stem = name.split('.').next().unwrap_or(name);
    let lower = name.to_ascii_lowercase();
    let lower_stem = stem.to_ascii_lowercase();
    lower_stem.starts_with("test_")
        || lower_stem.ends_with("_test")
        || lower_stem.ends_with("_spec")
        || lower_stem == "conftest"
        || lower.contains(".test.")
        || lower.contains(".spec.")
        // Java, Kotlin, C#, Swift: `FooTest`, `FooTests`, `FooIT`, as written.
        || stem.ends_with("Test")
        || stem.ends_with("Tests")
        || stem.ends_with("IT")
}

/// Orders `n` positions so that any first `k` of them are spread over the
/// whole range (0, n/2, n/4, 3n/4, ...), not bunched at the start.
fn spread_order(n: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| {
        ((i as u64) << 32)
            .checked_div(n as u64)
            .unwrap_or(0)
            .reverse_bits()
    });
    order
}

/// Picks at most `max` sites: one per distinct line before a second on
/// any line, lines spread over each file, and files taken in turn, so a
/// file full of easy sites cannot take every pick (RT MU-3). Returns the
/// picks and, per file, (lines picked, lines with a site).
fn pick_sites(
    files: &[(String, Vec<Vec<MutationSite>>)],
    max: usize,
) -> (Vec<(String, MutationSite)>, Vec<FileCoverage>) {
    // Per file, a queue: each line's first site in spread order, then
    // each line's second site, and so on.
    let mut queues: Vec<std::collections::VecDeque<MutationSite>> = files
        .iter()
        .map(|(_, lines)| {
            let order = spread_order(lines.len());
            let deepest = lines.iter().map(Vec::len).max().unwrap_or(0);
            (0..deepest)
                .flat_map(|k| order.iter().filter_map(move |&i| lines[i].get(k).cloned()))
                .collect()
        })
        .collect();
    let mut picked = Vec::new();
    let mut lines_hit: Vec<HashSet<u64>> = vec![HashSet::new(); files.len()];
    while picked.len() < max && queues.iter().any(|q| !q.is_empty()) {
        for (f, q) in queues.iter_mut().enumerate() {
            if picked.len() >= max {
                break;
            }
            if let Some(site) = q.pop_front() {
                lines_hit[f].insert(site.line);
                picked.push((files[f].0.clone(), site));
            }
        }
    }
    let coverage = files
        .iter()
        .zip(&lines_hit)
        .map(|((p, lines), hit)| (p.clone(), hit.len(), lines.len()))
        .collect();
    (picked, coverage)
}

/// A file, the lines with a site that were tried, and all its lines with a site.
type FileCoverage = (String, usize, usize);

/// How one run of the checks ended.
enum ChecksOutcome {
    Passed,
    Failed,
    TimedOut(String),
    /// The checks could not be started: not a verdict on the code.
    NoStart(String),
}

/// The checks, in `copy`. Without a sandbox, `HOME` and the temp directory
/// are pointed into `home` so the change's tests keep their files out of the
/// user's (RT MU-9, partly); in one, nothing they write there stays.
fn checks_pass(
    ctx: &AuditContext,
    copy: &Scratch,
    home: &Path,
    limit: Duration,
    out: &Path,
) -> ChecksOutcome {
    let deadline = Instant::now() + limit;
    let h = home.as_os_str();
    let envs = [("HOME", h), ("TMPDIR", h), ("TMP", h), ("TEMP", h)];
    let envs = if copy.cell.is_some() { &[] } else { &envs[..] };
    for (name, cmd) in ctx.checks {
        let left = deadline.saturating_duration_since(Instant::now());
        // The check before may have shut it.
        reopen(&copy.at);
        // The project's own checks run in their usual environment; only an
        // audit's own command gets Python isolated.
        let run = run_shell(cmd, copy, envs, false, left, ctx.stop, u64::MAX, out);
        match run.map(|e| e.status) {
            Ok(Some(s)) if s.success() => {}
            Ok(Some(_)) => return ChecksOutcome::Failed,
            Ok(None) => {
                return ChecksOutcome::TimedOut(format!("check {name} did not finish in time"));
            }
            Err(e) => {
                let why = format!("check {name} could not start: {e}");
                // Unless the one before it removed the folder.
                if copy.at.is_dir() {
                    (ctx.not_started)(format!("the check {name}"), e);
                }
                return ChecksOutcome::NoStart(why);
            }
        }
    }
    ChecksOutcome::Passed
}

/// The mutation red team. Each run (the change as it is, then each
/// mutant) gets a new copy of the change with the target branch's
/// held-out tests, so nothing one run leaves behind decides the next
/// (RT MU-1). One site is broken per mutant and the branch's checks run
/// on it; each mutant that passes every check is a finding. The checks
/// are the change's tests, so this runs the change's code (as `sc verify`
/// does).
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
    // Every site on a line the change adds, in code files off the test
    // side, grouped by file and by line; a line written twice counts once.
    let mut files: Vec<(String, Vec<Vec<MutationSite>>)> = Vec::new();
    let mut skipped_as_tests = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();
    let mut not_code: Vec<String> = Vec::new();
    let mut code_lines = 0usize;
    for c in ctx.changes {
        if c.change == "deleted" {
            continue;
        }
        let name = c.path.rsplit('/').next().unwrap_or(&c.path);
        let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
        let code = ext
            .as_deref()
            .is_some_and(|e| mutants_can_read(e) || UNPARSED_CODE_EXTENSIONS.contains(&e));
        if (ctx.is_test_side)(&c.path) {
            if code {
                skipped_as_tests.push(c.path.clone());
            }
            continue;
        }
        if !code {
            not_code.push(c.path.clone());
            continue;
        }
        let (new, old) = match texts(ctx, c) {
            Text::Read(new, old) => (new, old),
            Text::TooLarge(n) => {
                out.push(not_checked(
                    Severity::Medium,
                    &c.path,
                    format!("{n} bytes, over the size an audit reads; no mutant was made"),
                ));
                continue;
            }
            Text::Unreadable => {
                out.push(not_checked(
                    Severity::High,
                    &c.path,
                    "could not be read; no mutant was made".into(),
                ));
                continue;
            }
        };
        let mut by_line = match parsed_sites(&new, &ext.unwrap_or_default()) {
            ParsedSites::Sites(s) => s,
            ParsedSites::Unsupported => {
                unsupported.push(c.path.clone());
                continue;
            }
            ParsedSites::Unparsed => {
                out.push(not_checked(
                    Severity::Medium,
                    &c.path,
                    "its language's parser found an error in it; no mutant was made".into(),
                ));
                continue;
            }
        };
        let mut seen = HashSet::new();
        let mut lines = Vec::new();
        for (n, line) in added_lines(old.as_deref(), &new) {
            code_lines += 1;
            if !seen.insert(line.trim().to_string()) {
                continue;
            }
            let s = by_line.remove(&n).unwrap_or_default();
            if !s.is_empty() {
                lines.push(s);
            }
        }
        if !lines.is_empty() {
            files.push((c.path.clone(), lines));
        }
    }
    if !skipped_as_tests.is_empty() {
        let n = skipped_as_tests.len();
        skipped_as_tests.truncate(10);
        out.push(AuditFinding {
            severity: Severity::Info,
            rule: "mutants:skipped".into(),
            path: None,
            line: None,
            message: format!(
                "{n} changed code file(s) count as tests or check files and were not broken: {}{}",
                skipped_as_tests.join(", "),
                if n > 10 { ", ..." } else { "" }
            ),
        });
    }
    if !unsupported.is_empty() {
        let n = unsupported.len();
        unsupported.truncate(10);
        out.push(AuditFinding {
            severity: Severity::Low,
            rule: "mutants:unsupported".into(),
            path: None,
            line: None,
            message: format!(
                "{n} changed code file(s) are in a language the red team has no parser for and were not broken: {}{}",
                unsupported.join(", "),
                if n > 10 { ", ..." } else { "" }
            ),
        });
    }
    if !not_code.is_empty() {
        let n = not_code.len();
        not_code.truncate(10);
        out.push(AuditFinding {
            severity: Severity::Info,
            rule: "mutants:not-code".into(),
            path: None,
            line: None,
            message: format!(
                "{n} changed file(s) are not a code type the red team knows and were not broken: {}{}",
                not_code.join(", "),
                if n > 10 { ", ..." } else { "" }
            ),
        });
    }
    let site_count: usize = files.iter().flat_map(|(_, l)| l).map(Vec::len).sum();
    if files.is_empty() {
        if code_lines > 0 {
            out.push(score(format!(
                "no place to break in {code_lines} added code line(s); nothing was run"
            )));
        }
        return (true, out);
    }
    let log = ctx.meta.beside("mutants-output.txt");
    let home = ctx.meta.beside("home");
    // A new copy for every run, removed after it.
    let run_in_copy =
        |broken: Option<(&str, &MutationSite)>, limit: Duration| -> Result<ChecksOutcome, String> {
            let copy = (ctx.fresh_copy)().map_err(|e| format!("could not make a copy: {e}"))?;
            let _ = fs::remove_dir_all(&home);
            fs::create_dir_all(&home).map_err(|e| format!("could not make a home: {e}"))?;
            if let Some((path, site)) = broken {
                let file = copy.at.join(path);
                let original =
                    fs::read_to_string(&file).map_err(|e| format!("could not read {path}: {e}"))?;
                let text = apply_mutation(&original, site)
                    .ok_or_else(|| format!("{path} no longer has the site"))?;
                fs::write(&file, text).map_err(|e| format!("could not write {path}: {e}"))?;
            }
            Ok(checks_pass(ctx, &copy, &home, limit, &log))
        };
    // The change as it is must pass, or no mutant says anything.
    let t = Instant::now();
    match run_in_copy(None, budget) {
        Ok(ChecksOutcome::Passed) => {}
        Ok(ChecksOutcome::Failed) => {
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
        Ok(ChecksOutcome::TimedOut(why)) => {
            out.push(audit_failure(
                "audit-timeout",
                format!("{why} on the change as it is"),
            ));
            return (false, out);
        }
        Ok(ChecksOutcome::NoStart(why)) | Err(why) => {
            out.push(audit_failure(
                "audit-error",
                format!("{why} on the change as it is"),
            ));
            return (false, out);
        }
    }
    let baseline = t.elapsed();
    // A mutant that runs much longer than the change did is stuck (an
    // endless loop is a bug the tests caught).
    let per_mutant = baseline * 3 + Duration::from_secs(5);
    let (chosen, coverage) = pick_sites(&files, MAX_MUTANTS);
    let (mut survived, mut killed, mut out_of_time) = (0usize, 0usize, 0usize);
    let mut broken_runs = Vec::new();
    for (path, site) in &chosen {
        let left = budget.saturating_sub(start.elapsed());
        if ctx.stop.load(Relaxed) || left < per_mutant.min(budget) / 2 {
            out_of_time += 1;
            continue;
        }
        let limit = per_mutant.min(left);
        match run_in_copy(Some((path, site)), limit) {
            Ok(ChecksOutcome::Passed) => {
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
            // Cut short by the audit's own time left, not its own limit:
            // nothing was learnt, so it is not run, never caught (review
            // of #72).
            Ok(ChecksOutcome::TimedOut(_)) if limit < per_mutant => out_of_time += 1,
            Ok(ChecksOutcome::Failed) | Ok(ChecksOutcome::TimedOut(_)) => killed += 1,
            Ok(ChecksOutcome::NoStart(why)) | Err(why) => broken_runs.push(why),
        }
    }
    if let Some(why) = broken_runs.first() {
        out.push(AuditFinding {
            severity: Severity::High,
            rule: "mutants:not-run".into(),
            path: None,
            line: None,
            message: format!(
                "{} mutant(s) could not be run, so they say nothing: {why}",
                broken_runs.len()
            ),
        });
    }
    if killed + survived == 0 {
        // Nothing was tried: no claim about the tests can be made (RT MU-7).
        out.push(audit_failure(
            if out_of_time > 0 { "audit-timeout" } else { "audit-error" },
            format!(
                "none of {} mutant(s) could be run ({out_of_time} out of time, {} could not run); raise timeout=",
                chosen.len(),
                broken_runs.len()
            ),
        ));
        return (false, out);
    }
    if out_of_time > 0 {
        out.push(AuditFinding {
            severity: Severity::Medium,
            rule: "mutants:not-run".into(),
            path: None,
            line: None,
            message: format!(
                "{out_of_time} of {} mutant(s) not run in the time limit; raise timeout= to run them",
                chosen.len()
            ),
        });
    }
    for (path, hit, lines) in &coverage {
        if hit < lines {
            out.push(AuditFinding {
                severity: Severity::Low,
                rule: "mutants:not-sampled".into(),
                path: Some(path.clone()),
                line: None,
                message: format!(
                    "{hit} of {lines} added line(s) with a place to break were tried (at most {MAX_MUTANTS} mutants per audit)"
                ),
            });
        }
    }
    out.push(score(format!(
        "{killed} of {} mutant(s) caught by the checks, {survived} not caught ({site_count} site(s) on {} line(s) found)",
        killed + survived,
        files.iter().map(|(_, l)| l.len()).sum::<usize>()
    )));
    (true, out)
}

fn score(message: String) -> AuditFinding {
    AuditFinding {
        severity: Severity::Info,
        rule: "mutants:score".into(),
        path: None,
        line: None,
        message,
    }
}

fn not_checked(severity: Severity, path: &str, message: String) -> AuditFinding {
    AuditFinding {
        severity,
        rule: "mutants:not-checked".into(),
        path: Some(path.to_string()),
        line: None,
        message,
    }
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

/// The environment a command audit runs in, on top of what every check gets
/// ([`started::shell`]: no `SC_` setting): no Python setting that adds places
/// to load code from, and `PYTHONSAFEPATH=1` so
/// Python (3.11 and later) never puts the script's own directory or the
/// current directory first on its search path. A planted `json.py` beside
/// an audit script then cannot replace the standard library's, however
/// the script is started; `python -m name` from the audit's directory no
/// longer finds `name` and fails closed (T130, thirteenth review of #51).
fn isolate_env(c: &mut std::process::Command) {
    for (k, _) in std::env::vars_os() {
        if is_python_setting(&k.to_string_lossy()) {
            c.env_remove(k);
        }
    }
    for k in PYTHON_SETTINGS {
        c.env_remove(k);
    }
    c.env(PYTHON_SAFE.0, PYTHON_SAFE.1);
}

const PYTHON_SAFE: (&str, &str) = ("PYTHONSAFEPATH", "1");

fn is_python_setting(name: &str) -> bool {
    PYTHON_SETTINGS.contains(&name.to_ascii_uppercase().as_str())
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
    let changed = ctx.meta.at.join("changed.txt");
    let findings_path = ctx.meta.at.join("findings.jsonl");
    let out_path = ctx.meta.beside("output.txt");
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
        ctx.stop,
        u64::MAX,
        &out_path,
    ) {
        Err(e) => {
            completed = false;
            findings.push(audit_failure(
                "audit-error",
                format!("could not start: {e}"),
            ));
            // (It runs in a copy of its own of the target branch.)
            (ctx.not_started)("the audit".into(), e);
        }
        Ok(Ended { status: None, .. }) => {
            completed = false;
            findings.push(audit_failure(
                "audit-timeout",
                format!("did not finish within {timeout_secs} s and was stopped"),
            ));
        }
        Ok(Ended {
            status: Some(s),
            missing,
        }) => {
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
                        format!(
                            "exited {n}; only 0 (clean) and 1 (findings) are results{}",
                            missing.iter().map(|m| format!(". {m}")).collect::<String>()
                        ),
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

/// One of the rules' checks, in its usual environment or in the sandbox that
/// `copy` has, for at most `timeout` or until `stop` is set. What it prints
/// goes to `out`.
pub(crate) fn run_check(
    cmd: &str,
    copy: &Scratch,
    timeout: Duration,
    stop: &AtomicBool,
    out: &Path,
) -> std::io::Result<Ended> {
    run_shell(cmd, copy, &[], false, timeout, stop, MOST_SAID, out)
}

/// Most that [`run_check`] lets a check print, so that one that never stops
/// does not fill the disk others need.
pub(crate) const MOST_SAID: u64 = 64 << 20;

/// How a command ended.
pub(crate) struct Ended {
    /// `None`: it did not finish in time, printed too much, or was told to
    /// stop, and it was stopped.
    pub status: Option<std::process::ExitStatus>,
    /// What it asked for in vain, when it failed in a sandbox.
    pub missing: Vec<String>,
}

/// Starts `cmd` in the sandbox `cell`: with the person's variables but for
/// credentials, and `envs`.
fn boxed(
    cell: &Cell,
    cmd: &str,
    envs: &[(&str, &std::ffi::OsStr)],
    python_isolated: bool,
) -> std::io::Result<Boxed> {
    let text = |s: &std::ffi::OsStr| {
        let none = || std::io::Error::other(format!("{s:?} is no plain text"));
        s.to_str().map(String::from).ok_or_else(none)
    };
    let mut env: Vec<(String, String)> = crate::env::inherited("most", std::env::vars_os())
        .0
        .into_iter()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    let mut own = vec![];
    if python_isolated {
        env.retain(|(k, _)| !is_python_setting(k));
        own.push((PYTHON_SAFE.0.into(), PYTHON_SAFE.1.into()));
    }
    for (k, v) in envs {
        own.push((k.to_string(), text(v)?));
    }
    cell.command(cmd, env, own)
}

/// Runs a command through the shell in `copy`, in its sandbox if it has one,
/// with no `SC_` settings but
/// `envs` (and, for an audit command, Python isolated: `isolate_env`), no
/// input, and everything it prints in `out`. It is stopped when it does not
/// finish in time, prints more than `most` bytes, or `stop` is set. On Unix, everything it started is
/// stopped when it ends, before the caller reads what it wrote (RT AU-8).
#[allow(clippy::too_many_arguments)]
fn run_shell(
    cmd: &str,
    copy: &Scratch,
    envs: &[(&str, &std::ffi::OsStr)],
    python_isolated: bool,
    timeout: Duration,
    stop: &AtomicBool,
    most: u64,
    out: &Path,
) -> std::io::Result<Ended> {
    let file = fs::File::create(out)?;
    let mut held = None;
    let mut c = if let Some(cell) = &copy.cell {
        let mut b = boxed(cell, cmd, envs, python_isolated)?;
        let c = std::mem::replace(&mut b.command, started::program(""));
        held = Some(b);
        c
    } else {
        let mut c = started::shell(cmd);
        c.current_dir(&copy.at);
        if python_isolated {
            isolate_env(&mut c);
        }
        c.envs(envs.iter().copied());
        c
    };
    // Its own process group, so everything it starts can be stopped with it.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    // With a limit it goes through a pipe that is closed at the end: what a
    // check left running and could not be ended then ends at its next line
    // instead of filling the disk.
    let kept = match most {
        u64::MAX => {
            c.stdout(file.try_clone()?).stderr(file);
            None
        }
        _ => {
            let (from, to) = std::io::pipe()?;
            c.stdout(to.try_clone()?).stderr(to);
            Some(Kept::new(from, file, most))
        }
    };
    let child = c.spawn();
    // Its ends of the pipe.
    drop(c);
    let mut child = child?;
    #[cfg(windows)]
    let all = crate::running::hold_with(&child, false);
    if let Some(b) = &mut held
        && let Err(e) = b.go(&mut child)
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    let group = child.id();
    // A limit too long to represent is none.
    let deadline = Instant::now().checked_add(timeout);
    let too_much = || kept.as_ref().is_some_and(Kept::is_full);
    let out_of_time =
        || deadline.is_some_and(|d| Instant::now() >= d) || stop.load(Relaxed) || too_much();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if out_of_time() => {
                stop_tree(group);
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
    // Closing it ends all that is left.
    #[cfg(windows)]
    drop(all);
    if let Some(b) = &mut held {
        b.end();
    }
    let over = kept.map_or(Ok(false), Kept::end)?;
    let status = status.filter(|_| !over);
    let missing = match held {
        Some(mut b) => {
            let well = status.is_some_and(|s| s.success());
            if let Some(why) = b.not_started(well) {
                return Err(std::io::Error::other(why));
            }
            if well {
                return Ok(Ended {
                    status,
                    missing: vec![],
                });
            }
            // Its end: that is where a command says why it failed.
            let said = read_end(out, 32 << 10)?;
            let said = b.missing(&String::from_utf8_lossy(&said));
            // Those words are for whoever started an agent.
            let said = said.iter();
            said.map(|m| m.replace("when the run is started", "when the lander is started"))
                .collect()
        }
        None => vec![],
    };
    Ok(Ended { status, missing })
}

fn read_end(p: &Path, most: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Seek;
    let mut f = fs::File::open(p)?;
    let len = f.metadata()?.len();
    f.seek(std::io::SeekFrom::Start(len.saturating_sub(most)))?;
    let mut v = Vec::new();
    f.take(most).read_to_end(&mut v)?;
    Ok(v)
}

/// What a command prints, on its way from a pipe to a file.
struct Kept {
    /// Set to close the pipe at the next that comes.
    close: std::sync::Arc<AtomicBool>,
    /// More came than is kept, or it could not be written.
    full: std::sync::Arc<AtomicBool>,
    copy: std::thread::JoinHandle<std::io::Result<()>>,
}

impl Kept {
    fn new(mut from: std::io::PipeReader, mut to: fs::File, most: u64) -> Kept {
        let close = std::sync::Arc::new(AtomicBool::new(false));
        let full = std::sync::Arc::new(AtomicBool::new(false));
        let (closed, over) = (close.clone(), full.clone());
        let copy = std::thread::spawn(move || {
            let (mut buf, mut len) = (vec![0; 64 << 10], 0u64);
            loop {
                let n = match from.read(&mut buf) {
                    Ok(0) => return Ok(()),
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                if closed.load(Relaxed) {
                    return Ok(());
                }
                len += n as u64;
                let wrote = to.write_all(&buf[..n]);
                if wrote.is_err() || len > most {
                    over.store(true, Relaxed);
                    return wrote;
                }
            }
        });
        Kept { close, full, copy }
    }

    fn is_full(&self) -> bool {
        self.full.load(Relaxed)
    }

    /// The command ended: takes what is still in the pipe, but does not wait
    /// for ever for something it left running. Gives whether it was too much.
    fn end(self) -> std::io::Result<bool> {
        let until = Instant::now() + Duration::from_secs(1);
        while !self.copy.is_finished() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(2));
        }
        self.close.store(true, Relaxed);
        if self.copy.is_finished() {
            self.copy.join().expect("copying what it printed")?;
        }
        Ok(self.full.load(Relaxed))
    }
}

/// Ends a running command and what it started, while it can still be found
/// by its parent: Windows has no groups to ask afterwards.
fn stop_tree(_leader: u32) {
    #[cfg(windows)]
    {
        let _ = started::program("taskkill")
            .args(["/T", "/F", "/PID", &_leader.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

/// Kills an audit's whole process group. Unix only: Windows has a job object
/// for it (T131).
fn stop_group(_group: u32) {
    #[cfg(unix)]
    {
        let _ = started::program("kill")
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

#[cfg(test)]
mod tests {
    use super::*;

    /// How the checks end that an audit runs, and what is told of those that
    /// could not be started.
    #[cfg(unix)]
    fn end_of(checks: &[&str]) -> (ChecksOutcome, Vec<String>) {
        let d = tempfile::tempdir().unwrap();
        let (copy, meta) = (d.path().join("a"), d.path().join("b"));
        let (copy, meta) = (Scratch::new(copy), Scratch::new(meta));
        let checks: Vec<_> = checks
            .iter()
            .enumerate()
            .map(|(i, c)| (format!("c{i}"), c.to_string()))
            .collect();
        let told = std::cell::RefCell::new(vec![]);
        let ctx = AuditContext {
            dir: &copy.at,
            tools: None,
            meta: &meta,
            commit: "",
            into: "main",
            base: None,
            changes: &[],
            base_file: &|_| None,
            checks: &checks,
            is_test_side: &|_| false,
            fresh_copy: &|| Err(std::io::ErrorKind::Unsupported.into()),
            stop: &AtomicBool::new(false),
            not_started: &|what, _| told.borrow_mut().push(what),
        };
        let out = meta.beside("out");
        let end = checks_pass(&ctx, &copy, &meta.at, Duration::from_secs(60), &out);
        (end, told.into_inner())
    }

    /// #142: a check that cannot be started here, in an audit that runs the
    /// checks, is told of: it is no finding against the change.
    #[cfg(target_os = "linux")]
    #[test]
    fn i142_a_check_of_an_audit_that_cannot_start_is_told_of() {
        // More than Linux takes as one word.
        let long = format!(": {}", "x".repeat(200_000));
        let (end, told) = end_of(&["true", &long]);
        assert!(matches!(end, ChecksOutcome::NoStart(_)));
        assert_eq!(told, ["the check c1"]);
        let (end, told) = end_of(&["true", "false"]);
        assert!(matches!(end, ChecksOutcome::Failed) && told.is_empty());
    }

    /// Nor does a check that shuts its copy keep the next from starting: that
    /// would stop the line. (Root goes into any folder, so there this shows
    /// nothing.)
    #[cfg(unix)]
    #[test]
    fn rv146_a_check_of_an_audit_that_shuts_its_copy_does_not_stop_the_next() {
        let (end, told) = end_of(&["chmod 0 .", "true"]);
        assert!(matches!(end, ChecksOutcome::Passed), "{told:?}");
        assert!(told.is_empty());
    }

    /// Reviews of #72: only operators the parser reports are edited, so
    /// text in comments, strings, templates and types is never touched,
    /// and code is found wherever it sits on its line.
    #[test]
    fn parsed_sites_edit_only_real_operators() {
        let lines = |t: &str, e: &str| -> Vec<u64> {
            match parsed_sites(t, e) {
                ParsedSites::Sites(s) => {
                    let mut v: Vec<u64> = s.into_keys().collect();
                    v.sort();
                    v
                }
                other => panic!("{e}: {other:?}"),
            }
        };
        assert_eq!(lines("fn f() {\n/*\nx == y\n*/\nb == c;\n}\n", "rs"), [5]);
        assert_eq!(lines("int f() { return a /* x */ == b; }\n", "c"), [1]);
        assert_eq!(lines("s = \"/*\"\nx == y\n", "js"), [2]);
        assert_eq!(
            lines("int f() { x == 1; /* a\nb == c */ d == e; }\n", "c"),
            [1, 2]
        );
        assert_eq!(
            lines("/* a /* b */ x == y */\nfn f() -> bool { z == w }\n", "rs"),
            [2]
        );
        assert_eq!(
            lines(
                "def f():\n    \"\"\"\n    a == b\n    \"\"\"\n    return x - 1\n",
                "py"
            ),
            [5]
        );
        assert_eq!(lines("m = '\"\"\"'\ny = a == b\n", "py"), [2]);
        assert_eq!(lines("x = True and y\n", "py"), [] as [u64; 0]);
        assert_eq!(
            lines("const t = `\na == b\n${x}`; const y = a == b;\n", "ts"),
            [3]
        );
        assert_eq!(
            lines("let s = r#\"\n\"a == b\n\"#; let c = a == b;\n", "rs"),
            [3]
        );
        assert_eq!(
            lines("fn f(x: Vec<u8>) -> bool { x.len() < 2 && true }\n", "rs"),
            [1]
        );
        assert_eq!(lines("const e = <b> a - b </b>;\n", "jsx"), [] as [u64; 0]);
        assert_eq!(
            lines("type On = true;\nconst on: boolean = true;\n", "ts"),
            [2]
        );
        assert!(matches!(
            parsed_sites("template <typename T> bool f(T a) { return a; }\n", "h"),
            ParsedSites::Unsupported
        ));
        assert!(matches!(
            parsed_sites("x == y\n", "go"),
            ParsedSites::Unsupported
        ));
        assert!(matches!(
            parsed_sites("fn f( {\n", "rs"),
            ParsedSites::Unparsed
        ));
        // The sites match what apply_mutation edits.
        let ParsedSites::Sites(s) = parsed_sites("fn f() -> bool {\n    a == b\n}\n", "rs") else {
            panic!()
        };
        let site = &s[&2][0];
        assert_eq!(
            apply_mutation("fn f() -> bool {\n    a == b\n}\n", site).as_deref(),
            Some("fn f() -> bool {\n    a != b\n}\n")
        );
    }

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
