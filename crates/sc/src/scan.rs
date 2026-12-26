//! Secret scanner. Finds credentials and server details before they reach a
//! public view. Pattern-based, so it misses secrets with no recognisable
//! shape; it is a safety net, not a guarantee. Findings never contain the
//! secret itself, only its kind and position.

use regex::{Regex, bytes};
use serde::Serialize;
use std::borrow::Cow;
use std::io;
use std::ops::Range;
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
                // `:=`, `::=`, `?=`, `??=`, `||=` and `+=` assign too.
                r#"(?i)(?:\b|_)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|client[_-]?secret|private[_-]?key)[a-z0-9_]*["']?\s*(?:==?|::?=|\?\??=|\|\|=|\+=|:\s|:["'])\s*["']?([^\s"',;]{12,})"#,
                Some(1),
                ASSIGNED_ENTROPY,
            ),
            r("sc-vault-key", Block, r"sc-(?:vault|recovery|approver|runner|queuer)-key-v1:[0-9a-fA-F]{64}", None, 0.0),
            // A sign-in to the host (crates/sc-host, docs/host.md).
            r("sc-host-token", Block, r"\bsct_[0-9a-f]{64}\b", None, 0.0),
            // It has a code in it that works like one, once.
            // A mail or chat may have cut it into lines: this much is on the first.
            r("sc-host-invite", Block, r"sc-invite-v1:[0-9a-f]{8}", None, 0.0),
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
const TRIGGERS: [(&str, &str); 17] = [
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
    ("sc-host-token", "sct_"),
    ("sc-host-invite", "sc-invite-v1:"),
    ("aws-secret-key", r"(?i:aws)|\xC5\xBF"),
    // What `is_server_ipv6` wants: three groups with a `::` before, between
    // or after them, or eight (here: five). A time of day, which most lines
    // of a log have, is neither.
    (
        "ipv6-address",
        "[[:xdigit:]]::[[:xdigit:]]{1,4}:[[:xdigit:]]\
         |[[:xdigit:]]:[[:xdigit:]]{1,4}::[[:xdigit:]]\
         |::[[:xdigit:]]{1,4}:[[:xdigit:]]{1,4}:[[:xdigit:]]\
         |[[:xdigit:]]:[[:xdigit:]]{1,4}:[[:xdigit:]]{1,4}::\
         |[[:xdigit:]](?::[[:xdigit:]]{1,4}){3}:[[:xdigit:]]",
    ),
    ("ipv4-address", r"[0-9]\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]"),
];

fn trigger_patterns() -> Vec<String> {
    TRIGGERS.iter().map(|t| format!("(?-u:{})", t.1)).collect()
}

/// Which rule is `ipv4-address`: the last. It has its own search
/// ([`addresses`]), because a log can hold millions of addresses.
const IPV4: usize = TRIGGERS.len() - 1;

/// Finds the next line to read. Most files have none, and then the rules
/// themselves are never built.
fn any_trigger() -> &'static bytes::Regex {
    static RE: OnceLock<bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| one_of(&trigger_patterns()))
}

/// [`any_trigger`] but [`IPV4`]'s.
fn other_trigger() -> &'static bytes::Regex {
    static RE: OnceLock<bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| one_of(&trigger_patterns()[..IPV4]))
}

fn one_of(patterns: &[String]) -> bytes::Regex {
    bytes::Regex::new(&patterns.join("|")).expect("built-in secret triggers must compile")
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

/// What an `assigned-secret` match assigns: whether it is a secret, or only
/// leads to one, so that publishing the line gives nothing away. `at` is
/// where the value `v` starts in `line`, and `key` what is before it from
/// the start of the match. Ordinary code was refused before:
/// `let private_key = std::fs::read(&key_path)?`.
///
/// Three shapes only lead to a secret, each made of words ([`is_words`]):
/// - a call, `webhook_secret_from_lookup(&get)`. The texts quoted after it
///   on the line are judged in its place, a default given to `env.get` for
///   one, and so is what stands there without quotes;
/// - a command a shell runs, `$(server gen-key)`, judged the same way;
/// - a name or path given to a name that says it holds one:
///   `PRIVATE_KEY_FILE=/run/secrets/app.pem`, `APIKeyEnv: DefaultAPIKeyEnv`.
///
/// A call or command that goes on in the next line ([`Rest::goes_on`]) is
/// refused like a value: no rule reads the two lines together. A secret in
/// the lines below is looked for too ([`Rest::continued`]).
///
/// Not seen, as in any text: a password under 12 characters, one with
/// spaces, one put together from parts. Nor one in a call that is written
/// like a variable's name or a path ([`is_place`]).
fn is_assigned_secret(line: &str, key: &str, at: usize, v: &str, rest: &mut Rest<'_>) -> bool {
    let name = key.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
    let quoted = key.ends_with(['"', '\'']);
    // As written in a comment or in another text: `KEY_FILE=a/b.pem`.
    let bare = v.trim_end_matches(['`', '.', '\\']);
    let holds_a_name = ["env", "file", "path", "dir"]
        .iter()
        .any(|w| ends_with_word(name, w));
    let says_what_it_is = || {
        let l = v.to_ascii_lowercase();
        ["key", "secret", "token", "passw"]
            .iter()
            .any(|w| l.contains(w))
    };
    if holds_a_name && (is_place(bare) || !quoted && is_words(bare, "") && says_what_it_is()) {
        return false;
    }
    if let Some(command) = v.strip_prefix("$(")
        && is_words(command.trim_end_matches(')'), "/._-")
        && !rest.goes_on(line, at + 1)
        && rest.calls.as_ref().is_some_and(|c| c.prints < Some(at))
    {
        return rest.any_after(line, at);
    }
    if !quoted
        && let Some((function, given)) = v.split_once('(')
        && function.len() >= 6
        && is_words(function, "._:&*>-")
        && is_words(given, "._:&*>-()|?[]!`\\")
        && !rest.goes_on(line, at + function.len())
    {
        return rest.after_call(line, at, at + v.len());
    }
    looks_secret(v)
}

/// Random enough for a secret, and no placeholder.
fn looks_secret(v: &str) -> bool {
    !is_placeholder(v) && entropy(v) >= entropy_floor(ASSIGNED_ENTROPY, v)
}

/// Bits per character an `assigned-secret` has at least.
const ASSIGNED_ENTROPY: f64 = 3.5;

/// The name of a variable (`DB_PASSWORD`) or a path (`deploy/app.pem`).
/// Words with only dashes, dots or small letters between are not enough:
/// passwords people make up, and those Apple makes, are such. Nor is a slash
/// alone: one base64 secret in 600 is words between slashes, by chance.
fn is_place(v: &str) -> bool {
    let variable = v.contains('_') && !v.bytes().any(|b| b.is_ascii_lowercase());
    // No secret begins so.
    if v.starts_with("../") || v.starts_with("./") {
        return v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-@".contains(&b));
    }
    // A package of npm: `@studio/secrets-store`.
    let v = v.strip_prefix('@').filter(|v| v.contains('/')).unwrap_or(v);
    let path = v.contains('/') && v.contains(['.', '_', '-', '{']);
    let file = has_ending(v);
    if !(variable || path || file) {
        return false;
    }
    // What is put in is no part of it: `projects/{projectsId}/secrets`.
    static HOLES: OnceLock<Regex> = OnceLock::new();
    let holes = HOLES.get_or_init(|| {
        Regex::new(r"\{\+?[A-Za-z_][A-Za-z0-9_.()]*\}").expect("built-in pattern must compile")
    });
    is_words(&holes.replace_all(v, ""), "/._-:~${}")
}

/// Whether `v` ends like the name of a file that holds a secret or settings.
fn has_ending(v: &str) -> bool {
    v.rsplit_once('.').is_some_and(|(_, e)| {
        [
            "pem", "key", "der", "p8", "crt", "bin", "env", "txt", "json", "toml", "yaml", "yml",
        ]
        .contains(&e)
    })
}

/// The name of a file, whatever its words: `ed25519_test_key.p8`,
/// `/Http/AccessTokenExtractorInterface.php`.
fn is_file(v: &str) -> bool {
    let ending = v.rsplit_once('.').map_or("", |(_, e)| e);
    let short = (2..=4).contains(&ending.len()) && ending.bytes().all(|b| b.is_ascii_lowercase());
    (has_ending(v) || v.contains('/') && short)
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
}

/// What a person reads or a page is made of: `new-password` and
/// `password-confirm`, words with dashes of which one says what it is of, and
/// words with letters outside ASCII, `mot_de_passe_oublié`. No digits.
fn is_label(v: &str) -> bool {
    let of = ["pass", "pwd", "secret", "key", "token"];
    let dashed = v.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
    dashed && of.iter().any(|w| v.contains(w))
        || !v.is_ascii()
            && v.chars()
                .all(|c| c.is_alphabetic() || !c.is_ascii() || "_-.,!?".contains(c))
}

/// What a form's field has to be: `required|string|min:8|confirmed`. Rules
/// can stand in a list too, `required_without:token`: one alone counts if it
/// is one that names other fields.
fn is_rules(v: &str) -> bool {
    let of_fields = v.split_once(':').is_some_and(|(rule, fields)| {
        let small = |v: &str| {
            v.bytes()
                .all(|b| b.is_ascii_lowercase() || b"_,".contains(&b))
        };
        (rule.starts_with("required_") || ["same", "different"].contains(&rule))
            && small(rule)
            && small(fields)
    });
    of_fields
        || v.contains('|')
            && v.split('|').all(|rule| {
                let (name, value) = rule.split_once(':').unwrap_or((rule, ""));
                let plain = |b: u8| b.is_ascii_alphanumeric() || b":_-.,/\\".contains(&b);
                name.len() >= 2
                    && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    && value.bytes().all(plain)
            })
}

/// What the rest of a line says about the matches in it. Each answer is
/// worked out once, however many matches ask: a line can be 1 MB of them.
#[derive(Default)]
struct Rest<'a> {
    /// The lines after it.
    below: &'a [u8],
    /// [`Rest::continued`], once asked.
    more: Option<bool>,
    /// Where the last secret starts that stands in the line on its own: in
    /// quotes, as a word, and as a word that is not code either.
    last: Option<[Option<usize>; 3]>,
    calls: Option<Calls>,
}

/// Whether the code of a line goes on in the next one.
#[derive(Clone, Copy, PartialEq)]
enum End {
    /// It ends in `;` or `,`.
    Closed,
    /// It ends like a whole expression. The next line can still add to it.
    Whole,
    /// It ends in an operator, a word that wants more, or a backslash.
    Open,
}

/// Words that join code to what is before and after them.
const ON: [&str; 10] = [
    "or", "and", "not", "else", "if", "in", "unless", "when", "then", "do",
];

/// What a line begins with that goes on with the one before.
const OPERATORS: &str = ".?:|&+-<[%";

impl End {
    fn of(code: &str) -> End {
        let code = code.trim_end();
        let last = code.rsplit(char::is_whitespace).next().unwrap_or_default();
        if code.ends_with([';', ',']) {
            End::Closed
        } else if ON.contains(&last)
            || last.chars().all(|c| "?.:".contains(c))
            || !last.ends_with(|c: char| c.is_alphanumeric() || ")]}\"'`?.:_".contains(c))
        {
            End::Open
        } else {
            End::Whole
        }
    }
}

/// The round brackets of a line, counted twice: with those in quoted texts
/// and comments, and without. One in a text can hide that a call goes on, and
/// an apostrophe can make code look like a text, so both counts have to agree,
/// except on a call that is itself in a text.
struct Calls {
    /// Where the brackets are that the line opens and closes, in order.
    closed: [Vec<usize>; 2],
    /// Those that are in a quoted text or a comment.
    quoted: Vec<usize>,
    /// The last one that it opens and does not close.
    open: [Option<usize>; 2],
    /// How the line ends, without a comment.
    end: End,
    /// Where it last prints a text: `$(get-key || echo "...")`.
    prints: Option<usize>,
}

impl Calls {
    fn of(line: &str) -> Calls {
        static TEXTS: OnceLock<Regex> = OnceLock::new();
        let texts = TEXTS.get_or_init(|| {
            Regex::new(r#""[^"]*"|'[^']*'|`[^`]*`"#).expect("built-in pattern must compile")
        });
        let mut texts = texts.find_iter(line).peekable();
        let comment = [" #", "\t#", " //", "\t//"]
            .iter()
            .filter_map(|c| line.find(c));
        let comment = comment.min().unwrap_or(line.len());
        let mut opened = [vec![], vec![]];
        let mut closed = [vec![], vec![]];
        let mut quoted = vec![];
        for (i, b) in line.bytes().enumerate() {
            if !matches!(b, b'(' | b')') {
                continue;
            }
            while texts.next_if(|t| t.end() <= i).is_some() {}
            let in_text = i > comment || texts.peek().is_some_and(|t| t.start() < i);
            if in_text {
                quoted.push(i);
            }
            for count in 0..if in_text { 1 } else { 2 } {
                if b == b'(' {
                    opened[count].push(i);
                } else {
                    closed[count].extend(opened[count].pop());
                }
            }
        }
        closed.iter_mut().for_each(|c| c.sort_unstable());
        Calls {
            closed,
            quoted,
            open: opened.map(|o| o.last().copied()),
            end: if comment > 0 {
                End::of(&line[..comment])
            } else {
                End::of(line)
            },
            prints: ["echo ", "printf "]
                .iter()
                .filter_map(|w| line.rfind(w))
                .max(),
        }
    }
}

impl Rest<'_> {
    /// Whether the call whose bracket is at `at`, or what follows it, goes on
    /// in the next line.
    fn goes_on(&mut self, line: &str, at: usize) -> bool {
        let calls = self.calls.get_or_insert_with(|| Calls::of(line));
        let counts = if calls.quoted.binary_search(&at).is_ok() {
            1
        } else {
            2
        };
        calls.end == End::Open
            || (0..counts).any(|c| {
                calls.closed[c].binary_search(&at).is_err() || calls.open[c].is_some_and(|o| o > at)
            })
    }

    fn last(&mut self, line: &str) -> [Option<usize>; 3] {
        *self
            .last
            .get_or_insert_with(|| secrets(line).map(|at| at.last().copied()))
    }

    /// Whether a secret in the lines below could belong to this one, like
    /// `.unwrap_or("...")` under `std::env::var("DB_PASSWORD")`:
    /// - the next line holds one and does not assign it to something else,
    ///   however it begins. There are too many ways to go on to list them;
    /// - so does one after it, as long as each begins with an operator or
    ///   one of the words [`ON`];
    /// - lines that begin with an operator leave a bracket open, or run on
    ///   for so long that one could follow.
    ///
    /// Blank lines and comments between are passed over.
    fn continued(&mut self, line: &str) -> bool {
        const NOTES: [&str; 4] = ["//", "#", "/*", "*"];
        // Few, because each of a million lines can ask for those below it.
        const LINES: usize = 8;
        const MOST: usize = 512;
        let below = self.below;
        let calls = self.calls.get_or_insert_with(|| Calls::of(line));
        if calls.end == End::Closed {
            return false;
        }
        // Code in a comment goes on in the comment.
        let noted = NOTES.iter().any(|n| line.trim_start().starts_with(n));
        *self.more.get_or_insert_with(|| {
            let read = &below[..below.len().min(MOST)];
            let mut lines = read.split(|b| *b == b'\n').enumerate().peekable();
            // Brackets that a condition opened: `if a(` and then `b)`.
            let mut inside = 0;
            while let Some((n, raw)) = lines.next() {
                let last = lines.peek().is_none();
                let cut = last && read.len() < below.len();
                let text = String::from_utf8_lossy(raw);
                let mut line = text.trim();
                if noted {
                    line = line.trim_start_matches(['/', '*', '#', ' ', '\t']);
                }
                if line.is_empty() && (noted || last) {
                    return cut;
                }
                let note = NOTES.iter().any(|n| line.starts_with(n));
                let word = inside > 0 || ON.contains(&line.split(' ').next().unwrap_or_default());
                let operator = !note && line.starts_with(|c| OPERATORS.contains(c));
                if holds_one(line, operator || word) {
                    return true;
                }
                let calls = Calls::of(line);
                let open = calls.end == End::Open || calls.open.iter().any(Option::is_some);
                if operator && open
                    || (operator || word || line.is_empty() || note) && (cut || n == LINES)
                {
                    return true;
                }
                if !(operator || word || note || line.is_empty()) {
                    // What was cut off may be the secret.
                    return cut && !assigns(line);
                }
                if word {
                    inside += nesting(line, "()[]");
                }
            }
            false
        })
    }

    /// Whether a secret stands on its own after `at`.
    fn any_after(&mut self, line: &str, at: usize) -> bool {
        self.last(line).into_iter().flatten().any(|p| p >= at)
    }

    /// The same for a call that starts at `at` and is known to be words up to
    /// `end`: more code can follow it.
    fn after_call(&mut self, line: &str, at: usize, end: usize) -> bool {
        let [quoted, _, word] = self.last(line);
        quoted.is_some_and(|p| p >= at) || word.is_some_and(|p| p >= end) || self.continued(line)
    }
}

/// Where the secrets start that stand in `line` on their own: in quotes, as a
/// word, and as a word that is not code either. Each in order.
fn secrets(line: &str) -> [Vec<usize>; 3] {
    const CODE: &str = "/._-:=~${}@+,(&*<>|?[]!)\"'`;\\";
    static TEXTS: OnceLock<Regex> = OnceLock::new();
    let texts = TEXTS.get_or_init(|| {
        Regex::new(r#""([^\s"]{12,})"|'([^\s']{12,})'|`([^\s`]{12,})`"#)
            .expect("built-in pattern must compile")
    });
    let quoted = texts.captures_iter(line).filter_map(|c| {
        let text = (1..4).find_map(|i| c.get(i))?;
        let value = text.as_str().trim_end_matches('\\');
        (looks_secret(value) && !is_place(value)).then_some(text.start())
    });
    let mut found = [quoted.collect(), vec![], vec![]];
    let mut at = 0;
    for w in line.split_inclusive(char::is_whitespace) {
        let bare = w.trim().trim_matches(|c| "()'\"`;".contains(c));
        if bare.len() >= 12 && !is_words(bare, "/._-:=~${}@+,(") && looks_secret(bare) {
            found[1].push(at);
            if !is_words(bare, CODE) {
                found[2].push(at);
            }
        }
        at += w.len();
    }
    // The same without the spaces: `f(a,b=...)`.
    at = 0;
    for w in line.split_inclusive(|c: char| c.is_whitespace() || ",;=<".contains(c)) {
        let bare = w.trim_matches(|c: char| c.is_whitespace() || "()'\"`;,=<".contains(c));
        if bare.len() >= 12 && !is_words(bare, CODE) && looks_secret(bare) {
            found[2].push(at);
        }
        at += w.len();
    }
    found[2].sort_unstable();
    found
}

/// Whether a secret stands in `line` that it does not assign to a name.
fn holds_one(line: &str, whatever: bool) -> bool {
    let [quoted, _, bare] = secrets(line);
    let mut all = quoted.iter().chain(&bare);
    all.any(|at| {
        // A word can hold the sign itself, `"a":"..."`: what is after it was
        // found too.
        let word = line[*at..].split(char::is_whitespace).next();
        let word = word.filter(|_| !quoted.contains(at)).unwrap_or_default();
        let holds_sign = ["=", "\":", "':"].iter().any(|s| word.contains(s));
        whatever || !holds_sign && !assigns(&line[..*at])
    })
}

/// Whether the quoted text at `at` is a key: `"name": "..."`, and not the
/// answer of a condition, `a ? "..." : b`.
fn is_key(line: &str, at: usize) -> bool {
    let (before, text) = line.split_at(at);
    let Some(q) = before.chars().next_back().filter(|c| "\"'`".contains(*c)) else {
        return false;
    };
    let before = before[..before.len() - 1].trim_end();
    let after = text.split_once(q).map_or("", |(_, after)| after);
    after.trim_start().starts_with(':')
        && (before.is_empty() || before.ends_with(['{', ',', '(', '[']))
}

/// Whether `code` assigns what is after it to a name: `other = `, `other: `,
/// `other = f(a, `, but not `f(a=1, `. Signs in a quoted text say nothing,
/// nor does a colon in a comment or in a condition, `a ? b : `.
fn assigns(code: &str) -> bool {
    let b = code.as_bytes();
    let (mut quote, mut escaped, mut asked) = (None, false, false);
    let mut noted = code.starts_with(['#', '*']);
    let first = b.iter().take_while(|b| **b == b' ').count();
    // What was so outside of each open bracket.
    let (mut assigned, mut outer) = (false, vec![]);
    for i in 0..b.len() {
        let before = if i > 0 { b[i - 1] } else { b' ' };
        let after = b.get(i + 1).copied().unwrap_or(b' ');
        match (quote, b[i]) {
            _ if escaped => escaped = false,
            (Some(_), b'\\') => escaped = true,
            (Some(q), c) if q == c => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'' | b'`') if !noted => quote = Some(b[i]),
            (None, b'#') if before == b' ' => noted = true,
            (None, b'/') if matches!(after, b'/' | b'*') => noted = true,
            (None, b'(' | b'[' | b'{') => outer.push(assigned),
            (None, b')' | b']' | b'}') => assigned = outer.pop().unwrap_or(assigned),
            (None, b',') => assigned = outer.last().copied().unwrap_or(false),
            (None, b';') => assigned = false,
            (None, b'?') => asked = true,
            (None, b'=') => {
                assigned |= !matches!(after, b'=' | b'>' | b'~')
                    && !matches!(before, b'=' | b'!' | b'<' | b'>');
            }
            (None, b':') => {
                // Not one that a line begins with: `a ? b` was above it.
                let key = i > first && after == b' ' || matches!(before, b'"' | b'\'');
                assigned |= key && !noted && !asked;
            }
            _ => {}
        }
    }
    assigned
}

/// Whether an identifier ends with the word `w`: `KEY_FILE`, `keyFile`,
/// `key_file`, but not `profile`.
fn ends_with_word(name: &str, w: &str) -> bool {
    let Some(i) = name.len().checked_sub(w.len()) else {
        return false;
    };
    let Some((head, tail)) = name.split_at_checked(i) else {
        return false;
    };
    tail.eq_ignore_ascii_case(w)
        && (head.ends_with(['_', '-'])
            || tail.starts_with(|c: char| c.is_ascii_uppercase())
                && head.ends_with(|c: char| c.is_ascii_lowercase()))
}

/// Whether `v` is words with `between` between them. A word is at most 20
/// letters and four digits after them (`sha256`), in one case or in humps
/// (`readKeyFile`, `DefaultAPIKeyEnv`): each hump at most four capitals and
/// then two small letters or more. Generated secrets put digits between
/// letters, change case at every other letter or run on.
fn is_words(v: &str, between: &str) -> bool {
    v.split(|c| between.contains(c)).all(|word| {
        let letters = word.trim_end_matches(|c: char| c.is_ascii_digit());
        let b = letters.as_bytes();
        let one_case = b.iter().all(u8::is_ascii_lowercase) || b.iter().all(u8::is_ascii_uppercase);
        let humps = || {
            let ends = |i: usize| i + 1 == b.len() || b[i + 1].is_ascii_uppercase();
            let mut start = 0;
            (0..b.len()).all(|i| {
                if !(b[i].is_ascii_lowercase() && ends(i)) {
                    return i + 1 < b.len();
                }
                let hump = &b[start..=i];
                start = i + 1;
                let small = hump.iter().rev().take_while(|c| c.is_ascii_lowercase());
                let small = small.count();
                let capitals = hump.len() - small;
                small >= 2 && capitals <= 4 && hump[..capitals].iter().all(u8::is_ascii_uppercase)
            })
        };
        letters.len() <= 20
            && word.len() - letters.len() <= 4
            && (!letters.is_empty() || word.is_empty() || word.len() <= 2)
            && (one_case || humps())
    })
}

/// Addresses safe to publish: loopback, unspecified, and the documentation
/// ranges from RFC 5737. Anything else might be a real server.
fn is_safe_ip(v: &str) -> bool {
    let parts: Vec<u32> = v.split('.').filter_map(|p| p.parse().ok()).collect();
    // Else not an address at all.
    <[u32; 4]>::try_from(parts).map_or(true, is_safe_quad)
}

/// [`is_safe_ip`] of an address's four numbers.
fn is_safe_quad(q: [u32; 4]) -> bool {
    // Not an address: for example a version number like 1.2.300.4.
    q.iter().any(|&p| p > 255)
        || matches!(
            (q[0], q[1], q[2]),
            (127, _, _)
                | (0, 0, 0)
                | (192, 0, 2)
                | (198, 51, 100)
                | (203, 0, 113)
                | (255, 255, 255)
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
///
/// Hex has 16 characters, so at most 4 bits, and 3.5 missed one random key of
/// 32 in five and two of 20 in three. Hex with a digit and a letter in it is
/// no word, so it needs less, with `0x` before it or as a UUID too.
fn entropy_floor(rule_floor: f64, v: &str) -> f64 {
    let bits = (v.len() as f64).log2();
    let v = v.strip_prefix("0x").unwrap_or(v);
    let hex = v.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        && v.bytes().any(|b| b.is_ascii_digit())
        && v.bytes().any(|b| b.is_ascii_alphabetic());
    if hex {
        rule_floor.min(2.8).min(0.65 * bits)
    } else {
        rule_floor.min(0.8 * bits)
    }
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
    let mut found = Found::default();
    let all = Place::default();
    scan_block(text.as_bytes(), all, usize::MAX, [false; 2], &mut found);
    found.finish().0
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

/// Most findings of each severity named for one file. More of them tell a
/// person nothing new, and a log of addresses has millions.
pub const MAX_FINDINGS: usize = 1000;

/// A finding and the number of its rule, which orders findings that start
/// at one place.
type Hit = (Finding, usize);

/// What a scan found: the first [`MAX_FINDINGS`] of each severity, and how
/// many there were.
#[derive(Default)]
struct Found {
    hits: Vec<Hit>,
    all: Count,
}

/// A number of findings of each severity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Count {
    /// Possible server details.
    pub warn: usize,
    /// Secrets.
    pub block: usize,
}

impl Count {
    /// Those of one severity.
    pub fn of(&mut self, s: Severity) -> &mut usize {
        match s {
            Severity::Warn => &mut self.warn,
            Severity::Block => &mut self.block,
        }
    }

    /// Both together.
    pub fn total(self) -> usize {
        self.warn + self.block
    }

    /// Which severities have all the findings that are kept.
    fn full(self) -> [bool; 2] {
        [self.warn, self.block].map(|n| n >= MAX_FINDINGS)
    }
}

impl Found {
    /// Adds findings that all come after those already here, except among
    /// themselves.
    fn add(&mut self, later: impl IntoIterator<Item = Found>) {
        for f in later {
            self.hits.extend(f.hits);
            self.all.warn += f.all.warn;
            self.all.block += f.all.block;
        }
        self.hits.sort_by_key(|(f, rule)| (f.line, f.column, *rule));
        let mut left = Count {
            warn: MAX_FINDINGS,
            block: MAX_FINDINGS,
        };
        self.hits.retain(|(f, _)| {
            let left = left.of(f.severity);
            let keep = *left > 0;
            *left = left.saturating_sub(1);
            keep
        });
    }

    /// The findings in order, and how many more there were.
    fn finish(mut self) -> (Vec<Finding>, Count) {
        self.add([]);
        let mut more = self.all;
        for (f, _) in &self.hits {
            *more.of(f.severity) -= 1;
        }
        (self.hits.into_iter().map(|(f, _)| f).collect(), more)
    }
}

/// Counts lines and columns up to positions asked for in rising order.
struct Position<'a> {
    block: &'a [u8],
    at: Place,
    /// Up to here, and its line's number and start.
    done: usize,
    line: usize,
    start: usize,
    /// Bytes from the start of the line to `done`, as text.
    column: usize,
}

impl Position<'_> {
    fn new(block: &[u8], at: Place) -> Position<'_> {
        Position {
            block,
            at,
            done: 0,
            line: 0,
            start: 0,
            column: 0,
        }
    }

    /// The finding of `rule` at byte `to`, the start of a character.
    fn finding(&mut self, rule: &Rule, to: usize) -> Finding {
        let part = &self.block[self.done..to];
        let mut from = self.done;
        if let Some(nl) = part.iter().rposition(|b| *b == b'\n') {
            self.line += count_lines(part);
            self.start = self.done + nl + 1;
            self.column = 0;
            from = self.start;
        }
        self.column += String::from_utf8_lossy(&self.block[from..to]).len();
        self.done = to;
        // Only the first line can have begun in the block before.
        let before = if self.start == 0 { self.at.column } else { 0 };
        Finding {
            kind: rule.kind,
            line: self.at.line + self.line + 1,
            column: before + self.column + 1,
            severity: rule.severity,
        }
    }
}

/// Runs every rule over the lines of `block`, for matches that start before
/// `until`. A rule only ever matches inside one line. `full` says which
/// severities, warn and block, are only to be counted: the text before the
/// block had enough of them.
///
/// The whole block is searched once for the [`TRIGGERS`], and only lines
/// that hold one are read rule by rule: many times faster than starting
/// every rule on every line. Bytes that are not UTF-8 read as U+FFFD, so
/// columns after them on a line are those of the line read that way.
fn scan_block(block: &[u8], at: Place, until: usize, full: [bool; 2], found: &mut Found) {
    // Findings of each rule kept here: a rule's come in order, so the first
    // of each make up the first of all.
    let mut kept = [0; TRIGGERS.len()];
    let mut keep = |n: usize| {
        kept[n] += 1;
        !full[usize::from(rules()[n].severity == Severity::Block)] && kept[n] <= MAX_FINDINGS
    };
    let mut pos = at.from;
    let mut trigger = any_trigger();
    // Line ends before `counted`.
    let (mut lines, mut counted) = (0, 0);
    while let Some(m) = trigger.find_at(block, pos) {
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
        let matched = each_trigger().matches(raw);
        if matched.matched(IPV4) && !std::ptr::eq(trigger, other_trigger()) {
            // All addresses from here on at once, then the other rules.
            trigger = other_trigger();
            let rule = &rules()[IPV4];
            let mut place = Position::new(block, at);
            addresses(block, start.max(at.from), until, |s| {
                *found.all.of(rule.severity) += 1;
                if keep(IPV4) {
                    found.hits.push((place.finding(rule, s), IPV4));
                }
            });
            continue;
        }
        lines += count_lines(&block[counted..start]);
        counted = start;
        // Only the first line can have begun in the block before.
        let (from, before) = if start == 0 {
            (at.from, at.column)
        } else {
            (0, 0)
        };
        let (line, from, until) = read_line(raw, from, until.saturating_sub(start));
        for n in matched.iter().filter(|n| *n != IPV4) {
            let rule = &rules()[n];
            for column in matches_in(rule, &line, from, at.large, end.map(|e| &block[e + 1..])) {
                if column >= until {
                    continue;
                }
                *found.all.of(rule.severity) += 1;
                if keep(n) {
                    let finding = Finding {
                        kind: rule.kind,
                        line: at.line + lines + 1,
                        column: before + column + 1,
                        severity: rule.severity,
                    };
                    found.hits.push((finding, n));
                }
            }
        }
        match end {
            Some(e) => pos = e + 1,
            None => break,
        }
    }
}

/// Calls `found` with the start of every address the `ipv4-address` rule
/// finds in `block[from..]` that starts before `until`. The same ones, but
/// in one pass over the bytes: the rule itself, started on each line of a
/// log, takes a hundred times longer.
fn addresses(block: &[u8], from: usize, until: usize, mut found: impl FnMut(usize)) {
    let digit = |i: usize| block.get(i).is_some_and(u8::is_ascii_digit);
    let word = |i: usize| {
        block
            .get(i)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    };
    let mut i = from;
    while i < block.len().min(until) {
        // A run of digits, dots and bytes that are not ASCII, which may be
        // digits too: a match is always inside one.
        let start = i;
        let (mut dots, mut ascii) = (0, true);
        while let Some(b) = block.get(i)
            && (b.is_ascii_digit() || *b == b'.' || !b.is_ascii())
        {
            dots += usize::from(*b == b'.');
            ascii &= b.is_ascii();
            i += 1;
        }
        let end = i;
        // Past the byte that ended the run.
        i += 1;
        if dots < 3 {
            continue;
        }
        let before = |s: usize| s.checked_sub(1);
        if ascii && before(start).is_none_or(|b| block[b].is_ascii()) {
            let mut s = start;
            while s < end {
                match quad(&block[s..end]) {
                    // `\b` on both sides; inside the run a dot is there.
                    Some((q, len))
                        if !before(s).is_some_and(word) && (s + len < end || !word(end)) =>
                    {
                        if s < until && !is_safe_quad(q) {
                            found(s);
                        }
                        s += len;
                    }
                    _ => {
                        while digit(s) && s < end {
                            s += 1;
                        }
                    }
                }
                while s < end && !digit(s) {
                    s += 1;
                }
            }
            continue;
        }
        let first = before(start).map_or(start, |b| char_start(block, b));
        let part = &block[first..(end + 1).min(block.len())];
        let (text, from, _) = read_line(part, start - first, usize::MAX);
        for column in matches_in(&rules()[IPV4], &text, from, false, None) {
            let s = first + raw_offset(part, column);
            if s < until {
                found(s);
            }
        }
    }
}

/// The four numbers of an address at the start of `run`, which is digits
/// and dots, and its length.
fn quad(run: &[u8]) -> Option<([u32; 4], usize)> {
    let mut q = [0; 4];
    let mut i = 0;
    for (n, part) in q.iter_mut().enumerate() {
        if n > 0 {
            i += usize::from(*run.get(i)? == b'.');
        }
        let len = run[i..].iter().take(4).take_while(|b| b.is_ascii_digit());
        let len = len.count();
        if !(1..=3).contains(&len) {
            return None;
        }
        for b in &run[i..i + len] {
            *part = *part * 10 + u32::from(b - b'0');
        }
        i += len;
    }
    Some((q, i))
}

/// Where in `raw` the character is that starts at byte `column` of `raw`
/// read as text.
fn raw_offset(raw: &[u8], column: usize) -> usize {
    let (mut at, mut text) = (0, 0);
    for c in raw.utf8_chunks() {
        if column < text + c.valid().len() {
            break;
        }
        at += c.valid().len() + c.invalid().len();
        text += c.valid().len() + char::REPLACEMENT_CHARACTER.len_utf8();
    }
    at + (column - text)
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
fn matches_in(
    rule: &Rule,
    line: &str,
    from: usize,
    large: bool,
    below: Option<&[u8]>,
) -> Vec<usize> {
    let mut out = Vec::new();
    // Where the values are that the rule found, in order.
    let mut values: Vec<Range<usize>> = Vec::new();
    let mut rest = Rest {
        below: below.unwrap_or_default(),
        ..Rest::default()
    };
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
            let at = v.range();
            let Some(v) = readable(rule, line, m, v, large) else {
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
            } else if rule.kind == "assigned-secret" && !large {
                if !is_assigned_secret(line, &line[whole..at.start], at.start, v, &mut rest) {
                    continue;
                }
                values.push(at);
            } else if is_placeholder(v) || entropy(v) < entropy_floor(rule.min_entropy, v) {
                continue;
            }
        }
        out.push(whole);
    }
    if rule.kind == "assigned-secret" && !large {
        more_assigned(line, below, &values, &mut out);
    }
    out
}

/// Adds what [`assigned_quoted`] and [`assigned_below`] find beside the
/// `values` that the rule found, in order: all of it, not the first. A person
/// who lets one through has to be told of the others.
fn more_assigned(line: &str, below: Option<&[u8]>, values: &[Range<usize>], out: &mut Vec<usize>) {
    for (name, at) in assigned_quoted(line) {
        // One value can have two names, and is one secret: that of
        // `password = env.get("DB_PASSWORD", "...")`, where the rule takes the
        // call for the value.
        let next = values.partition_point(|v| v.end <= at.start);
        let within = values.get(next).is_some_and(|v| v.start < at.end);
        let of_the_call = next > 0 && {
            let call = &values[next - 1];
            let word = |c: char| c.is_alphanumeric() || "_-.".contains(c);
            let first = line.get(call.end..name).unwrap_or_default();
            line[call.clone()].ends_with('(')
                && first.starts_with(['"', '\'', '`'])
                && first[1..].chars().all(word)
        };
        if !within && !of_the_call {
            out.push(name);
        }
    }
    out.extend(below.and_then(|b| assigned_below(line, b)));
    out.sort_unstable();
    out.dedup();
}

/// A name that says it is of a secret, as in the rule `assigned-secret`.
const NAME: &str = r"(?i)(?:(?-u:\b)|_)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|client[_-]?secret|private[_-]?key)[a-z0-9_]*";

/// What a word is made of, for the patterns below: `\w`, and all else beyond
/// ASCII. `\w` lists the letters of every script, which made the patterns
/// large, and searching with them half as fast.
const WORD: &str = r"0-9A-Za-z_\x{80}-\x{10FFFF}";

/// The type of a variable, up to what assigns: `: &'static str`,
/// `: [u8; 32]`, `: Map<K, V>`. A comma or a semicolon outside of brackets
/// ends it. Brackets can be nested seven deep.
fn type_pattern() -> String {
    let inside = r#"[^\[\]<>=(){}"'`]|'[a-z_]+(?-u:\b)"#;
    let mut brackets = format!(r"[\[<](?:{inside})*[\]>]");
    for _ in 0..6 {
        brackets = format!(r"[\[<](?:{inside}|{brackets})*[\]>]");
    }
    let bare = r#"[^=(){}"'`,;]|'[a-z_]+(?-u:\b)"#;
    format!(r#":\s*(?:{brackets}|[^:=(){{}}"'`,;\s])(?:{brackets}|{bare})*"#)
}

/// Where names in `line` are given secrets in quotes, each with where its
/// value is, in ways the rule does not read: `password: &str = "..."`, `'password' => '...'`,
/// `db['password'] = b"..."`, `password = ["..."]`, `set("password", "...")`.
/// What is let through below a name ([`is_value`]) is here too.
fn assigned_quoted(line: &str) -> Vec<(usize, Range<usize>)> {
    // Asked first: it is quick, while a long line takes a while to search and
    // the pattern takes tens of milliseconds to build in a debug build.
    if !line.contains(['"', '\'', '`']) {
        return vec![];
    }
    static GIVES: OnceLock<Regex> = OnceLock::new();
    let gives = GIVES.get_or_init(|| {
        let kind = type_pattern();
        let pattern = [
            NAME,
            // The next argument.
            r#"(?:(["'`]\s*,)"#,
            // `x["..."]`, a type after a colon, and what assigns.
            r#"|(?:\\?["'`]?(?:\s*\[[WORD]*\]|\])*(?:\s*"#,
            &kind,
            // A type with no colon, `string = `. Not `type="password" id="..."`
            // nor `showPassword id="..."`, as forms have it.
            r#")?|\s+[WORD.*&<>\[\]]{1,60}\s)\s*(?:=[=>]?|::?=|\?\??=|\|\|=|\+=|->|<-|:))"#,
            // Brackets and calls around it.
            r#"(?:\s*(?:[WORD.&*!][WORD.:&*!]{0,60})?[(\[{])*"#,
            r#"\s*[a-z@$&]{0,2}\\?(?:"([^\s"]{12,})"|'([^\s']{12,})'|`([^\s`]{12,})`)"#,
        ];
        Regex::new(&pattern.concat().replace("WORD", WORD)).expect("built-in pattern must compile")
    });
    let hits = gives.captures_iter(line).filter_map(|c| {
        // The name can be an argument, `set("password", "...")`, but not one
        // text of a list.
        if let Some(comma) = c.get(1) {
            let word = |c: char| c.is_alphanumeric() || "_-.".contains(c);
            let name = line[..comma.start()].trim_end_matches(word);
            let call = name.strip_suffix(['"', '\'', '`'])?.strip_suffix('(')?;
            call.chars().next_back().filter(|c| c.is_alphanumeric())?;
        }
        let text = (2..5).find_map(|i| c.get(i))?;
        let v = text.as_str().trim_end_matches('\\');
        // Text for C ends in a zero.
        let v = v.strip_suffix("\\0").unwrap_or(v);
        let address = v.contains("://");
        let named =
            is_file(v) || is_label(v) || is_identifier(&v.replace("::", ".").replace("\\\\", "."));
        let is = looks_secret(v) && !is_place(v) && !address && !named;
        let is = is && is_value(line, text.start(), v);
        is.then(|| (c.get(0).map_or(0, |m| m.start()), text.range()))
    });
    hits.collect()
}

/// Where a name in `line` is given a secret that starts in the lines below:
/// `password = (` and then `"..."`. Formatters break long assignments so.
/// None if the line says what the value is.
///
/// In round and square brackets a secret counts whatever it is given to,
/// `get(default="...")`. In curly ones it does not: a lock file has
/// `"some-password": {` and then `"integrity": "sha512-..."`.
fn assigned_below(line: &str, below: &[u8]) -> Option<usize> {
    const LINES: usize = 8;
    const MOST: usize = 512;
    // The name is near the end of the line or it has a value. Only that part
    // is read: a line can be long.
    let line = line.trim_end();
    let start = line.ceil_char_boundary(line.len().saturating_sub(MOST));
    // Asked first, as the pattern is slow: a line it finds ends in one of
    // these or in a comment.
    let near = &line[start..];
    let opened = |c: char| c.is_ascii_digit() || "=:([{>|-+\"'`\\".contains(c);
    if !near.ends_with(opened) && !near.contains('#') && !near.contains("//") {
        return None;
    }
    static OPENS: OnceLock<Regex> = OnceLock::new();
    let opens = OPENS.get_or_init(|| {
        let kind = type_pattern();
        let pattern = [
            NAME,
            r#"["'`]?\s*(?:"#,
            &kind,
            // `::` assigns nothing.
            r#")?(==?|::?=|\?\??=|\|\|=|\+=|:)"#,
            // Nothing that is a value yet: brackets, opening quotes, YAML's
            // `>-`, and a comment.
            r#"((?:\s*(?:[WORD.&*! ][WORD.:&*! ]{0,60})?[(\[{])*"#,
            r#"\s*(?:[>|][-+0-9]*|(?:[a-z@$]{0,2}(?:"(?:"")?|'(?:'')?|`))?\\?))\s*(?:(?:#|//).*)?$"#,
        ];
        Regex::new(&pattern.concat().replace("WORD", WORD))
            .expect("built-in pattern must compile")
    });
    let found = opens.captures(near)?;
    let name = start + found.get(0).map_or(0, |m| m.start());
    // `password:` is a key only where a key can be, not in `if password:`,
    // and `"a/b/password":` is the name of something else.
    if found.get(1).is_some_and(|sign| sign.as_str() == ":") {
        let key = |c: char| c.is_alphanumeric() || "_-.\"'`".contains(c);
        let before = line[..name].trim_end_matches(key).trim_end();
        if !before.is_empty() && !before.ends_with(['-', '{', ',', '(', '[']) {
            return None;
        }
    }
    let tail = found.get(2).map_or("", |t| t.as_str()).trim_end();
    // What follows can be a text as it stands, and need not have quotes,
    // unless it is a list of names with their values.
    let block =
        !tail.is_empty() && !tail.contains(['(', '[', '{']) || tail.ends_with(['"', '\'', '`']);
    let plain = block || !tail.contains('{');
    let tail = tail.trim_end_matches(['"', '\'', '`']);
    let (mut depth, round) = (nesting(tail, "()[]{}"), nesting(tail, "()[]"));
    let mut begun = false;
    let read = &below[..below.len().min(MOST)];
    for raw in read.split(|b| *b == b'\n').take(LINES) {
        let raw = String::from_utf8_lossy(raw);
        let next = raw.trim();
        if next.is_empty() || ["//", "#", "/*"].iter().any(|n| next.starts_with(n)) {
            continue;
        }
        let word = ON.contains(&next.split(' ').next().unwrap_or_default());
        if begun && depth <= 0 && !word && !next.starts_with(|c| OPERATORS.contains(c)) {
            break;
        }
        let whole = next.strip_prefix("- ").unwrap_or(next);
        let whole = whole.trim_end_matches(['"', '\'', '`', ';', ',', ')']);
        let rules = is_rules(whole.trim_start_matches(['"', '\'', '`']));
        let code = rules || is_code(whole) || !block && whole.contains(['(', '[', '{', '<', '>']);
        let alone = plain && whole.len() >= 12 && !whole.contains(' ') && !code;
        if alone && looks_secret(whole) && !is_place(whole) || quotes_one(next, round > 0) {
            return Some(name);
        }
        depth += nesting(next, "()[]{}");
        begun = true;
    }
    None
}

/// Whether `line` quotes a secret, for a name in a line above it. More is
/// left out than on the line of the name, where the value is given to that
/// name alone: identifiers, which lists and calls are full of, and patterns.
/// Nor does one count that `line` assigns, unless it does `whatever` with it.
fn quotes_one(line: &str, whatever: bool) -> bool {
    let [quoted, ..] = secrets(line);
    quoted.into_iter().any(|at| {
        let quote = line[..at].chars().next_back().unwrap_or('"');
        let text = line[at..].split(quote).next().unwrap_or_default();
        is_value(line, at, text) && (whatever || !assigns(&line[..at]))
    })
}

/// Whether the quoted `text` at `at` can be a value: no pattern, name, piece
/// of code, key or list of rules.
fn is_value(line: &str, at: usize, text: &str) -> bool {
    let pattern = ["(?:", "[^/]", "[a-z", "[A-Z", "[0-9"]
        .iter()
        .any(|p| text.contains(p));
    let hole = text.strip_prefix('{').and_then(|t| t.strip_suffix('}'));
    let hole = hole.is_some_and(is_identifier);
    // `data['the name']` is what `data` has under it.
    let before = line[..at].trim_end_matches(['"', '\'', '`']);
    let before = before.strip_suffix('[').unwrap_or_default();
    let index = before.ends_with(|c: char| c.is_alphanumeric() || c == '_');
    !pattern && !hole && !index && !is_rules(text) && !is_code(text) && !is_key(line, at)
}

/// `projects.secrets`, `AccessKeyId`, `client_secret`: words with no digit
/// and only dots, commas, `_` or a capital between. So that random letters
/// are none, humps are 3.5 letters long on average or more, and only one has
/// several capitals, `HTTPServer`.
fn is_identifier(v: &str) -> bool {
    if !v
        .bytes()
        .all(|b| b.is_ascii_alphabetic() || b".,_".contains(&b))
    {
        return false;
    }
    let (mut humps, mut letters, mut several) = (0, 0, 0);
    let mut is = true;
    for word in v.split(['.', ',', '_']).filter(|w| !w.is_empty()) {
        let b = word.as_bytes();
        let ends = |i: &usize| {
            *i == b.len() || b[*i].is_ascii_uppercase() && b[*i - 1].is_ascii_lowercase()
        };
        let mut start = 0;
        for end in (1..=b.len()).filter(ends) {
            let hump = &word[start..end];
            is &= hump.len() <= 2 || is_words(hump, "");
            let capitals = hump.bytes().filter(u8::is_ascii_uppercase).count();
            several += usize::from(capitals > 1 && capitals < hump.len());
            if hump.len() < word.len() {
                humps += 1;
                letters += hump.len();
            }
            start = end;
        }
    }
    is && several <= 1 && 2 * letters >= 7 * humps
}

/// Whether `v` is a piece of code: an identifier, or words and signs with a
/// bracket or an assignment. It is letters for the most part, which random
/// characters are not.
fn is_code(v: &str) -> bool {
    let letters = v.bytes().filter(u8::is_ascii_alphabetic).count();
    is_identifier(v)
        || (v.ends_with(':') || v.contains(['(', ')', '[', ']', '{', '}', '<', '=', '"', '\'']))
            && 4 * letters >= 3 * v.len()
            && is_words(v, "/._-:=~${}@+,(&*<>|?[]!)\"'`;\\")
}

/// How many of `brackets` (`()[]`) `code` opens and does not close, outside
/// quoted texts.
fn nesting(code: &str, brackets: &str) -> i32 {
    let (mut depth, mut quote, mut escaped) = (0, None, false);
    for b in code.bytes() {
        match (quote, b) {
            _ if escaped => escaped = false,
            (_, b'\\') => escaped = true,
            (Some(q), _) if q == b => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'' | b'`') => quote = Some(b),
            (None, b'(' | b'[' | b'{') if brackets.contains(b as char) => depth += 1,
            (None, b')' | b']' | b'}') if brackets.contains(b as char) => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// The value a match found, or none if a large file should not count it.
///
/// Two rules take any character but white space in a value, so in enough
/// compressed or random bytes they match by chance: about once in a
/// gigabyte, which would refuse every large commit of game assets. In a file
/// over [`MAX_SCAN`] such a match does not count when what it matched is
/// plainly not text. What that lets through that a smaller file is refused
/// for is exactly this, and docs/design.md ("Large files") says so:
///
/// - `assigned-secret`: a value that is not text ([`is_text`]) however many
///   of its characters, from 12 on, are taken from its start, and up to its
///   first control byte.
/// - `url-credentials`: one that is not text, or has a control byte, from
///   the user name to the first character of the host.
///
/// Text in Latin-1 or Windows-1252 is text here: a few of its bytes are not
/// UTF-8.
///
/// The other way round, a small file is refused for a value that starts in
/// the lines below its name ([`assigned_below`]) or is given to it in a way
/// the rule does not read ([`assigned_quoted`]), and a large one is not.
fn readable<'a>(
    rule: &Rule,
    line: &'a str,
    whole: regex::Match<'a>,
    value: regex::Match<'a>,
    large: bool,
) -> Option<&'a str> {
    let v = value.as_str();
    let control = |c: char| c.is_ascii_control();
    match rule.kind {
        "assigned-secret" if large => {
            let (mut odd, mut end) = (0, None);
            for (n, (i, c)) in v.char_indices().enumerate() {
                if control(c) {
                    break;
                }
                odd += usize::from(is_odd(c));
                if n + 1 >= 12 && is_text(odd, n + 1) {
                    end = Some(i + c.len_utf8());
                }
            }
            Some(&v[..end?])
        }
        "url-credentials" if large => {
            let user = whole.start() + whole.as_str().find("://")? + 3;
            let host = line[value.end()..].chars().take(2).map(char::len_utf8);
            let all = &line[user..value.end() + host.sum::<usize>()];
            let odd = all.chars().filter(|c| is_odd(*c)).count();
            (!all.contains(control) && is_text(odd, all.chars().count())).then_some(v)
        }
        _ => Some(v),
    }
}

/// A character that was not UTF-8, or a control character above ASCII,
/// which no text has.
fn is_odd(c: char) -> bool {
    c == char::REPLACEMENT_CHARACTER || c.is_control()
}

/// Whether `n` characters, `odd` of which are [`is_odd`], pass for text: at
/// most one in eight. So a password of 12 to 15 letters can have an umlaut,
/// and one of 16 two. Random bytes, which compressed files look like, then
/// match either rule about once in 7 TB; with one in six it is once in 1 TB,
/// with one in four in 200 GB, and with no limit in 2 GB.
fn is_text(odd: usize, n: usize) -> bool {
    odd * 8 <= n
}

/// Outcome of scanning raw bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanResult {
    /// Findings, if the content was scanned: the first [`MAX_FINDINGS`] of
    /// each severity.
    pub findings: Vec<Finding>,
    /// How many more there were. None is worse than those in `findings`.
    pub more: Count,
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
    found: Found,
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
            found: Found::default(),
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
            let all = Place::default();
            scan_block(&self.rest, all, usize::MAX, [false; 2], &mut self.found);
        }
        let (findings, more) = self.found.finish();
        ScanResult {
            findings,
            more,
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
        let full = self.found.all.full();
        let work = || {
            let mut found = Found::default();
            while let Some((block, at, until)) = blocks.get(next.fetch_add(1, Relaxed)) {
                scan_block(block, *at, *until, full, &mut found);
            }
            found
        };
        let helpers = self.threads.min(blocks.len()).saturating_sub(1);
        let found: Vec<Found> = std::thread::scope(|s| {
            let others: Vec<_> = (0..helpers).map(|_| s.spawn(work)).collect();
            let mut found = vec![work()];
            for h in others {
                found.push(h.join().expect("scan thread panicked"));
            }
            found
        });
        self.at = at;
        self.found.add(found);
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
    let mut found = Found::default();
    scan_block(data, Place::default(), usize::MAX, [false; 2], &mut found);
    let (findings, more) = found.finish();
    ScanResult {
        findings,
        more,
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
#[path = "../tests/growth/mod.rs"]
pub(crate) mod growth;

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

    /// #142: the rule and [`assigned_quoted`] each read these values, from
    /// another name on the line. That is one secret, found once, and hides
    /// no second one.
    #[test]
    fn i142_a_value_that_both_patterns_find_is_one_secret() {
        let (v, w) = (
            concat!("kJ8vQ2xZ", "9mW4pL7n"),
            concat!("Zt5rB1yX", "7cN3hG6d"),
        );
        for (line, from) in [
            (format!("password: secret = \"{v}\""), 11),
            (format!("password: api_key = '{v}'"), 11),
            (format!("secret password = \"{v}\""), 8),
        ] {
            let quoted: Vec<usize> = assigned_quoted(&line).iter().map(|q| q.0 + 1).collect();
            assert_eq!(quoted, [1], "both have to find it: {line}");
            let columns = |l: &str| scan_text(l).iter().map(|f| f.column).collect::<Vec<_>>();
            assert_eq!(columns(&line), [from], "{line}");
            let two = format!("{line}; let password: &str = \"{w}\"");
            assert_eq!(columns(&two), [from, line.len() + 7], "{two}");
        }
    }

    #[test]
    fn finds_known_token_shapes() {
        let pem = format!("-----BEGIN {}PRIVATE KEY-----", "RSA ");
        assert_eq!(kinds(&pem), ["private-key"]);
        assert_eq!(kinds(&fake("AKIA", 16)), ["aws-access-key"]);
        assert_eq!(kinds(&fake("ghp_", 36)), ["github-token"]);
        assert_eq!(kinds(&fake("sk-ant-", 30)), ["anthropic-key"]);
        let host = format!("{}_{}", "sct", "0a1b2c3d".repeat(8));
        for line in [
            host.clone(),
            format!("SC_TOKEN={host}"),
            format!("  \"{host}\","),
        ] {
            assert_eq!(kinds(&line), ["sc-host-token"], "{line}");
        }
        assert!(kinds(&host[..60]).is_empty() && kinds(&format!("{host}ff")).is_empty());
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
            kinds(&format!("password = \"{}\"", "k9#Fq2!zLp0@xW7v")),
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

    /// Lines from ROMA's own repositories that a commit or an import was
    /// refused for, and the like.
    #[test]
    fn code_that_only_leads_to_a_secret_is_not_one() {
        for line in [
            "let webhook_secret = webhook_secret_from_lookup(&get)?;",
            "let secret = webhook_secret_from_lookup(|k| std::env::var(k).ok())?;",
            "let secret = Secret::new(SECRET.to_vec());",
            "let private_key = std::fs::read(&key_path)",
            "        private_key: Secret(private_key),",
            "AppConfig { private_key: app::Secret::new(b\"not a key\".to_vec()), ..ok };",
            "secret := filepath.Join(t.TempDir(), \"outside.txt\")",
            "let access_key = base64::decode_config(&text, URL_SAFE)?;",
            "Agent{Model: DefaultModel, APIKeyEnv: DefaultAPIKeyEnv,",
            "c.Agent.APIKeyEnv = DefaultAPIKeyEnv",
            "DASHBOARD_SECRET_KEY=$(dashboard-server gen-key)   # once; keep it",
            "DASHBOARD_SECRET_KEY=\"$(dashboard-server gen-key)\"",
            "GITHUB_PRIVATE_KEY_FILE=/run/secrets/github-app.pem",
            "private_key_path: \"deploy/keys/server.pem\"",
            "password = os.environ.get(\"PRODUCTION_DB_PASSWORD\", \"\")",
            "private_key = load_private_key(\"deploy/keys/server.pem\", None)",
            "SECRET_KEY = generate_secret_key(32)",
        ] {
            assert!(kinds(line).is_empty(), "{line}");
        }
    }

    /// What looks a little like code but holds the secret itself.
    #[test]
    fn a_secret_in_code_is_still_found() {
        let v = "k9#Fq2!zLp0@xW7v";
        let hex = fake("", 32);
        for line in [
            format!("let private_key = decode_the_key(\"{v}\");"),
            format!("let secret = Secret::new(b\"{hex}\".to_vec());"),
            format!("secret := wrap_secret(first, '{v}')"),
            format!(
                "let secret = Secret::new(\"{}\");",
                ["qwmzkxvb", "plasdfgh"].concat()
            ),
            format!("password = {}(rest", "aB3dE5fG7hJ9"),
            format!("password = {}(rest", "xKqPzRtWbNmL"),
            format!("password = \"{}\"", "Opened(the)DoorNow"),
            format!("password = \"{}\"", "Welcome(home) everyone"),
            format!("password = {}", "Open(theDoorNow)"),
            format!("DB_PASSWORD={}", "MySecretPassword"),
            format!("DB_PASSWORD={}", "$ecretPassword"),
            format!("DB_PASSWORD=$({}", "aB3dE5fG7hJ9"),
            format!("DB_PASSWORD=$(vault-helper decrypt {v})"),
            format!("DB_{}=$(/usr/bin/printf %s '{v}')", "PASSWORD"),
            format!(
                "DB_{}=$(get-secret || echo {})",
                "PASSWORD", "summer-dragon-tiger42"
            ),
            // A default, or a password people or Apple make up.
            format!(
                "password = os.environ.get(\"DB_PASSWORD\", \"{}\")",
                "SuperSecretPassword"
            ),
            format!(
                "password = os.environ.get(\"DB_PASSWORD\", \"{}\")",
                "summer-dragon-tiger42"
            ),
            format!(
                "SECRET_KEY = os.environ.get(\"SECRET_KEY\", \"{}\")",
                "dev-secret-key-change"
            ),
            format!(
                "{} = make_password(\"{}\")",
                "password", "fyksug-qorhev-Zakpyb"
            ),
            format!(
                "{} = make_password(\"{}\")",
                "password", "ABCD-EFGH-IJKL-MNOP"
            ),
            format!(
                "password = {}(`{}`)",
                "decode_password", "summer-dragon-tiger42"
            ),
            // Outside quotes, after a call that is only code.
            format!("password = {}() or {v}", "read_password"),
            format!("password = {}()  # {v}", "read_password"),
            format!("password = {}(value,{v})", "secret_from"),
            format!("password = {}(a,b={v})", "secret_from"),
            format!("DB_{}=$(decode-secret <<<{v})", "PASSWORD"),
            format!(
                "DB_{}=$(get-secret || printf {})",
                "PASSWORD", "summer-dragon-tiger42"
            ),
            // A name that says "file" does not excuse a generated value, or
            // one of small words, and `profile` is not `file`.
            format!("API_KEY_FILE={hex}"),
            format!("API_KEY_FILE={v}"),
            format!("API_KEY_FILE={}", "fyksug-qorhev-Zakpyb"),
            format!("API_KEY_FILE={}", "HorseBatteryStaple"),
            format!("API_KEY_FILE=\"{}\"", "TheSecretPassword"),
            format!("password_profile={}", "TheSecretPassword"),
        ] {
            assert_eq!(kinds(&line), ["assigned-secret"], "{line}");
        }
    }

    /// Code that goes on in the lines below is not read as one, so the line
    /// is refused where a secret could be there.
    #[test]
    fn a_call_that_goes_on_below_is_refused() {
        let v = "k9#Fq2!zLp0@xW7v";
        let get = |name: &str| format!("{name} = os.environ.get(\"DB_PASSWORD\"");
        let read = format!("let {} = std::env::var(\"DB_PASSWORD\")", "password");
        for (line, below) in [
            (
                format!("{} = bytes.fromhex(", "PRIVATE_KEY"),
                format!("    \"{v}\")"),
            ),
            (format!("{},", get("password")), format!("    \"{v}\")")),
            (
                format!("{}, # ) the default", get("password")),
                format!("    \"{v}\")"),
            ),
            (
                format!("{}, \")\" +", get("password")),
                format!("    \"{v}\")"),
            ),
            (
                format!("{}, \")\",", get("password")),
                format!("    \"{v}\")"),
            ),
            (
                format!("{}) \\", get("password")),
                format!("    or \"{v}\""),
            ),
            (format!("{}) or", get("password")), format!("    \"{v}\"")),
            (
                format!("{}).ljust(", get("password")),
                format!("    \"{v}\")"),
            ),
            (
                format!("DB_{}=$(vault-helper decrypt \\", "PASSWORD"),
                format!("    '{v}')"),
            ),
            (read.clone(), format!("    .unwrap_or(\"{v}\".into());")),
            (
                read.clone(),
                format!("    .ok()\n    .unwrap_or(\n        \"{v}\".into());"),
            ),
            (
                read.clone(),
                format!("    .ok()\r\n    .unwrap_or(\"{v}\".into());"),
            ),
        ] {
            let text = format!("{line}\n{below}\n");
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
            // `std::env::var` alone is let through, the rest is refused
            // whatever is below.
            assert_eq!(kinds(&line).is_empty(), line == read, "{line}");
        }
        for below in [
            format!("let other = \"{v}\";"),
            format!("    .context(\"no such variable\")?;\nlet other = \"{v}\";"),
            format!("\n\nlet other = \"{v}\";"),
            format!("// a note\nlet other = \"{v}\";"),
        ] {
            assert!(kinds(&format!("{read}\n{below}\n")).is_empty(), "{below}");
        }
        // Every other way to go on, with nothing said about brackets.
        let call = format!("{} = my_secret_get(a)", "password");
        for between in [
            " +\n",
            " &&\n",
            " ??\n",
            " ?\n",
            " .\n",
            " ..\n",
            " <>\n",
            " %\n",
            " =\n",
            " and\n",
            " if x else\n",
            " || # note\n",
            " // note\n    + ",
            "\n    if prod\n    else ",
            "\n    if prod else ",
            "\n    # locally\n    if prod\n    else ",
            "\n    and ",
            " do\n    ",
            "\n    // ",
            "\n    <> ",
            "\n    - 1\n    - ",
            "\n    * ",
            "\n    unless x\n    ? ",
            "\n    ",
            "[\n",
            " {\n",
            "\n\n    || ",
            "\n    // note\n    || ",
            "\n    # note\n    or ",
        ] {
            let text = format!("{call}{between}\"{v}\"");
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
        let open = format!("{call}.or(b,\n    \"{v}\")");
        assert_eq!(kinds(&open), ["assigned-secret"]);
        let noted = |below: &str| {
            format!(
                "/// `{call}`.\n/// {below}\n{}",
                "/// more words\n".repeat(60)
            )
        };
        assert!(kinds(&noted("A sentence.")).is_empty());
        assert_eq!(kinds(&noted(&format!("|| \"{v}\""))), ["assigned-secret"]);
        for end in ["?", "??", ";", ",", "?;  // a note", " }", "`.", ""] {
            let text = format!("{call}{end}\nlet other = \"{v}\";");
            assert!(kinds(&text).is_empty(), "{text}");
        }
        for below in [
            // The condition is broken over lines itself.
            format!("if is_production(\n    region, account\n)\nelse \"{v}\","),
            format!("if (\n    a[\n        1\n    ]\n) else \"{v}\","),
            // It assigns, but after an operator that is a default.
            format!("|| f(default=\"{v}\")"),
            format!("?: \"{v}\""),
            // A sign in a text, a comment or a condition assigns nothing.
            format!("f(\"a: b = c\", \"{v}\")"),
            format!("f('it\\'s: ', \"{v}\")"),
            format!("f(a, /* it's: b */ \"{v}\")"),
            format!("# it's the default: \"{v}\""),
            format!("f(a ? b: \"{v}\")"),
            // The secret is where the last byte is read, after comments.
            format!("# {}\n\"{v}\"", "a".repeat(500)),
            format!("# {}\nfallback(\"{v}\")", "a".repeat(490)),
            format!("# {}", "a ".repeat(400)),
        ] {
            let text = format!("{call}\n{below}");
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
        // The next statement, whatever it begins with.
        for below in [
            "if password == \"\" {\n\treturn\n}",
            "if not password:\n    pass",
            "else\n    exit",
            "}",
            "- name: other",
            "if f(\n    a\n) {",
            "if (\n    a\n):\n    b",
        ] {
            let text = format!("{call}\n{below}\nother = \"{v}\"\n");
            assert!(kinds(&text).is_empty(), "{text}");
        }
        for other in [
            "other = ",
            "other := ",
            "other: ",
            "a == b, other = ",
            "f(b=",
        ] {
            let text = format!("{call}\n{other}\"{v}\"");
            assert!(kinds(&text).is_empty(), "{text}");
        }
        for other in ["f(", "a == ", "a => ", "a != ", "a <= "] {
            let text = format!("{call}\n{other}\"{v}\"");
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
        // Without quotes, and cut off before it can be told how it begins.
        assert_eq!(kinds(&format!("{call}\n    else {v}")), ["assigned-secret"]);
        let cut = format!("{call}\n{}|| x", " ".repeat(511));
        assert_eq!(kinds(&cut), ["assigned-secret"]);
        for below in [
            format!("{}|| x", " ".repeat(600)),
            format!("    if f(a=1) else \"{v}\""),
            format!("    else \"{}\"", "summer-dragon-tiger42"),
            format!("    .unwrap_or_else(|_| {{\n        log();\n        \"{v}\".into()"),
        ] {
            let text = format!("{call}\n{below}");
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
        // A paragraph of a comment, and a field, end where the next begins.
        assert!(kinds(&noted(&format!("\n/// || \"{v}\""))).is_empty());
        assert!(kinds(&format!("{call},\n    ..other(\"{v}\")")).is_empty());
        let other = format!("{call}\nlet other = {};", "1 + ".repeat(300));
        assert!(kinds(&other).is_empty());
        // Too long a chain to be sure of, in lines or in bytes.
        let trims = |n: usize| format!("{read}\n{}", "    .trim()\n".repeat(n));
        assert!(kinds(&trims(8)).is_empty());
        assert_eq!(kinds(&trims(9)), ["assigned-secret"]);
        let long = |n: usize| format!("{read}\n    .trim(){}\n", " ".repeat(n));
        assert!(kinds(&long(400)).is_empty());
        assert_eq!(kinds(&long(600)), ["assigned-secret"]);
    }

    /// Random hex keys of the usual lengths, 1,000 of each. It missed 190 of
    /// those with 32 characters and 700 of those with 20.
    #[test]
    fn random_hex_is_a_secret() {
        for v in [
            ["0x0a1b2c3d", "0a1b2c3d0a1b2c3d"].concat(),
            ["0a1b2c3d-0a1b", "-2c3d-0a1b-2c3d0a1b2c3d"].concat(),
        ] {
            assert_eq!(kinds(&format!("api_key = \"{v}\"")), ["assigned-secret"]);
        }
        let mut state = 5u64;
        let mut digit = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            char::from_digit((state >> 60) as u32, 16).unwrap()
        };
        for (len, most) in [(16, 20), (20, 10), (24, 5), (32, 0), (40, 0), (64, 0)] {
            let missed = (0..1_000)
                .map(|_| (0..len).map(|_| digit()).collect::<String>())
                .filter(|v| kinds(&format!("api_key = \"{v}\"")).is_empty())
                .count();
            assert!(missed <= most, "{missed} of 1,000 with {len}");
        }
        for no in [
            "deadbeefdeadbeef",
            "deadbeefcafe",
            "20261222104537",
            "000000000000001a",
            "202612222026a",
            "aaaaaaaaaaaaaaaa1111",
        ] {
            assert!(kinds(&format!("api_key = \"{no}\"")).is_empty(), "{no}");
        }
    }

    /// The value is not on the line of its name at all.
    #[test]
    fn a_secret_assigned_in_the_lines_below_is_found() {
        let v = "k9#Fq2!zLp0@xW7v";
        let words = "summer-dragon-tiger42";
        let name = ["pass", "word"].concat();
        let get = "os.environ.get(\"DB_PASSWORD\")";
        for text in [
            format!("{name} = (\n    {get}\n    or \"{v}\"\n)"),
            format!(
                "connect(\n    {name}=(\n        {get}\n        if prod\n        else \"{words}\"\n    ),\n)"
            ),
            format!("{name} = (\n    \"abc\"\n    \"{v}\"\n)"),
            format!("{name} = (\n    get(default=\"{v}\")\n)"),
            format!("{name} = \\\n    \"{v}\""),
            format!("let {name}: &str =\n    \"{v}\";"),
            format!("const {name}: &'static str =\n    \"{v}\";"),
            format!("const {name}: [u8; 32] =\n    hex!(\"{v}\");"),
            format!("let {name}: Map<&str, [u8; 32]> =\n    of(\"{v}\");"),
            format!("{name}: Tuple[str, List[int], int] = (\n    \"{v}\", [1], 2)"),
            format!("let {name}: Map<&'static str, [[u8; 32]; 2]> =\n    of(\"{v}\");"),
            format!("let {name}: Map<Id, Arc<Lock<Vec<Option<u8>>>>> =\n    of(\"{v}\");"),
            format!("{name} = gr\u{fc}n::of(\n    \"{v}\")"),
            format!("{name} =\n    one()\n    or \"{v}\""),
            format!("\"{name}\":\n    \"{v}\""),
            format!("{name}: >-\n  {words}"),
            format!("{name}: |\n  {words}"),
            format!("{name} = \"\"\"\n{words}\n\"\"\""),
            format!("{name} = r\"\"\"\\\n{words}\"\"\""),
            format!("{name}: # db\n\n  # it\n  \"{v}\""),
            format!("{name} = [\n    \"{v}\",\n]"),
            format!("{name} = {{\n    prod ? get() : \"{v}\",\n}}"),
            format!("let {name} = Some(\n    \"{v}\",\n);"),
            format!("let {name} = if prod {{\n    get()\n}} else {{\n    \"{v}\"\n}};"),
            format!("{name} =\n    one()\n    || \"{v}\""),
            format!("{name} = (\n    \"\\\")\"\n    \"{v}\"\n)"),
            format!("{name} = (\n    \"(\"\n    \"\\\"(\"\n    \"{v}\"\n)"),
        ] {
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
        for text in [
            // It says what it is, or the value ends before the secret.
            format!("{name} = one()\n\nother = \"{v}\""),
            format!("{name} = (\n    one()\n)\nother(\"{v}\")"),
            format!("{name} = (\n    \")\"\n)\nother(\"{v}\")"),
            format!("{name} =\n    one()\nother(\"{v}\")"),
            format!("{name}:\nother: \"{v}\""),
            format!("{name}:\n\"other\": \"{v}\""),
            format!("{name} = (\n    # \"{v}\"\n)"),
            // A parameter, and a value with spaces.
            format!("function login({name}: string) {{\n  log(\"{v}\")"),
            format!("{name}: >-\n  Ask the one who runs it for it"),
            format!("{name} =\n    \"deploy/keys/server.pem\""),
            format!("{name}: >-\n  config/production/app-key.pem"),
            format!("{name}: >-\n  {}", "3f9a1c7e"),
            // Too far below to be sure it belongs to the name.
            format!("{name} = (\n{}\"{v}\"", "    a,\n".repeat(8)),
            format!("{name} = (\n{}\"{v}\"", " ".repeat(512)),
        ] {
            assert!(kinds(&text).is_empty(), "{text}");
        }
    }

    /// The value itself, with no quotes, and every sign that gives one.
    #[test]
    fn a_plain_value_and_every_way_to_assign_one_below_is_found() {
        let v = "k9#Fq2!zLp0@xW7v";
        let name = ["pass", "word"].concat();
        for text in [
            format!("{name} =\n  {v}"),
            format!("{name}:\n  {v}"),
            format!("{name}:\n  - {v}"),
            format!("{name}=(\n  {v}\n)"),
            format!("{name}: |-\n  tiger-moon42"),
            format!("{name}: >2\n  {v}"),
            format!("{name}: >\n  {v}"),
            format!("{name}: |+\n  {v}"),
            format!("{name} = '\n{v}'"),
            format!("{name} = `\n{v}`"),
            format!("{name} = // of the shop\n  \"{v}\""),
            format!("{name} == \\\n  \"{v}\""),
            format!("{name} += (\n  \"{v}\"\n)"),
            format!("{name} := \n  \"{v}\""),
            format!("{name} ||=\n  \"{v}\""),
            format!("{name} ??=\n  \"{v}\""),
            format!("{name} ?=\n  \"{v}\""),
            format!("{name} = @\"\n{v}\""),
            format!("{name} = (\"\"\"\nk9(Fq2!zLp0@xW7v\n\"\"\")"),
            format!("{name} = [\n  one(),\n  \"{v}\",\n]"),
            format!("{name} = {{\n  \"{v}\",\n}}"),
            format!("{{ {name}:\n  \"{v}\" }}"),
            format!("f(a, {name}:\n  \"{v}\")"),
            format!("- {name}:\n  \"{v}\""),
            format!("{name} = (\n  get(a, \"{v}\", b=\"0a1b2c3d0a1b2c3d0a1b\")\n)"),
        ] {
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
    }

    #[test]
    fn every_way_to_assign_on_one_line_is_found() {
        let v = "k9#Fq2!zLp0@xW7v";
        let name = ["pass", "word"].concat();
        for sign in [
            "=", ":", "==", ":=", "::=", "=>", "?=", "+=", "||=", "??=", "->", "<-",
        ] {
            let text = format!("x {name} {sign} \"{v}\"");
            let found = scan_text(&text);
            assert_eq!(
                found.iter().map(|f| f.column).collect::<Vec<_>>(),
                [3],
                "{text}"
            );
        }
        for text in [
            format!("let {name}: &str = \"{v}\";"),
            format!("const {name}: [u8; 32] = hex!(\"{v}\");"),
            format!("const {name}: &[u8; 32] = b\"{v}\";"),
            format!("{name}: Tuple[str, List[int], int] = (\"{v}\", [1], 2)"),
            format!("let {name}: Map<&'static str, Vec<u8>> = of(\"{v}\");"),
            format!("let {name}: Map<Vec<u8>, &'a str> = of(\"{v}\");"),
            format!("let {name}: [[u8; 32]; 2] = of(\"{v}\");"),
            format!("let {name}: Map<Id, Map<Id, Vec<u8>>> = of(\"{v}\");"),
            format!("let {name}: Map<Id, Arc<Lock<Vec<Option<u8>>>>> = of(\"{v}\");"),
            format!("let {name}: Map<Id, A<B<C<D<E<Vec<&'a str>>>>>>> = of(\"{v}\");"),
            format!("let {name}: [Arc<Lock<Vec<u8>>>; 32] = of(\"{v}\");"),
            format!("{name}: Dict[str, Dict[str, List[int]], int] = of(\"{v}\")"),
            format!("char \u{e9}{name}[] = \"{v}\";"),
            format!("{name} = gr\u{fc}n::of(\"{v}\")"),
            format!("{name}[gr\u{fc}n] = \"{v}\""),
            format!("var {name} gr\u{fc}n = \"{v}\""),
            format!("const {name}: Option<&'static str> = Some(\"{v}\");"),
            format!("private final String {name}: String = \"{v}\""),
            format!("var {name} string = \"{v}\""),
            format!("char {name}[] = \"{v}\";"),
            format!("char {name}[32] = \"{v}\";"),
            format!("db['{name}'] = '{v}'"),
            format!("db[\"{name}\"] => '{v}'"),
            format!("'{name}' => '{v}',"),
            format!(":{name} => `{v}`"),
            format!("\\\"{name}\\\": \\\"{v}\\\""),
            format!("{name} = b\"{v}\""),
            format!("{name} = u'{v}'"),
            format!("{name} = \"{v}\\0\""),
            format!("{name} = @\"{v}\""),
            format!("{name} = ( \"{v}\" )"),
            format!("{name} = [\"{v}\"]"),
            format!("{name} = str(\"{v}\")"),
            format!("{name} = {{ \"{v}\" }}"),
            format!("define('DB_{name}', '{v}')"),
            format!("set(\"db.{name}\", str(\"{v}\"))"),
            // Cut short by a comma or a semicolon before.
            format!("{name} = \"k9#,Fq2;zLp0@xW7v\""),
            // Not the first name of the line.
            format!("{name}: &str = \"changeme-please-now\", {name}2: &str = \"{v}\""),
        ] {
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
        for text in [
            // One text of a list, and a call that is not about the name.
            format!("[\"{name}\", \"summer-dragon-tiger42\"]"),
            format!("(\"{name}\", \"summer-dragon-tiger42\")"),
            format!("log(\"the {name}\", \"summer-dragon-tiger42\")"),
            format!("{name}: &[u8] = include_bytes!(\"ed25519_test_key.bin\");"),
            format!("{name}: &[u8] = b\"AccessKeyIdentifier\\0\";"),
            format!("{name}: &str = \"changeme-please-now\";"),
            format!("{name}: &str = \"aaaaaaaaaaaaaaaa\";"),
            format!("{name}: &str = data['_summer2dragon_tiger42'];"),
            format!("{name}: &str = data_['_summer2dragon_tiger42'];"),
            format!("{name}: &str = \"dragon::with_wings\";"),
            format!("{name} = ENV[\"#{{scheme}}_proxy_{name}\"]"),
            format!("{name} = [\"tiger-moon-42x\": 1]"),
            format!("{name}s to use \"summer-dragon-tiger42\""),
            // The value of another name.
            format!("f({name}: Vec<u8>, b: Vec<u8> = \"summer-dragon-tiger42\")"),
            format!("{name}: String; b = \"summer-dragon-tiger42\""),
            format!("a {name} <a href=\"https://docs.studio.test/k9Fq2zLp0\">"),
            format!("{name}: &str = \"https://docs.studio.test/k9Fq2zLp0\";"),
        ] {
            assert!(kinds(&text).is_empty(), "{text}");
        }
    }

    /// Forms, and what says what may be typed in them.
    #[test]
    fn a_form_is_no_secret() {
        let name = ["pass", "word"].concat();
        for text in [
            format!("<input type=\"{name}\" autoComplete=\"current-{name}\" required />"),
            format!("<input type='{name}' id='tiger-moon-42x'>"),
            format!("<input type=\"{name}\" name = \"tiger-moon-42x\">"),
            format!("<label for=\"{name}\" class=\"col-form-label2\">"),
            format!("<Field show_{name} className=\"tiger-moon-42x\" />"),
            format!("<%= f.{name}_field :{name}, autocomplete: \"tiger-moon-42x\" %>"),
            format!("error.of(\"{name}\", \"{name}-confirm\")"),
            format!("'{name}Reset' => ['Restablecer_contrase\u{f1}a'],"),
            format!("'{name}Listener' => '/Http/{name}ExtractorInterfaceListener.php',"),
            format!("'/{name}' => 'Php\\\\Http\\\\UserController',"),
            format!("'{name}' => 'required|string|min:8|max:255|confirmed',"),
            format!("'{name}' => 'required|min_length[8]|matches[again]',"),
            format!("'{name}' => ['required_without:token', 'string'],"),
            format!("'{name}' => ['different:old_{name},email'],"),
            format!("const {name} = require(\"@studio/tiger-store\");"),
            format!("{name} = (\n  'required|string|min:8|max:255'\n)"),
        ] {
            assert!(kinds(&text).is_empty(), "{text}");
        }
        for text in [
            format!("'{name}' => 'gr\u{fc}n-k9Fq2zLp0'"),
            format!("'{name}' => 'gr\u{fc}n#tiger-moon'"),
            format!("'{name}' => 'quick-zebra-vow-jumps'"),
            format!("'{name}' => 'k9Fq2zLp0xW7/v.K3'"),
            format!("'{name}' => 'k9Fq2/zLp0xW7v.k'"),
            format!("'{name}' => 'k9#key-Fq2!zLp0'"),
            format!("'{name}' => 'q|zebra|vows|jumpk'"),
            format!("'{name}' => 'k9Fq2|zLp0xW7v'"),
            format!("'{name}' => 'tiger|k9Fq2zLp0xW7v'"),
            format!("'{name}' => 'x|tiger|moon42b'"),
            format!("'{name}' => 'tiger|moon:k9#Fq2!z'"),
            // Like one rule, and like a package.
            format!("'{name}' => 'tiger_moon:zebra_vows'"),
            format!("'{name}' => 'required_without:k9Fq2zLp0'"),
            format!("'{name}' => 'same:k9fq2zlp0xw7v'"),
            format!("'{name}' => 'required_k9Fq2zLp0:token'"),
            format!("'{name}' => '@tiger-moon-zebra.key'"),
            format!("'{name}' => '@k9Fq2/zLp0xW7v.k'"),
        ] {
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
    }

    /// It is no label if it has a digit, and no file if its ending is unusual
    /// or it has characters that names of files do not have.
    #[test]
    fn what_is_only_like_a_label_or_a_file_is_a_secret() {
        let name = ["pass", "word"].concat();
        for v in [
            "tiger-key-42-moon",
            "k9Fq2zLp0xW7v.abc",
            "k9#Fq2!zLp0xW.pem",
        ] {
            let text = format!("'{name}' => '{v}'");
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
    }

    /// An address can be the secret, that of a webhook, and so can what
    /// follows a user's name. In the lines below neither is left out.
    #[test]
    fn an_address_or_a_login_below_its_name_is_found() {
        let name = ["SECRET", "_HOOK"].concat();
        let url = "https://hooks.studio.test/T0AB1CD2E/aB3dE5gH7jK9mN1p";
        for value in [
            format!("env or \"{url}\""),
            format!("\"{url}\"  # prod"),
            format!("f\"{url}\" + x"),
            format!("\"admin:Summer{}\"", "Dragon"),
            format!("get(\"{}.key\")", "k9Fq2zLp0xW7vPq1"),
        ] {
            let text = format!("{name} = (\n    {value}\n)");
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
    }

    /// A key with dots in it is a name; with slashes it names something else.
    #[test]
    fn what_a_key_is_made_of() {
        let v = "k9#Fq2!zLp0@xW7v";
        let name = ["pass", "word"].concat();
        for key in [format!("db.{name}"), format!("db-main_{name}")] {
            let text = format!("{key}:\n  {v}");
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
        assert!(kinds(&format!("\"db/{name}\":\n  \"{v}\"")).is_empty());
    }

    /// Each is, or is like, what other people's code has below such a name.
    #[test]
    fn what_only_describes_a_secret_is_not_one_below_its_name() {
        let v = "k9#Fq2!zLp0@xW7v";
        let digest = "MOzVB3zYOHneyyZRHRZ9+owTzQrSYJ/hHrvb6oObo15PtIgp2r5VPS2o7A1j0hKp4NI==";
        let name = ["pass", "word"].concat();
        for text in [
            // A package is named so, and its digest is below.
            format!("\"node_modules/@x/{name}\": {{\n  \"integrity\": \"sha512-{digest}\"\n}}"),
            format!("\"{name}\": {{\n  \"integrity\": \"sha512-{digest}\"\n}}"),
            // The `:` ends a statement, or is half of a path.
            format!("if user and {name}:\n  headers[\"Authorization\"] = \"{v}\""),
            format!("if {name}:\n  call(\"{v}\")"),
            format!("a ? {name} :\n  \"{v}\""),
            format!("{name}::from(\n  \"{v}\"\n)"),
            format!("{name} => {{\n  call(\"{v}\")\n}}"),
            // Keys, identifiers and the like.
            format!("\"{name}\": {{\n  \"documentation\": \"What it is for.\"\n}}"),
            format!("\"{name}\":{{\n  \"shape\":\"String\",\n  \"max\":2048\n}}"),
            format!("\"{name}\" : {{\n  \"documentation\" : \"<p>What it is.</p>\"\n}}"),
            format!("{name}_fields = [\n  'update_secrets',\n  'projects.secrets',\n]"),
            format!("{name}_names = {{\n  \"MinimalKeyLength\", \"AccessKeyId\"\n}}"),
            format!("{name}MinimumLowerCase:\n  json['{name}MinimumLowerCase'] as int,"),
            format!("{name}_pattern = (\n  '^projects/(?P<project>[^/]+)/secrets$'\n)"),
            format!("{name}_path = (\n  'projects/{{projectsId}}/secrets/{{+secretsId}}'\n)"),
            format!("{name}_path = (\n  '{{authTokensId}}'\n)"),
            format!("{name}_path = [\n  deploy/server.pem,\n]"),
            format!("{name}_tests = dict([\n  {{\"tiger-moon-42x\": 1}},\n])"),
            format!("{name} = \"\"\"\ncreateTime.date():label=CREATED,\n\"\"\""),
            format!("{name} =\n  PrivateKey::from_private_key(&X25519,"),
            format!("{name}:\n  api.v1.namespaces.secrets:"),
            format!("{name}: >-\n  changeme-please-now"),
            format!("{name}: |\n  aaaaaaaaaaaaaaaa"),
            // It has a value, though an empty one.
            format!("{name} = ''\ncall(\"{v}\")"),
            format!("{name} = \"\"\ncall(\"{v}\")"),
        ] {
            assert!(kinds(&text).is_empty(), "{text}");
        }
    }

    #[test]
    fn a_pattern_is_not_a_secret_below_its_name() {
        let name = ["pass", "word"].concat();
        for part in ["(?:a)", "[^/]", "[a-z]", "[A-Z]", "[0-9]"] {
            let text = format!("{name}_pattern = (\n  '^{part}+k9#Fq2!zLp0'\n)");
            assert!(kinds(&text).is_empty(), "{text}");
        }
        let text = format!("{name} = (\n  '^{{}}+k9#Fq2!zLp0'\n)");
        assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
    }

    /// As docs/security/threat-model.md (T8) says: 8 lines and 512 bytes.
    #[test]
    fn the_lines_below_are_read_as_far_as_the_threat_model_says() {
        let v = "k9#Fq2!zLp0@xW7v";
        let name = ["pass", "word"].concat();
        let lines = |n: usize| format!("{name} = (\n{}\"{v}\"", "  a,\n".repeat(n));
        // The value and its quotes are 18 bytes.
        let bytes = |n: usize| format!("{name} = (\n{}\"{v}\"", " ".repeat(n - 18));
        for (text, found) in [
            (lines(7), true),
            (lines(8), false),
            (bytes(512), true),
            (bytes(540), false),
        ] {
            assert_eq!(!kinds(&text).is_empty(), found, "{text}");
        }
        // And the name is looked for in the last 512 bytes of its line.
        let long = format!("{}{name} = (\n\"{v}\"", "é ".repeat(40_000));
        let found = scan_text(&long);
        assert_eq!(
            found.iter().map(|f| f.column).collect::<Vec<_>>(),
            [120_001]
        );
        let note = |n: usize| format!("{name} = ( # {}\n\"{v}\"", "-".repeat(n));
        assert_eq!(kinds(&note(400)), ["assigned-secret"]);
        assert!(kinds(&note(600)).is_empty());
        // The finding is where the name is.
        let found = scan_text(&format!("x\n  let {name} =\n    \"{v}\";"));
        let places: Vec<_> = found.iter().map(|f| (f.line, f.column)).collect();
        assert_eq!(places, [(2, 7)]);
    }

    /// Hex further on in a line, given to a name, hid the one before it.
    #[test]
    fn every_secret_of_a_line_is_asked_about() {
        let v = "k9#Fq2!zLp0@xW7v";
        let name = ["pass", "word"].concat();
        for id in ["0a1b2c3d0a1b2c3d0a1b", "none"] {
            let text = format!("{name} = read_it_from()\n  fallback(\"{v}\", id=\"{id}\")");
            assert_eq!(kinds(&text), ["assigned-secret"], "{text}");
        }
    }

    /// `a: "..."` gives a name the text; the rest does not.
    #[test]
    fn what_assigns() {
        for yes in [
            "a = ",
            "a: ",
            "\"a\":",
            "a = f(b, ",
            "f(a=",
            "f(b, a = ",
            "a += ",
            "'#' + a = ",
            "\"//\", a: ",
            "x#y: ",
            "a : ",
            "\"a\":\"",
            "# it's a = ",
            "// it's a = ",
        ] {
            assert!(assigns(yes), "{yes}");
        }
        for no in [
            "",
            "f(a=1, ",
            "a == ",
            "a != ",
            "a <= ",
            "a >= ",
            "a => ",
            "a =~ ",
            "a = 1; ",
            "f(a = 1) + ",
            "\"a = \" + ",
            "\"\\\" a = \" + ",
            "a ? b : ",
            "a::b(",
            "# note: ",
            "* note: ",
            "  : ",
            "f() # its: ",
            "f() // its: ",
            "f() # it's: ",
            "f() // it's: ",
            "f() /* it's: ",
        ] {
            assert!(!assigns(no), "{no}");
        }
    }

    #[test]
    fn what_is_a_key_and_what_is_code() {
        let key = |line: &str| is_key(line, line.find('x').unwrap());
        for yes in [
            "\"x\": 1",
            "{ 'x' : 1",
            "{a: 1, \"x\": 1",
            "f(\"x\": 1",
            "[\"x\": 1",
        ] {
            assert!(key(yes), "{yes}");
        }
        for no in ["x: 1", "a ? \"x\" : b", "\"x\", b: 1", "é\"x\"", "\"x: 1"] {
            assert!(!key(no), "{no}");
        }
        for yes in [
            "projects.secrets",
            "client_secret",
            "AccessKeyId",
            "passwordMinimumLowerCaseLetters",
            "a.b,",
            "name:",
            "createTime.date():label=CREATED",
            "read_it(name)",
        ] {
            assert!(is_code(yes), "{yes}");
        }
        for no in [
            "summer-dragon-tiger42",
            "correcthorsebatterystaple",
            "summer_dragon7",
            "wFqzLpxWvQkRt",
            "k9Fq2zLp0xW7(",
        ] {
            assert!(!is_code(no), "{no}");
        }
    }

    #[test]
    fn what_counts_as_words() {
        let all = "/._-:~${}";
        for yes in [
            "",
            "a",
            "ab",
            "readKeyFile",
            "DefaultAPIKeyEnv",
            "sha256",
            "A_B",
            "32",
            "x/y.z",
        ] {
            assert!(is_words(yes, all), "{yes}");
        }
        for no in [
            "sha25600",              // five digits
            "a1b",                   // a digit between letters
            "readFileABCDEName",     // five capitals together
            "readMeFile",            // one small letter in a hump
            "abcdefghijklmnopqrstu", // 21 letters
            "123",
            "a b",
        ] {
            assert!(!is_words(no, all), "{no}");
        }
        for yes in [
            "DB_PASSWORD",
            "deploy/app.pem",
            "./keys",
            "../../test-ca/rsa-2048/end.key",
            "server.pem",
            "projects/{projectsId}/secrets",
            "projects/{+a.b()}/secrets",
        ] {
            assert!(is_place(yes), "{yes}");
        }
        for no in [
            "summer-dragon",
            "db_password",
            "wordy/words",
            "summer.dragon",
            "DBPASSWORD",
            "./k9#Fq2!zLp0",
            "a/{k9#Fq2!zLp0}",
        ] {
            assert!(!is_place(no), "{no}");
        }
        for (name, w, is) in [
            ("KEY_FILE", "file", true),
            ("keyFile", "file", true),
            ("key-file", "file", true),
            ("profile", "file", false),
            ("KEYFILE", "file", false),
            ("ile", "file", false),
            ("ключenv", "env", false),
        ] {
            assert_eq!(ends_with_word(name, w), is, "{name}");
        }
    }

    /// In a file over 8 MiB the same code is still refused (docs/design.md).
    #[test]
    fn a_large_file_is_judged_without_looking_at_code() {
        let mut found = Found::default();
        let place = Place {
            large: true,
            ..Place::default()
        };
        let line = b"let webhook_secret = webhook_secret_from_lookup(&get)?;";
        scan_block(line, place, usize::MAX, [false; 2], &mut found);
        assert_eq!(found.finish().0.len(), 1);
    }

    /// A line of calls is read once, not once for each: four times the line
    /// takes about four times as long. It took 35 s for 1 MB.
    #[test]
    fn a_line_full_of_calls_takes_time_in_line_with_its_length() {
        const N: usize = 4_000;
        // Put together from parts: this repository scans itself.
        let secret = ["sec", "ret="].concat();
        for unit in [
            "@abcdef(ghijklm \"",
            "@abcdef(ghijklm \"ab\" ",
            "@$(abcdefghijkl ab ",
            "@abcdefghijkl( ",
            "@abcdefghijkl() ",
            "@abcdefghijkl(')' ",
            ".@abcdefghijkl()\n",
            "@\n",
            "@(",
            "@a: ",
        ] {
            let unit = unit.replace('@', &secret);
            // Spaces at the end were read again for each call.
            let line = |n: usize| unit.repeat(n) + &" ".repeat(unit.len() * n);
            let (one, four) = (line(N), line(N * growth::STEP));
            growth::assert_linear(
                &unit,
                std::time::Duration::from_secs(20),
                || _ = std::hint::black_box(scan_text(&one)),
                || _ = std::hint::black_box(scan_text(&four)),
            );
        }
    }

    /// Generated secrets are not taken for code, whatever they are given to
    /// and with or without quotes. With `SC_SCAN_ROUNDS=100000` 23 of
    /// 1.6 million are, all of them letters with no digit, in the lines below.
    #[test]
    fn a_generated_secret_is_not_taken_for_code() {
        let mut state = 11u64;
        let mut pick = |n: usize| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((state >> 33) as usize) % n
        };
        let printable: Vec<u8> = (b'!'..=b'~').filter(|b| !b"\"',;<".contains(b)).collect();
        let alphabets: [&[u8]; 4] = [
            b"0123456789abcdef",
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
            &printable,
        ];
        let rounds: usize = std::env::var("SC_SCAN_ROUNDS").map_or(5_000, |n| n.parse().unwrap());
        let mut lost = Vec::new();
        for alphabet in alphabets {
            for _ in 0..rounds {
                let n = 16 + pick(25);
                let v: String = (0..n)
                    .map(|_| alphabet[pick(alphabet.len())] as char)
                    .collect();
                if is_placeholder(&v) || entropy(&v) < entropy_floor(3.5, &v) {
                    continue;
                }
                for line in [
                    format!("password = {v}"),
                    format!("API_KEY_FILE: \"{v}\""),
                    format!("let secret = Secret::new(\"{v}\");"),
                    format!("password = (\n    \"{v}\"\n)"),
                ] {
                    if !kinds(&line).contains(&"assigned-secret") {
                        lost.push(line);
                    }
                }
            }
        }
        assert!(
            lost.is_empty(),
            "{} lost: {:?}",
            lost.len(),
            &lost[..lost.len().min(9)]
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
        for k in ["approver", "queuer"] {
            let k = format!("sc-{k}-key-v1:{}", "ab".repeat(32));
            assert_eq!(kinds(&k), ["sc-vault-key"]);
        }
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
            let mut out: Vec<Finding> = Vec::new();
            let mut below = data;
            for (li, line) in text.lines().enumerate() {
                let end = below.iter().position(|b| *b == b'\n');
                below = end.map_or(&[][..], |e| &below[e + 1..]);
                for rule in rules() {
                    let before = out.len();
                    let mut values = Vec::new();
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
                                "assigned-secret" => {
                                    let at = caps.get(g).unwrap().start();
                                    let key = &line[whole..at];
                                    !is_assigned_secret(line, key, at, v, &mut Rest::default())
                                }
                                _ => {
                                    is_placeholder(v)
                                        || entropy(v) < entropy_floor(rule.min_entropy, v)
                                }
                            };
                            if fine {
                                continue;
                            }
                        }
                        values.extend(
                            rule.value_group
                                .and_then(|g| caps.get(g))
                                .map(|v| v.range()),
                        );
                        out.push(Finding {
                            kind: rule.kind,
                            line: li + 1,
                            column: whole + 1,
                            severity: rule.severity,
                        });
                    }
                    if rule.kind == "assigned-secret" {
                        let mut names: Vec<_> = out.drain(before..).map(|f| f.column - 1).collect();
                        more_assigned(line, Some(below), &values, &mut names);
                        out.extend(names.into_iter().map(|at| Finding {
                            kind: rule.kind,
                            line: li + 1,
                            column: at + 1,
                            severity: rule.severity,
                        }));
                    }
                }
            }
            out.sort_by_key(|f| (f.line, f.column));
            out
        }
    }

    /// T351: a mail cuts it after 76 characters, some chats much earlier.
    #[test]
    fn t351_an_invite_is_found_however_it_was_cut_into_lines() {
        let whole = format!("{}{}.", crate::hosts::INVITE, "0123456789abcdef".repeat(40));
        for width in [24, 30, 60, 76, 78, whole.len()] {
            for quote in ["", "> ", "    "] {
                let lines: Vec<String> = whole
                    .as_bytes()
                    .chunks(width)
                    .map(|l| format!("{quote}{}", String::from_utf8_lossy(l)))
                    .collect();
                let found = scan_text(&lines.join("\n"));
                assert_eq!(
                    found.first().map(|f| f.kind),
                    Some("sc-host-invite"),
                    "{width}"
                );
            }
        }
        for no in ["sc-invite-v1:", "`sc-invite-v1:<text>`"] {
            assert!(scan_text(no).is_empty(), "{no}");
        }
    }

    /// Each secret of a line is found, whatever way it is given to its name.
    /// One secret under two names is one.
    #[test]
    fn every_secret_of_a_line_is_found() {
        let (a, b) = ("k9#Fq2!zLp0@xW7v", "Tz7kQw93LmXv2Rb8");
        for (line, want) in [
            (format!("password = '{a}'; api_key: &str = \"{b}\""), 2),
            (format!("api_key: &str = \"{b}\"; password = '{a}'"), 2),
            (
                format!("f(\"password\", \"{a}\", g(\"api_key\", \"{b}\"))"),
                2,
            ),
            (
                format!("password => '{a}', secret => '{b}', pwd = '{a}'"),
                3,
            ),
            (format!("password = env.get(\"DB_PASSWORD\", \"{a}\")"), 1),
            (
                format!("password = env.get(\"DB_PASSWORD\", \"{a}\"); set(\"api_key\", \"{b}\")"),
                2,
            ),
            (format!("password = '{a}'; set(\"api_key\", \"{b}\")"), 2),
        ] {
            assert_eq!(kinds(&line), vec!["assigned-secret"; want], "{line}");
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
            format!("{}:0:0:4:5:6:7:8", "fe80"),
            format!("::{}:2:3", "fe80"),
            format!("{}:2:3::", "fe80"),
            format!("{}::2:3", "fe80"),
            "12:34:56".into(),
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
            let text = String::from_utf8_lossy(&data);
            for f in &whole.findings {
                // What needs the lines below is lost at the end of a block.
                // Only large files are cut, and there no such thing is
                // looked for; here it is, to test the rest.
                let line = text.lines().nth(f.line - 1).unwrap_or_default();
                if f.kind == "assigned-secret" && !kinds(line).contains(&f.kind) {
                    continue;
                }
                proptest::prop_assert!(cut.contains(&at(f)), "{:?} not in {:?}", f, cut);
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2000))]

        /// The one pass for addresses finds what the rule itself finds,
        /// also around digits outside ASCII and bytes that are no text, and
        /// where a match may start and must stop.
        #[test]
        fn addresses_are_those_of_the_rule(
            parts in proptest::collection::vec(
                proptest::sample::select(vec![
                    &b"1"[..], b"9", b"25", b"127", b"203", b"256", b"0", b"1234",
                    b".", b".", b".", b".", b".", b".", b".", b"8.8.4.4", b"1.2.3",
                    b"x", b"_", b" ", b"\n", b"-", b"\xFF", b"\xD9", b"\xC3\xA9",
                    "\u{663}".as_bytes(), "\u{E9}".as_bytes(), "\u{2026}".as_bytes(),
                ]),
                0..40,
            ),
            from in 0usize..12,
            until in 0usize..90,
        ) {
            let data = parts.concat();
            let rule = &rules()[IPV4];
            let mut all = Vec::new();
            addresses(&data, 0, usize::MAX, |s| all.push(s));
            let mut place = Position::new(&data, Place::default());
            let found: Vec<_> = all.iter().map(|s| place.finding(rule, *s)).collect();
            let mut want = plain::scan(&data);
            want.retain(|f| f.kind == "ipv4-address");
            proptest::prop_assert_eq!(&found, &want);
            // The parts of a long line: each starts and stops anywhere a
            // character does.
            let line = data.split(|b| *b == b'\n').next().unwrap();
            let cut = |n: usize| char_start(line, n.min(line.len()));
            let (from, until) = (cut(from), cut(until));
            if std::str::from_utf8(line).is_ok() {
                let text = std::str::from_utf8(line).unwrap();
                let mut want = matches_in(rule, text, from, false, None);
                want.retain(|s| *s < until);
                let mut got = Vec::new();
                addresses(line, from, until, |s| got.push(s));
                proptest::prop_assert_eq!(got, want);
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4000))]

        /// No IPv6 address lacks its trigger, whatever its groups are and
        /// wherever its `::` is.
        #[test]
        fn no_ipv6_address_lacks_its_trigger(
            parts in proptest::collection::vec(
                proptest::sample::select(vec![
                    "1", "fe80", "a", "0", "12345", ":", ":", ":", ":", "::", "[", "]", " ", "g",
                ]),
                0..24,
            ),
        ) {
            let text = parts.concat();
            proptest::prop_assert_eq!(plain::scan(text.as_bytes()), scan_text(&text));
        }
    }

    /// A piece of a long line that starts after a letter outside ASCII still
    /// knows it: an address does not start inside a word.
    #[test]
    fn an_address_knows_what_the_piece_before_ended_with() {
        for (before, found) in [
            ("\u{E9}", false),
            ("\u{2026}", true),
            ("x", false),
            ("-", true),
        ] {
            let line = format!("{before}{}.9.8.7", 10);
            let mut got = Vec::new();
            addresses(line.as_bytes(), before.len(), usize::MAX, |s| got.push(s));
            assert_eq!(got.len(), usize::from(found), "{line}");
        }
    }

    /// Past [`MAX_FINDINGS`] of a severity the rest are counted, not kept;
    /// the first are the ones named, and a secret after a million warnings
    /// is still named. However the contents arrive.
    #[test]
    fn a_flood_of_findings_is_cut_but_hides_none() {
        let ip = format!("{}.9.8.7", 10);
        let key = fake("AKIA", 16);
        // Lines of one address, one line of all, and with another trigger.
        for (sep, n) in [
            ("\n", 3000),
            (" ", 3000),
            (" 1:2:3 ::1\n", 3000),
            ("\n", 1_200_000),
        ] {
            for at_end in [true, false] {
                let flood = format!("{ip}{sep}").repeat(n);
                let text = if at_end {
                    format!("{flood}\n{key}\n{key}")
                } else {
                    format!("{key}\n{key}\n{flood}")
                };
                let lines = flood.matches('\n').count();
                let mut s = Scanner::new(3);
                for p in text.as_bytes().chunks(700_001) {
                    s.feed(p);
                }
                for r in [scan_bytes(text.as_bytes()), s.finish()] {
                    let of = |s: Severity| -> Vec<&Finding> {
                        r.findings.iter().filter(|f| f.severity == s).collect()
                    };
                    let (warn, block) = (of(Severity::Warn), of(Severity::Block));
                    assert_eq!((warn.len(), r.more.warn), (MAX_FINDINGS, n - MAX_FINDINGS));
                    let first = if at_end { lines + 2 } else { 1 };
                    let places: Vec<_> = block.iter().map(|f| (f.line, f.column)).collect();
                    assert_eq!(places, [(first, 1), (first + 1, 1)]);
                    let at = if at_end { 1 } else { 3 };
                    for (i, f) in warn.iter().enumerate() {
                        let want = if lines == 0 {
                            (at, 1 + i * (ip.len() + 1))
                        } else {
                            (at + i, 1)
                        };
                        assert_eq!((f.line, f.column), want);
                    }
                    assert!(r.findings.is_sorted_by_key(|f| (f.line, f.column)));
                }
            }
        }
        // One line, longer than a block: its pieces overlap, and nothing in
        // the overlap counts twice.
        let n = MAX_SCAN / (ip.len() + 1) + 200_000;
        let r = scan_bytes(format!("{ip} ").repeat(n).as_bytes());
        assert_eq!(
            (r.findings.len(), r.more.warn),
            (MAX_FINDINGS, n - MAX_FINDINGS)
        );
        // A block holds no more findings than can be named, or none when
        // there are enough already.
        for (full, kept) in [(false, MAX_FINDINGS), (true, 0)] {
            let mut found = Found::default();
            let block = format!("{ip}\n{key}\n").repeat(MAX_FINDINGS + 5);
            let all = Place::default();
            scan_block(block.as_bytes(), all, usize::MAX, [full; 2], &mut found);
            assert_eq!(found.hits.len(), 2 * kept);
            assert_eq!(found.all.total(), 2 * (MAX_FINDINGS + 5));
        }
        // Secrets are cut and counted too.
        let r = scan_bytes(format!("{key}\n").repeat(1001).as_bytes());
        assert_eq!(
            (r.findings.len(), r.more.block, r.more.total()),
            (1000, 1, 1)
        );
    }

    /// In a file over [`MAX_SCAN`] an assignment gets the verdict it gets in
    /// a small one, whatever stands around the `=` or `:`, and also when a
    /// few bytes are Latin-1. Values with bytes no text has are the only
    /// ones on the line of the name that differ.
    #[test]
    fn a_large_file_gets_the_verdict_of_a_small_one() {
        // A fixed sequence, so a failure can be run again.
        let mut state = 7u64;
        let mut pick = |n: usize| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((state >> 33) as usize) % n
        };
        let keys = [
            "password",
            "\"password\"",
            "API_KEY",
            "db_pwd",
            "'secret'",
            "x-api-key",
            "\tpasswd",
            "client_secret_2",
            "Access-Token",
            "PRIVATE_KEY",
            "pa\u{17F}\u{17F}word",
            "user",
        ];
        let gaps = [
            "", " ", "\t", "\t\t", "  \t ", "\r", "\x0b", "\x0c", "\u{A0}", "\u{85}",
        ];
        let ops = ["=", ":", ":=", "::=", "?=", "==", ": ", ":\t", " -> "];
        let quotes = ["", "\"", "'"];
        let ends = [
            "\n",
            "\r\n",
            "\t# note\n",
            "\u{85}\n",
            ",\n",
            ";\n",
            "\t\r\n",
        ];
        let plain: Vec<char> = (33u8..127).map(char::from).collect();
        let mut lines: Vec<Vec<u8>> = Vec::new();
        let mut latin = 0;
        while lines.len() < 4000 {
            let mut line = Vec::new();
            let url = pick(5) == 0;
            let q = quotes[pick(3)];
            if url {
                line.extend(format!("{}db://us\u{E9}r{}:", gaps[pick(10)], pick(99)).bytes());
            } else {
                for part in [
                    keys[pick(12)],
                    gaps[pick(10)],
                    ops[pick(9)],
                    gaps[pick(10)],
                    q,
                ] {
                    line.extend(part.bytes());
                }
            }
            let n = 3 + pick(28);
            for _ in 0..n {
                line.extend(plain[pick(94)].to_string().bytes());
            }
            // At most one in eight of the shortest value that counts.
            if pick(3) == 0 && n >= 12 {
                let k = line.len() - 1 - pick(n);
                if line[k].is_ascii_alphanumeric() && line[k + 1..].iter().all(|b| *b != b'@') {
                    line[k] = 0xE4 + pick(20) as u8;
                    latin += 1;
                }
            }
            line.extend(if url { "@host/x\n" } else { q }.bytes());
            line.extend(ends[pick(7)].bytes());
            lines.push(line);
        }
        assert!(latin > 500);
        let kinds = |r: &ScanResult, line: usize| -> Vec<(&str, usize)> {
            let on = r.findings.iter().filter(|f| f.line == line);
            on.map(|f| (f.kind, f.column)).collect()
        };
        let pad = b"nothing to see on this line\n".repeat(MAX_SCAN / 28 + 1);
        let before = count_lines(&pad);
        let assigned = rules().iter().find(|r| r.kind == "assigned-secret");
        let assigned = assigned.unwrap();
        let mut found = 0;
        for some in lines.chunks(500) {
            let mut large = pad.clone();
            large.extend(some.concat());
            let large = scan_bytes(&large);
            let mut at = before;
            for line in some {
                let small = scan_bytes(line);
                for i in 1..=count_lines(line) {
                    let want = kinds(&small, i);
                    found += want.len();
                    let line = String::from_utf8_lossy(line);
                    // Only a small file is searched for this.
                    if !assigned.re.is_match(&line) && !assigned_quoted(&line).is_empty() {
                        assert!(kinds(&large, at + i).is_empty(), "{line:?}");
                        continue;
                    }
                    assert_eq!(kinds(&large, at + i), want, "{line:?}");
                }
                at += count_lines(line);
            }
        }
        // Not only lines that nothing is found in, nor only the others.
        assert!((1000..3500).contains(&found), "{found}");
    }

    /// What a large file is let through with, and what not.
    #[test]
    fn a_large_file_is_let_through_only_with_bytes_no_text_has() {
        let pad = "nothing to see on this line\n".repeat(MAX_SCAN / 28 + 1);
        let found = |line: &[u8]| {
            let small = scan_bytes(line).findings.len();
            assert_eq!(small, 1, "{:?}", String::from_utf8_lossy(line));
            let large = scan_bytes(&[pad.as_bytes(), line].concat());
            large.findings.len() == 1
        };
        // (In parts, or this file would look like one that holds secrets.)
        let pw = |v: &[u8]| [b"pass", &b"word="[..], v].concat();
        let url = |u: &[u8], v: &[u8], h: &[u8]| [b"db:/", &b"/"[..], u, b":", v, b"@", h].concat();
        for (line, counts) in [
            (pw(b"k9#Fq2!zLp0@"), true),
            (pw(b"k9#Fq2!zL\xFC0@"), true),
            (pw(b"k9#F\xE4q2!zL\xFC0@"), false),
            (pw(b"k9#F\xE4q2!zL\xFC0@Wx7v"), true),
            // Text for long enough, then garbage; and the other way round.
            (pw(b"k9#Fq2!zLp0@\x01\x02\xFF\xFE\xFD"), true),
            (pw(b"k9#Fq2!zLp0\x01@k9#Fq2!zLp0"), false),
            (pw(b"\xFF\xFE\xFD\x99k9#Fq2!zLp0@"), false),
            (url(b"adm", b"Zq8!", b"h"), true),
            (url(b"adm", b"Z\xFC8!", b"h"), true),
            (url(b"\xE4dm", b"Z\xFC8!", b"h"), false),
            (url(b"a\x01m", b"Zq8!", b"h"), false),
            (url(b"adm", b"Z\x7F8!", b"h"), false),
            (url(b"adm", b"Zq8!", b"\x02h"), false),
            // What follows the host's first character does not matter.
            (url(b"adm", b"Zq8!", b"h\x02\xFF\xFF\xFF\xFF"), true),
        ] {
            assert_eq!(found(&line), counts, "{:?}", String::from_utf8_lossy(&line));
        }
    }

    /// Two pieces of a long line share more than the longest secret: a token
    /// of 4,000 characters is found whole wherever a piece ends in it, once.
    #[test]
    fn a_long_secret_in_a_long_line_is_not_cut() {
        let part = |n| fake("eyJ", n);
        let token = format!("{}.{}.{}", part(30), part(3_900), part(40));
        for before in [1, 100, 2_000, token.len() - 1] {
            let mut line = vec![b' '; MAX_SCAN + 3 * BLOCK];
            let at = BLOCK - before;
            line[at..at + token.len()].copy_from_slice(token.as_bytes());
            let r = scan_bytes(&line);
            let found: Vec<_> = r.findings.iter().map(|f| (f.kind, f.column)).collect();
            assert_eq!(found, [("jwt", at + 1)], "{before} before the cut");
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

        // An address too, which has a search of its own.
        let ip = format!("{}.9.8.7", 10);
        let mut long = vec![b' '; MAX_SCAN + 3 * BLOCK];
        long[MAX_SCAN + BLOCK..][..ip.len()].copy_from_slice(ip.as_bytes());
        assert_eq!(places(scan_bytes(&long)), [(1, MAX_SCAN + BLOCK + 1)]);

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
