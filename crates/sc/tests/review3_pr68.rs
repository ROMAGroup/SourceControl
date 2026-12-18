//! Third independent review of PR #68 (dots and slashes spelled as `[...]`
//! classes), at 99073e2. A differential fuzz: every `private` or `never`
//! rule the policy accepts must make some storable path non-public. The
//! truth for each `[...]` class is globset itself (the class built alone,
//! with the rule's options), not the form check under review. Reviewer:
//! session_01DUMY7qJmiPqCuD2WcNxBdU.
//!
//! `cargo test --release -p sc --test review3_pr68 -- --ignored --nocapture`
//! runs the long fuzz; the short one runs with the rest of the tests.

use globset::GlobBuilder;
use sc::policy::{Class, Policy};
use unicode_normalization::UnicodeNormalization;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())]
    }
}

const LITERALS: &[char] = &[
    'a', 's', 'k', 'K', 'e', 'c', 'o', 'n', '.', '.', '.', '-', '~', '1', ';', '`', '!', ']', 'é',
    '\u{301}', '\u{30a}', '\u{338}', '\u{212a}', '\u{212b}', '\u{37e}', '\u{1fef}', '\u{17f}',
    '\u{131}', '=',
];

const CLASS_CHARS: &[char] = &[
    'a',
    'A',
    'k',
    'K',
    's',
    'z',
    'e',
    '.',
    '.',
    '.',
    '/',
    '/',
    '-',
    ']',
    '[',
    '{',
    ',',
    '}',
    '*',
    '?',
    ':',
    ';',
    '`',
    '~',
    ' ',
    '!',
    '^',
    '0',
    '9',
    '@',
    '\u{0}',
    '\u{1f}',
    '\u{7f}',
    '\u{80}',
    'é',
    '\u{301}',
    '\u{30a}',
    '\u{212a}',
    '\u{2100}',
    '\u{37e}',
    '\u{1fef}',
    '\u{17f}',
    '\u{131}',
    '\u{200b}',
    '\u{10ffff}',
    '<',
    '=',
    '>',
    '\u{338}',
];

fn gen_class(r: &mut Rng) -> String {
    let mut s = String::from("[");
    match r.below(4) {
        0 => s.push('!'),
        1 => s.push('^'),
        _ => {}
    }
    for _ in 0..1 + r.below(4) {
        s.push(r.pick(CLASS_CHARS));
        if r.below(3) == 0 {
            s.push('-');
            s.push(r.pick(CLASS_CHARS));
        }
    }
    s.push(']');
    s
}

fn gen_atom(r: &mut Rng, depth: usize) -> String {
    match r.below(20) {
        0..=9 => r.pick(LITERALS).to_string(),
        10..=14 => gen_class(r),
        15 => "*".into(),
        16 => "?".into(),
        _ if depth < 2 => {
            let mut s = String::from("{");
            let n = 1 + r.below(3);
            for i in 0..n {
                if i > 0 {
                    s.push(',');
                }
                for _ in 0..r.below(3) {
                    if r.below(5) == 0 {
                        s.push('/');
                    }
                    s.push_str(&gen_atom(r, depth + 1));
                }
            }
            s.push('}');
            s
        }
        _ => r.pick(LITERALS).to_string(),
    }
}

fn gen_rule(r: &mut Rng) -> String {
    let mut s = String::new();
    if r.below(5) == 0 {
        s.push('/');
    }
    let parts = 1 + r.below(3);
    for p in 0..parts {
        if p > 0 {
            s.push('/');
        }
        for _ in 0..1 + r.below(3) {
            s.push_str(&gen_atom(r, 0));
        }
    }
    match r.below(4) {
        0 => s.push_str("/**"),
        1 => s.push('/'),
        _ => {}
    }
    s
}

/// The `]` closing a class opened at `b[open]`, as globset reads it.
fn class_end(b: &[char], open: usize) -> Option<usize> {
    let mut i = open + 1;
    if matches!(b.get(i), Some('!' | '^')) {
        i += 1;
    }
    if b.get(i) == Some(&']') {
        i += 1;
    }
    (i..b.len()).find(|&k| b[k] == ']')
}

/// Candidate one-character strings for testing a class: printable ASCII and
/// a few others.
fn class_pool() -> Vec<char> {
    let mut v: Vec<char> = (0x01u8..=0x7f).map(char::from).collect();
    v.extend(['é', 'å', 'Å', 'ſ', 'ı', '\u{212a}', '≮']);
    v
}

/// What one class can match, by asking globset about each candidate.
fn class_oracle(body: &str, ci: bool, pool: &[char]) -> Vec<String> {
    let Ok(g) = GlobBuilder::new(&format!("[{body}]"))
        .literal_separator(true)
        .case_insensitive(ci)
        .build()
    else {
        return vec![];
    };
    let m = g.compile_matcher();
    pool.iter()
        .map(|c| c.to_string())
        .filter(|c| m.is_match(c))
        .collect()
}

/// Candidate strings for a token sequence; each entry is a list of options.
fn tokens(s: &[char], ci: bool, pool: &[char]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            '*' if s.get(i + 1) == Some(&'*') => {
                out.push(vec!["".into(), "q".into(), "q/q".into(), "q/".into()]);
                i += 2;
                continue;
            }
            '*' => out.push(vec!["".into(), "q".into(), ".".into(), "q.q".into()]),
            '?' => out.push(vec!["q".into(), ".".into()]),
            '[' => {
                if let Some(e) = class_end(s, i) {
                    let body: String = s[i + 1..e].iter().collect();
                    let mut opts = class_oracle(&body, ci, pool);
                    if opts.is_empty() {
                        opts.push("\u{1}".into()); // matches nothing storable
                    }
                    out.push(opts);
                    i = e + 1;
                    continue;
                }
                out.push(vec!["[".into()]);
            }
            '{' => {
                // Matching `}` with nesting and classes; split top-level `,`.
                let mut depth = 0;
                let mut j = i + 1;
                let mut starts = vec![i + 1];
                let mut close = None;
                while j < s.len() {
                    match s[j] {
                        '[' => {
                            if let Some(e) = class_end(s, j) {
                                j = e;
                            }
                        }
                        '{' => depth += 1,
                        '}' if depth > 0 => depth -= 1,
                        ',' if depth == 0 => starts.push(j + 1),
                        '}' => {
                            close = Some(j);
                            break;
                        }
                        _ => {}
                    }
                    j += 1;
                }
                if let Some(c) = close {
                    let mut ends: Vec<usize> = starts[1..].iter().map(|&k| k - 1).collect();
                    ends.push(c);
                    let mut opts = Vec::new();
                    for (a, b) in starts.iter().zip(ends) {
                        let alt = &s[*a..b];
                        if alt.is_empty() {
                            continue; // globset drops empty alternates
                        }
                        opts.extend(expand(&tokens(alt, ci, pool), 64));
                    }
                    if opts.is_empty() {
                        opts.push(String::new());
                    }
                    out.push(opts);
                    i = c + 1;
                    continue;
                }
                out.push(vec!["{".into()]);
            }
            c => out.push(vec![c.to_string()]),
        }
        i += 1;
    }
    out
}

/// Every combination, or a deterministic sample of `cap` of them.
fn expand(toks: &[Vec<String>], cap: usize) -> Vec<String> {
    let total: f64 = toks.iter().map(|t| t.len() as f64).product();
    if total <= cap as f64 {
        let mut acc = vec![String::new()];
        for t in toks {
            acc = acc
                .iter()
                .flat_map(|a| t.iter().map(move |b| format!("{a}{b}")))
                .collect();
        }
        return acc;
    }
    let mut r = Rng(0x9e37_79b9_7f4a_7c15 ^ toks.len() as u64);
    let mut out = Vec::new();
    // Each option of each token at least once, the rest random.
    for (k, t) in toks.iter().enumerate() {
        for opt in t {
            let mut s = String::new();
            for (m, u) in toks.iter().enumerate() {
                if m == k {
                    s.push_str(opt);
                } else {
                    s.push_str(&u[r.below(u.len())]);
                }
            }
            out.push(s);
        }
    }
    while out.len() < cap {
        out.push(toks.iter().map(|u| u[r.below(u.len())].clone()).collect());
    }
    out
}

fn is_format_char(c: char) -> bool {
    sc::text::is_format_char(c)
}

fn unstorable_char(c: char) -> bool {
    c == '\\' || c == ':' || c.is_control() || is_format_char(c)
}

/// The same test as `repo::bad_component`.
fn bad_component(c: &str) -> bool {
    if c.is_empty() || c == "." || c == ".." || c.ends_with('.') || c.ends_with(' ') {
        return true;
    }
    let lower = c.to_ascii_lowercase();
    if lower == ".sc" || lower == ".git" {
        return true;
    }
    let b = lower.as_bytes();
    if b.windows(2).any(|w| w[0] == b'~' && w[1].is_ascii_digit()) {
        return true;
    }
    let stem = lower.split('.').next().unwrap_or("");
    matches!(stem, "con" | "prn" | "aux" | "nul")
        || ((stem.starts_with("com") || stem.starts_with("lpt"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit())
}

/// Storable as `check_stored_path` reads it; `strict` also applies
/// `bad_component` to every part.
fn storable(p: &str, strict: bool, never: bool) -> bool {
    !p.is_empty()
        && p.len() <= 4096
        && !p.starts_with('/')
        && !p
            .chars()
            .any(|c| if never { c == '\0' } else { unstorable_char(c) })
        && p.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && c.len() <= 255
                && !(strict && bad_component(c))
        })
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Refused,
    Protects,
    /// Matches only paths `bad_component` refuses (trailing dot, reserved
    /// names, `~1`): the known, separate issue.
    OnlyBadComponent,
    /// Matches no storable candidate at all.
    Nothing,
}

fn judge(cls: &str, rule: &str, pool: &[char], base: &Policy) -> Verdict {
    let Ok(p) = Policy::parse(&format!("public **\n{cls} {rule}\n")) else {
        return Verdict::Refused;
    };
    let norm: String = rule.nfc().collect();
    let chars: Vec<char> = norm
        .trim_start_matches('/')
        .trim_end_matches('/')
        .chars()
        .collect();
    let toks = tokens(&chars, true, pool);
    let mut loose = false;
    for c in expand(&toks, 3000) {
        let c = c.trim_start_matches('/').trim_end_matches('/').to_string();
        for path in [format!("{c}/z.txt"), c.clone(), format!("y/{c}/z.txt")] {
            if !storable(&path, false, cls == "never") || base.classify(&path) != Class::Public {
                continue;
            }
            if p.classify(&path) != Class::Public {
                if storable(&path, true, cls == "never") {
                    return Verdict::Protects;
                }
                loose = true;
            }
        }
    }
    if loose {
        Verdict::OnlyBadComponent
    } else {
        Verdict::Nothing
    }
}

/// Causes that come from reading `[...]` classes, the subject of #68. The
/// others (an unstorable character or a combining mark outside any class,
/// an empty `{}`) are older and reported apart.
fn class_cause(x: &str) -> bool {
    x.starts_with("OTHER ") || x.starts_with("MARK-AFTER-CLASS ")
}

fn fuzz(seed: u64, n: usize) -> (Vec<String>, usize, usize, usize) {
    let pool = class_pool();
    let base = Policy::parse("public **\n").unwrap();
    let mut r = Rng(seed);
    let (mut accepted, mut refused, mut badc) = (0, 0, 0);
    let mut nothing = Vec::new();
    for _ in 0..n {
        let rule = gen_rule(&mut r);
        let cls = if r.below(2) == 0 { "private" } else { "never" };
        match judge(cls, &rule, &pool, &base) {
            Verdict::Refused => refused += 1,
            Verdict::Protects => accepted += 1,
            Verdict::OnlyBadComponent => badc += 1,
            Verdict::Nothing => nothing.push(format!("{} {cls} {rule:?}", tag(cls, &rule))),
        }
    }
    (nothing, accepted, refused, badc)
}

/// Sorts a rule that protects nothing by cause, so known causes can be
/// counted apart from new ones.
fn tag(cls: &str, rule: &str) -> &'static str {
    use unicode_normalization::char::canonical_combining_class as ccc;
    let n: Vec<char> = rule.nfc().collect();
    let mut outside = String::new();
    let mut i = 0;
    while i < n.len() {
        if n[i] == '['
            && let Some(e) = class_end(&n, i)
        {
            i = e + 1;
            continue;
        }
        outside.push(n[i]);
        i += 1;
    }
    let bad = |c: char| {
        if cls == "never" {
            c == '\0'
        } else {
            unstorable_char(c)
        }
    };
    if outside.chars().any(bad) {
        return "LITERAL-UNSTORABLE";
    }
    // A class's closing `]` followed by a combining mark.
    let mut j = 0;
    while j < n.len() {
        if n[j] == '['
            && let Some(e) = class_end(&n, j)
        {
            if n.get(e + 1).is_some_and(|&c| ccc(c) != 0) {
                return "MARK-AFTER-CLASS";
            }
            j = e + 1;
            continue;
        }
        j += 1;
    }
    if n.windows(2)
        .any(|w| matches!(w[0], '}' | ',' | '{') && ccc(w[1]) != 0)
    {
        return "MARK-AFTER-BRACE";
    }
    if n.windows(2)
        .any(|w| w[0] == '{' && matches!(w[1], '}' | ','))
        || n.windows(2).any(|w| w[0] == ',' && w[1] == '}')
    {
        return "EMPTY-ALTERNATE";
    }
    "OTHER"
}

#[test]
fn rv3_68_fuzz_short() {
    let (nothing, a, r, b) = fuzz(0x5eed_6801, 3_000);
    eprintln!(
        "accepted+protects {a}, refused {r}, only-bad-component {b}, nothing {}",
        nothing.len()
    );
    let bad: Vec<_> = nothing.iter().filter(|x| class_cause(x)).collect();
    assert!(bad.is_empty(), "accepted, protect nothing: {bad:#?}");
}

#[test]
#[ignore]
fn rv3_68_fuzz_long() {
    let n: usize = std::env::var("RV3_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000);
    let seed: u64 = std::env::var("RV3_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x5eed_6802);
    let (nothing, a, r, b) = fuzz(seed, n);
    eprintln!(
        "accepted+protects {a}, refused {r}, only-bad-component {b}, nothing {}",
        nothing.len()
    );
    let mut seen = std::collections::BTreeMap::<&str, usize>::new();
    for x in &nothing {
        let t = x.split(' ').next().unwrap();
        let k = seen.entry(t).or_default();
        *k += 1;
        if *k <= 12 {
            eprintln!("NOTHING {x}");
        }
    }
    eprintln!("by cause: {seen:?}");
    let bad = nothing.iter().filter(|x| class_cause(x)).count();
    assert_eq!(
        bad, 0,
        "{bad} accepted rules protect nothing because of a class"
    );
}

/// Asserts `rule` is refused in `cls`, or that it makes one of `paths`
/// (all storable) non-public.
fn refused_or_protects(cls: &str, rule: &str, paths: &[&str]) {
    match Policy::parse(&format!("public **\n{cls} {rule}\n")) {
        Err(e) => assert!(e.to_string().contains("line 2"), "{cls} {rule:?}: {e}"),
        Ok(p) => assert!(
            paths.iter().any(|x| p.classify(x) != Class::Public),
            "{cls} {rule:?} was accepted but leaves {paths:?} public"
        ),
    }
}

/// A `never` rule keeps class members no stored path holds, because a
/// working-tree name may hold them, but no file name on any system holds
/// NUL. So `[.\0]` is `.` and `[\0]` matches nothing: `never [.\0]/secret/**`
/// is `./secret/**`, accepted, and protects nothing. The NUL is invisible
/// in most editors and diffs.
#[test]
fn rv3_68_01_a_never_class_padded_with_nul() {
    let paths = [
        "secret/a.txt",
        "a/secret/a.txt",
        "\u{1}/secret/a.txt",
        "x/a.txt",
    ];
    for rule in [
        "[.\0]/secret/**",
        "[\0]/secret/**",
        "[!\u{1}--/-\u{7f}]/secret/**",
        "x/[\0]/**",
    ] {
        refused_or_protects("never", rule, &paths);
    }
}

/// Paths are NFC-normalized, so no path holds `e` followed by a combining
/// acute: it is always `é`. A combining mark right after a class's `]` can
/// only follow what the class matched, so `[e]\u{301}` (a class of `e`,
/// then U+0301) matches nothing, while it reads to a reviewer like `[e]` or
/// `é`. The check reads the NFC'd rule (99073e2), but NFC cannot join the
/// mark to the class's member across the `]`.
#[test]
fn rv3_68_02_a_combining_mark_right_after_a_class() {
    let paths = [
        "secret/é/a.txt",
        "secret/É/a.txt",
        "secret/e/a.txt",
        "secret/á/a.txt",
        "secret/≠/a.txt",
        "secret/k\u{301}/a.txt",
    ];
    for cls in ["private", "never"] {
        for rule in [
            "secret/[e]\u{301}/**",
            "secret/[ae]\u{301}/**",
            "secret/[=]\u{338}/**",
        ] {
            refused_or_protects(cls, rule, &paths);
        }
    }
}
