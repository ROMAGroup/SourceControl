//! The parts of a source file that run: comments, string contents and
//! `#if 0` blocks are blanked, so a test wrapped in `/* .. */`,
//! `"""..."""`, a raw string or a trailing comment is no longer counted as
//! a test or an assertion (audit 2026-12-17, A1).
//!
//! Line structure is kept: every blanked byte becomes a space except line
//! ends, so line numbers still match the original. This is a reader for
//! counting, not a parser. Where it could misread (a JavaScript `/` that is
//! division or a regex), it follows the usual rule of the language's own
//! tokenizers, and its tests pin the cases the red team found.

use std::borrow::Cow;
use std::cell::RefCell;

#[derive(Clone, Copy, Default)]
struct Lang {
    /// `//` line comments and `/* */` block comments.
    c_comments: bool,
    /// Block comments nest (Rust, Kotlin, Scala, Swift, Dart).
    nested: bool,
    /// `#` line comments and `'''`/`"""` strings (Python).
    python: bool,
    /// Rust: `"` strings may span lines, raw strings, char literals.
    rust: bool,
    /// JavaScript/TypeScript: template strings with `${}` and regex literals.
    js: bool,
    /// Go raw strings in backticks (no escapes).
    go: bool,
    /// `"""` strings span lines (Java, C#, Kotlin, Scala, Swift, Dart).
    triple: bool,
    /// C++ raw strings `R"delim( .. )delim"`.
    cpp_raw: bool,
    /// C# verbatim strings `@" .. "` (`""` is a quote).
    cs_verbatim: bool,
    /// `#if 0` / `#if false` blocks (C, C++, C#).
    if0: bool,
    /// `'''` strings as well as `"""` (Python, Dart).
    triple_single: bool,
    /// A `\\` at the end of a line joins the next line to it, also in a
    /// `//` comment (C, C++).
    splice: bool,
}

fn lang(path: &str) -> Option<Lang> {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let c = Lang {
        c_comments: true,
        ..Lang::default()
    };
    Some(match ext.as_str() {
        "rs" => Lang {
            nested: true,
            rust: true,
            ..c
        },
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts" => Lang { js: true, ..c },
        "go" => Lang { go: true, ..c },
        "java" => Lang { triple: true, ..c },
        "cs" => Lang {
            triple: true,
            cs_verbatim: true,
            if0: true,
            ..c
        },
        "kt" | "kts" | "scala" | "swift" => Lang {
            nested: true,
            triple: true,
            ..c
        },
        "dart" => Lang {
            nested: true,
            triple: true,
            triple_single: true,
            ..c
        },
        "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "hxx" => Lang {
            cpp_raw: true,
            if0: true,
            splice: true,
            ..c
        },
        "php" => c,
        "py" => Lang {
            python: true,
            triple_single: true,
            ..Lang::default()
        },
        _ => return None,
    })
}

/// Where JavaScript reads `/` as the start of a regex rather than division:
/// after an operator, an opening bracket, a comma or the start of the file,
/// and after keywords such as `return`. Looks back past white space, line
/// breaks and the `comments` seen so far, as JavaScript does: a `/` that
/// starts a line still divides when the line before ends an expression.
fn regex_may_start(b: &[u8], i: usize, comments: &[(usize, usize)]) -> bool {
    let mut j = i;
    let mut k = comments.len();
    loop {
        while j > 0 && b[j - 1].is_ascii_whitespace() {
            j -= 1;
        }
        while k > 0 && comments[k - 1].0 >= j {
            k -= 1;
        }
        match comments[..k].last() {
            Some(&(start, end)) if end >= j => j = start,
            _ => break,
        }
    }
    if j == 0 {
        return true;
    }
    // `i++ / 2`, `i-- / 2`: postfix, so this divides. `1. / 2` too.
    if j >= 2 && matches!(&b[j - 2..j], b"++" | b"--") {
        return false;
    }
    if b[j - 1] == b'.' && j >= 2 && b[j - 2].is_ascii_digit() {
        return false;
    }
    let p = b[j - 1];
    if p.is_ascii_alphanumeric() || p == b'_' || p == b'$' {
        let start = word_start(b, j);
        // `o.return / 2`: a keyword after `.` is a property name.
        if start > 0 && b[start - 1] == b'.' {
            return false;
        }
        return matches!(
            &b[start..j],
            b"return"
                | b"typeof"
                | b"case"
                | b"do"
                | b"else"
                | b"in"
                | b"of"
                | b"void"
                | b"yield"
                | b"await"
                | b"delete"
                | b"throw"
                | b"new"
                | b"instanceof"
        );
    }
    if p == b')' {
        // `if (s) /"/.test(s)`: after the `)` of `if`, `while`, `for` or
        // `with` comes a statement, so a regex. Looks back a bounded way.
        let mut depth = 0usize;
        let mut k = j;
        while k > 0 && j - k < 4096 {
            k -= 1;
            match b[k] {
                b')' => depth += 1,
                b'(' => {
                    depth -= 1;
                    if depth == 0 {
                        let mut e = k;
                        while e > 0 && matches!(b[e - 1], b' ' | b'\t') {
                            e -= 1;
                        }
                        let w = word_start(b, e);
                        return matches!(&b[w..e], b"if" | b"while" | b"for" | b"with")
                            && !(w > 0 && b[w - 1] == b'.');
                    }
                }
                _ => {}
            }
        }
        return false;
    }
    !matches!(p, b']' | b'}' | b'"' | b'\'' | b'`')
}

/// The start of the name that ends at `j`, looking back at most 64 bytes.
fn word_start(b: &[u8], j: usize) -> usize {
    let mut k = j;
    while k > 0
        && j - k < 64
        && (b[k - 1].is_ascii_alphanumeric() || matches!(b[k - 1], b'_' | b'$'))
    {
        k -= 1;
    }
    k
}

/// `s` with comments, string contents and `#if 0` blocks blanked. Files in
/// languages it does not know come back unchanged.
pub(super) fn live<'a>(path: &str, s: &'a str) -> Cow<'a, str> {
    let Some(l) = lang(path) else {
        return Cow::Borrowed(s);
    };
    let blank = blanks(l, s);
    if blank.is_empty() {
        return Cow::Borrowed(s);
    }
    let mut o = s.as_bytes().to_vec();
    for (from, to) in blank {
        for x in &mut o[from..to] {
            if *x != b'\n' && *x != b'\r' {
                *x = b' ';
            }
        }
    }
    // Only whole ranges became ASCII spaces; a range that ends inside a
    // multi-byte character (a file cut off mid-token) is repaired here.
    Cow::Owned(
        String::from_utf8(o).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
    )
}

/// Whether a line that ends at `e` (its `\n`, or the end of the text)
/// continues onto the next: its last byte before white space is `\`.
fn spliced(b: &[u8], e: usize) -> bool {
    e < b.len()
        && b[..e]
            .iter()
            .rev()
            .find(|&&x| !matches!(x, b' ' | b'\t' | b'\r'))
            == Some(&b'\\')
}

/// Where raw strings can still close, built once per file so that a file of
/// many unclosed raw strings, each with its own delimiter, is read in
/// linear time.
struct RawClosers {
    /// For each byte, the longest run of `#` after any `"` from there on.
    rust: Vec<u32>,
    /// For each C++ delimiter, where its last `)delim"` starts.
    cpp: std::collections::HashMap<Vec<u8>, usize>,
}

impl RawClosers {
    fn new(b: &[u8], l: Lang) -> Self {
        let mut rust = Vec::new();
        if l.rust {
            rust = vec![0u32; b.len() + 1];
            let mut best = 0u32;
            let mut run = 0u32;
            for k in (0..b.len()).rev() {
                if b[k] == b'"' {
                    best = best.max(run);
                }
                run = if b[k] == b'#' {
                    run.saturating_add(1)
                } else {
                    0
                };
                rust[k] = best;
            }
        }
        let mut cpp = std::collections::HashMap::new();
        if l.cpp_raw {
            for (k, _) in b.iter().enumerate().filter(|(_, x)| **x == b')') {
                let tail = &b[k + 1..b.len().min(k + 18)];
                if let Some(e) = tail.iter().position(|&x| {
                    matches!(x, b'"' | b')' | b'(' | b'\\' | b' ' | b'\t' | b'\n' | b'\r')
                }) && tail[e] == b'"'
                {
                    cpp.insert(tail[..e].to_vec(), k);
                }
            }
        }
        RawClosers { rust, cpp }
    }

    /// False when the closer `q` of a raw string cannot appear at or after
    /// `from`; true when it may.
    fn may_close(&self, q: &[u8], from: usize) -> bool {
        if !self.rust.is_empty() && q.first() == Some(&b'"') && q[1..].iter().all(|&x| x == b'#') {
            let h = u32::try_from(q.len() - 1).unwrap_or(u32::MAX);
            return self.rust.get(from).is_some_and(|&m| m >= h);
        }
        if q.len() >= 2 && q[0] == b')' && q[q.len() - 1] == b'"' {
            return self.cpp.get(&q[1..q.len() - 1]).is_some_and(|&k| k >= from);
        }
        true
    }
}

/// The byte ranges `live` blanks, in order and not overlapping.
fn blanks(l: Lang, s: &str) -> Vec<(usize, usize)> {
    let b = s.as_bytes();
    let n = b.len();
    let mut blank: Vec<(usize, usize)> = Vec::new();
    // Comments seen so far, for `regex_may_start` to look past.
    let mut comments: Vec<(usize, usize)> = Vec::new();
    let at = |i: usize, p: &[u8]| b.get(i..i + p.len()) == Some(p);
    let to_eol = |i: usize| b[i..].iter().position(|&x| x == b'\n').map_or(n, |k| i + k);
    // Closers of multi-line strings known to be missing from some point
    // on, so a file of unclosed openers is read in linear time.
    let missing: RefCell<std::collections::HashSet<(Vec<u8>, bool)>> = RefCell::default();
    let raw = std::cell::OnceCell::new();
    // The end of a string whose body starts at `i` and which `q` closes,
    // with backslash escapes if `esc`; stops at a line end unless `multi`.
    // A multi-line string that never closes is `None`: the file does not
    // compile that way, so it is read as code rather than blanked to the end.
    let close = |mut i: usize, q: &[u8], esc: bool, multi: bool| -> Option<usize> {
        if multi
            && (missing.borrow().contains(&(q.to_vec(), esc))
                || !raw.get_or_init(|| RawClosers::new(b, l)).may_close(q, i))
        {
            return None;
        }
        while i < n {
            if esc && b[i] == b'\\' {
                i += 2;
                continue;
            }
            if !multi && b[i] == b'\n' {
                return Some(i);
            }
            if at(i, q) {
                return Some(i + q.len());
            }
            i += 1;
        }
        if multi {
            missing.borrow_mut().insert((q.to_vec(), esc));
            return None;
        }
        Some(n)
    };
    // Set once a block comment, template or `#if 0` block is found unclosed:
    // later ones are read as code, for the same reason and in linear time.
    let (mut comment_open, mut template_open, mut if0_open) = (false, false, false);
    let ident = |i: usize| i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
    let mut i = 0;
    while i < n {
        let ch = b[i];
        // Most bytes start nothing; skip them without the checks below.
        if !matches!(
            ch,
            b'/' | b'#' | b'"' | b'\'' | b'`' | b'r' | b'R' | b'b' | b'c' | b'@'
        ) {
            i += 1;
            continue;
        }
        let start = i;
        if l.c_comments && at(i, b"//") {
            i = to_eol(i);
            while l.splice && spliced(b, i) {
                i = to_eol(i + 1);
            }
            comments.push((start, i));
        } else if l.c_comments && at(i, b"/*") && !comment_open {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if at(i, b"*/") {
                    depth -= 1;
                    i += 2;
                } else if l.nested && at(i, b"/*") {
                    depth += 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                comment_open = true;
                i = start + 2;
                continue;
            }
            comments.push((start, i));
        } else if l.js && ch == b'/' && regex_may_start(b, i, &comments) {
            // A regex literal: to the closing `/` outside a `[..]` class.
            let mut class = false;
            i += 1;
            while i < n && b[i] != b'\n' {
                match b[i] {
                    b'\\' => i += 1,
                    b'[' => class = true,
                    b']' => class = false,
                    b'/' if !class => break,
                    _ => {}
                }
                i += 1;
            }
            i = (i + 1).min(n);
        } else if l.python && ch == b'#' {
            i = to_eol(i);
        } else if l.if0
            && ch == b'#'
            && !if0_open
            && b[..i]
                .iter()
                .rev()
                .take_while(|&&x| x != b'\n')
                .all(|x| x.is_ascii_whitespace())
        {
            if !dead_condition(&s[i + 1..to_eol(i)]) {
                i += 1;
                continue;
            }
            // To the matching #else, #elif or #endif.
            let mut depth = 0usize;
            let mut j = to_eol(i);
            while j < n {
                j += 1;
                let e = to_eol(j);
                if let Some(d) = s[j..e].trim_start().strip_prefix('#') {
                    let d = d.trim_start();
                    if d.starts_with("if") {
                        depth += 1;
                    } else if d.starts_with("endif") || d.starts_with("el") {
                        if depth == 0 {
                            break;
                        }
                        if d.starts_with("endif") {
                            depth -= 1;
                        }
                    }
                }
                j = e;
            }
            if j >= n {
                if0_open = true;
                i += 1;
                continue;
            }
            i = j;
        } else if (l.python || l.triple) && (at(i, b"\"\"\"") || (l.triple_single && at(i, b"'''")))
        {
            let q = &b[i..i + 3];
            let Some(e) = close(i + 3, q, true, true) else {
                i += 3;
                continue;
            };
            i = e;
        } else if l.rust
            && (ch == b'r' || ((ch == b'b' || ch == b'c') && b.get(i + 1) == Some(&b'r')))
            && !ident(i)
        {
            // A raw string: r"..", r#".."#, br#".."#.
            let mut j = i + if ch == b'r' { 1 } else { 2 };
            let hashes = b[j..].iter().take_while(|&&x| x == b'#').count();
            j += hashes;
            if b.get(j) != Some(&b'"') {
                i += 1;
                continue;
            }
            let mut q = vec![b'"'];
            q.extend(std::iter::repeat_n(b'#', hashes));
            let Some(e) = close(j + 1, &q, false, true) else {
                i = j + 1;
                continue;
            };
            i = e;
        } else if l.cpp_raw && ch == b'R' && b.get(i + 1) == Some(&b'"') {
            // R"delim( .. )delim", delim at most 16 characters.
            let Some(k) = b[i + 2..].iter().take(17).position(|&x| x == b'(') else {
                i += 1;
                continue;
            };
            let mut q = vec![b')'];
            q.extend_from_slice(&b[i + 2..i + 2 + k]);
            q.push(b'"');
            let Some(e) = close(i + 3 + k, &q, false, true) else {
                i += 2;
                continue;
            };
            i = e;
        } else if l.cs_verbatim && ch == b'@' && (at(i, b"@\"") || at(i, b"@$\"")) {
            // @"..": `""` is a quote; spans lines.
            i += if at(i, b"@\"") { 2 } else { 3 };
            while i < n {
                if at(i, b"\"\"") {
                    i += 2;
                } else if b[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
        } else if ch == b'"' {
            let Some(e) = close(i + 1, b"\"", true, l.rust) else {
                i += 1;
                continue;
            };
            i = e;
        } else if ch == b'\'' && l.rust {
            // A char literal ('x', '\n', '\'', '\u{1F600}') or a lifetime ('a).
            if b.get(i + 1) == Some(&b'\\') {
                i = close(i + 1, b"'", true, false).unwrap_or(n);
            } else {
                let w = b.get(i + 1).map_or(1, |&x| match x {
                    0xF0.. => 4,
                    0xE0.. => 3,
                    0xC0.. => 2,
                    _ => 1,
                });
                if b.get(i + 1 + w) != Some(&b'\'') {
                    i += 1;
                    continue;
                }
                i += w + 2;
            }
        } else if ch == b'\'' {
            i = close(i + 1, b"'", true, false).unwrap_or(n);
        } else if ch == b'`' && l.go {
            let Some(e) = close(i + 1, b"`", false, true) else {
                i += 1;
                continue;
            };
            i = e;
        } else if ch == b'`' && l.js && !template_open {
            let Some(e) = template_end(b, i + 1) else {
                template_open = true;
                i += 1;
                continue;
            };
            i = e;
        } else {
            i += 1;
            continue;
        }
        blank.push((start, i.max(start + 1).min(n)));
    }
    blank
}

/// For each line of `s`, whether it may sit inside a comment, a multi-line
/// string or a `#if` block, read without deciding what is code: every
/// opener counts, wherever it stands, and is paired with the next closer.
/// It never misses a real one, so it fails closed where `live` might guess
/// wrong; the price is that it also sees openers inside strings and regexes.
/// Unclosed openers are ignored (the file would not compile). Linear time.
pub(super) fn enclosed(path: &str, s: &str) -> Vec<bool> {
    let l = lang(path);
    let generic = l.is_none();
    // Ruby's `#` starts a comment, so `# if ..` is no directive.
    let ruby = path.to_ascii_lowercase().ends_with(".rb");
    let known = l;
    let l = l.unwrap_or_default();
    let b = s.as_bytes();
    let n = b.len();
    let lines = s.lines().count();
    if l.go
        && s.lines()
            .any(|x| x.starts_with("//go:build") || x.starts_with("// +build"))
    {
        // A build constraint can drop the whole file from `go test`.
        return vec![true; lines];
    }
    let mut starts = vec![0usize];
    starts.extend(
        b.iter()
            .enumerate()
            .filter(|(_, x)| **x == b'\n')
            .map(|(k, _)| k + 1),
    );
    let line_of = |pos: usize| starts.partition_point(|&x| x <= pos) - 1;
    let mut mark = vec![0i64; lines + 2];
    let mut cover = |open: usize, close: usize| {
        let (a, z) = (
            line_of(open) + 1,
            line_of(close.saturating_sub(1).max(open)),
        );
        if a <= z && a < lines {
            mark[a] += 1;
            mark[(z + 1).min(lines)] -= 1;
        }
    };
    let at = |i: usize, p: &[u8]| b.get(i..i + p.len()) == Some(p);
    let find = |from: usize, p: &[u8]| -> Option<usize> {
        b.get(from..)?
            .windows(p.len())
            .position(|w| w == p)
            .map(|k| from + k)
    };
    // Closers known to be missing after some point (unclosed openers).
    let mut missing: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let raw = RawClosers::new(b, l);
    // An opener inside a string that closes on the same line, as both a
    // quote scan of the line and `live` read it, is no opener: `"r"` in
    // Rust, `'src/*.js'` in JavaScript.
    let mut quotes = Quotes::new(b, l, generic);
    let live_blanks = std::cell::OnceCell::new();
    let mut checked: (usize, usize, bool) = (0, 0, false);
    let mut in_string = |i: usize, quotes: &mut Quotes| -> bool {
        let Some(l) = known else { return false };
        if !quotes.inside(i) {
            return false;
        }
        let r: &Vec<(usize, usize)> = live_blanks.get_or_init(|| blanks(l, s));
        let k = r.partition_point(|&(a, _)| a <= i);
        let Some(&(a, z)) = k.checked_sub(1).and_then(|k| r.get(k)) else {
            return false;
        };
        if i >= z || matches!(b[a], b'/' | b'#') {
            return false;
        }
        if checked.0 != a || checked.1 != z {
            checked = (a, z, !b[a..z].contains(&b'\n'));
        }
        checked.2
    };
    // Set once an `#if` has no `#endif`: later ones would scan the same way.
    let mut if_open = false;
    // The end of the last `//` line or chain of joined lines read.
    let mut splice_done = 0usize;
    // Where each nesting `/*` closes, matched once for the whole file.
    let nest_ends = std::cell::OnceCell::new();
    // Bytes left for matching a `/*` that the pass above did not see.
    let mut nest_budget = 4 * n + 4096;
    // Where the current line starts, and its first non-blank byte, for `#`
    // directives.
    let mut head = 0usize;
    let mut lead = (usize::MAX, 0usize);
    let mut i = 0;
    while i < n {
        let ch = b[i];
        if ch == b'\n' {
            head = i + 1;
            i += 1;
            continue;
        }
        if !matches!(
            ch,
            b'/' | b'"' | b'\'' | b'`' | b'r' | b'R' | b'@' | b'#' | b'='
        ) {
            i += 1;
            continue;
        }
        if lead.0 != head {
            let k = b[head..]
                .iter()
                .position(|&x| x != b' ' && x != b'\t')
                .map_or(n, |k| head + k);
            lead = (head, k);
        }
        let line_head = i == lead.1;
        // (closer, where the body starts, nested)
        let mut pair: Option<(Vec<u8>, usize, bool)> = None;
        if (l.c_comments || generic) && at(i, b"/*") {
            pair = Some((b"*/".to_vec(), i + 2, l.nested));
        } else if (l.python || l.triple || generic) && at(i, b"\"\"\"") {
            pair = Some((b"\"\"\"".to_vec(), i + 3, false));
        } else if (l.triple_single || generic) && at(i, b"'''") {
            pair = Some((b"'''".to_vec(), i + 3, false));
        } else if (l.js || l.go) && ch == b'`' {
            pair = Some((b"`".to_vec(), i + 1, false));
        } else if l.rust
            && ch == b'r'
            && !(i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
        {
            let h = b[i + 1..].iter().take_while(|&&x| x == b'#').count();
            if b.get(i + 1 + h) == Some(&b'"') {
                let mut q = vec![b'"'];
                q.extend(std::iter::repeat_n(b'#', h));
                pair = Some((q, i + 2 + h, false));
            }
        } else if l.cpp_raw && ch == b'R' && b.get(i + 1) == Some(&b'"') {
            if let Some(k) = b[i + 2..].iter().take(17).position(|&x| x == b'(') {
                let mut q = vec![b')'];
                q.extend_from_slice(&b[i + 2..i + 2 + k]);
                q.push(b'"');
                pair = Some((q, i + 3 + k, false));
            }
        } else if l.cs_verbatim && at(i, b"@\"") {
            pair = Some((b"\"".to_vec(), i + 2, false));
        } else if (l.if0 || (generic && !ruby)) && ch == b'#' && line_head && !if_open {
            let word = s[i + 1..].trim_start_matches([' ', '\t']);
            if word.starts_with("if") {
                // To the matching #endif, every branch included.
                let mut depth = 0usize;
                let mut p = i;
                let mut end = None;
                while let Some(nl) = b[p..].iter().position(|&x| x == b'\n') {
                    p += nl + 1;
                    let t = s[p..].trim_start_matches([' ', '\t']);
                    if let Some(d) = t.strip_prefix('#') {
                        let d = d.trim_start_matches([' ', '\t']);
                        if d.starts_with("if") {
                            depth += 1;
                        } else if d.starts_with("endif") {
                            if depth == 0 {
                                end = Some(p);
                                break;
                            }
                            depth -= 1;
                        }
                    }
                }
                match end {
                    Some(e) => {
                        cover(i, e + 1);
                        head = e;
                        i = e;
                        quotes.jump(e);
                    }
                    // No #endif: the file goes on, and later `#if` lines
                    // would scan the same way.
                    None => {
                        if_open = true;
                        i += 1;
                    }
                }
                continue;
            }
        } else if generic && line_head && at(i, b"=begin") {
            pair = Some((b"=end".to_vec(), i + 6, false));
        } else if l.splice && at(i, b"//") {
            // A `//` comment whose line ends in `\\` goes on to the next.
            // Each line, and each chain of joined lines, is read once.
            if i >= splice_done {
                let eol = |p: usize| b[p..].iter().position(|&x| x == b'\n').map_or(n, |k| p + k);
                let mut e = eol(i);
                if spliced(b, e) {
                    while spliced(b, e) {
                        e = eol(e + 1);
                    }
                    cover(i, e);
                }
                splice_done = e;
            }
            i += 2;
            continue;
        }
        let Some((q, body, nested)) = pair else {
            i += 1;
            continue;
        };
        if missing.contains(&q) || in_string(i, &mut quotes) {
            i += 1;
            continue;
        }
        if !raw.may_close(&q, body) {
            missing.insert(q);
            i += 1;
            continue;
        }
        let end = if nested {
            match nest_ends.get_or_init(|| nest_pairs(b)).get(&i) {
                Some(&e) => Some(e),
                // A `/*` the pass did not see as one (it followed a `*` that
                // closed something there): matched on its own, while the
                // budget lasts.
                None => {
                    let mut depth = 1usize;
                    let mut p = body;
                    while p < n && depth > 0 && nest_budget > 0 {
                        nest_budget -= 1;
                        if at(p, b"*/") {
                            depth -= 1;
                            p += 2;
                        } else if at(p, b"/*") {
                            depth += 1;
                            p += 2;
                        } else {
                            p += 1;
                        }
                    }
                    (depth == 0).then_some(p)
                }
            }
        } else if q == b"\"" {
            // C# @"..": `""` is a quote inside.
            let mut p = body;
            loop {
                match find(p, b"\"") {
                    Some(k) if b.get(k + 1) == Some(&b'"') => p = k + 2,
                    Some(k) => break Some(k + 1),
                    None => break None,
                }
            }
        } else {
            find(body, &q).map(|k| k + q.len())
        };
        match end {
            Some(e) => {
                cover(i, e);
                if let Some(k) = b[i..e].iter().rposition(|&x| x == b'\n') {
                    head = i + k + 1;
                }
                i = e;
                quotes.jump(e);
            }
            None => {
                // An unclosed nesting `/*` says nothing about later ones.
                if !nested {
                    missing.insert(q);
                }
                i += 1;
            }
        }
    }
    let mut out = Vec::with_capacity(lines);
    let mut run = 0i64;
    for m in mark.iter().take(lines) {
        run += m;
        out.push(run > 0);
    }
    out
}

/// For a language whose comments nest: where each `/*` closes, read once
/// from the start of the file with a stack. A `*/` closes only while a
/// comment is open, as in the language. A `/*` that never closes (one in a
/// string, say) stays open without stopping the pairs after it.
fn nest_pairs(b: &[u8]) -> std::collections::HashMap<usize, usize> {
    let mut open: Vec<usize> = Vec::new();
    let mut ends = std::collections::HashMap::new();
    let mut p = 0;
    while p + 1 < b.len() {
        if b[p] == b'/' && b[p + 1] == b'*' {
            open.push(p);
            p += 2;
        } else if b[p] == b'*'
            && b[p + 1] == b'/'
            && let Some(o) = open.pop()
        {
            ends.insert(o, p + 2);
            p += 2;
        } else {
            p += 1;
        }
    }
    ends
}

/// A scan of each line for strings that open and close on it, without
/// deciding anything else about the code. Where it cannot tell (a `/` that
/// may start a regex, a line comment, a raw or triple-quoted string, a
/// string left open), it reports nothing for the rest of the line.
struct Quotes<'a> {
    b: &'a [u8],
    l: Lang,
    generic: bool,
    pos: usize,
    /// The last string found on this line: its opening quote and just past
    /// its closing quote.
    string: (usize, usize),
    unsure: bool,
}

impl<'a> Quotes<'a> {
    fn new(b: &'a [u8], l: Lang, generic: bool) -> Self {
        Quotes {
            b,
            l,
            generic,
            pos: 0,
            string: (0, 0),
            unsure: false,
        }
    }

    /// Whether byte `i` (called with `i` never going down) is inside a
    /// string that opened before it and closes after it on the same line.
    fn inside(&mut self, i: usize) -> bool {
        self.advance(i);
        !self.unsure && self.string.0 < i && i + 1 < self.string.1
    }

    /// The reader jumped to `e`, past text this scan did not read.
    fn jump(&mut self, e: usize) {
        if e > self.pos {
            self.pos = e;
            self.unsure = true;
        }
    }

    fn advance(&mut self, to: usize) {
        let (b, n) = (self.b, self.b.len());
        while self.pos < to {
            let k = self.pos;
            if self.unsure && b[k] != b'\n' {
                self.pos = b[k..to]
                    .iter()
                    .position(|&x| x == b'\n')
                    .map_or(to, |p| k + p);
                continue;
            }
            if k < self.string.1 {
                self.pos = self.string.1.min(to);
                continue;
            }
            let c = b[k];
            let word = k > 0 && (b[k - 1].is_ascii_alphanumeric() || b[k - 1] == b'_');
            match c {
                b'\n' => {
                    self.unsure = false;
                    self.string = (k, k);
                    self.pos += 1;
                }
                b'/' if self.l.js
                    || self.generic
                    || (self.l.c_comments && b.get(k + 1) == Some(&b'/')) =>
                {
                    self.unsure = true;
                }
                b'#' if self.l.python || self.generic => self.unsure = true,
                b'r' | b'R' | b'b' | b'c' | b'f' | b'u' | b'@' | b'$'
                    if !word && matches!(b.get(k + 1), Some(b'"' | b'\'' | b'#' | b'@' | b'$')) =>
                {
                    // A raw, verbatim, byte or format string: not read here.
                    self.unsure = true;
                }
                b'"' | b'\'' | b'`' => {
                    if b.get(k + 1) == Some(&c) && b.get(k + 2) == Some(&c) {
                        self.unsure = true;
                        continue;
                    }
                    if c == b'`' && !(self.l.js || self.l.go || self.generic) {
                        self.pos += 1;
                        continue;
                    }
                    if c == b'\'' && self.l.rust {
                        // A char literal, or a lifetime that is no quote.
                        let end = if b.get(k + 1) == Some(&b'\\') {
                            b[k + 2..n.min(k + 14)]
                                .iter()
                                .position(|&x| x == b'\'')
                                .map(|p| k + 3 + p)
                        } else {
                            let w = b.get(k + 1).map_or(1, |&x| match x {
                                0xF0.. => 4,
                                0xE0.. => 3,
                                0xC0.. => 2,
                                _ => 1,
                            });
                            (b.get(k + 1 + w) == Some(&b'\'')).then_some(k + 2 + w)
                        };
                        match end {
                            Some(e) => {
                                self.string = (k, e);
                                self.pos = k + 1;
                            }
                            None => self.pos += 1,
                        }
                        continue;
                    }
                    let esc = !(c == b'`' && self.l.go);
                    let mut j = k + 1;
                    while j < n && b[j] != b'\n' && b[j] != c {
                        j += if esc && b[j] == b'\\' { 2 } else { 1 };
                    }
                    let body = &b[k + 1..j.min(n)];
                    // A string holding `${..}` or `\\(..)` may hold strings of
                    // its own (JavaScript, Kotlin, Dart, Swift): not read here.
                    let nested = body.windows(2).any(|w| w == b"${" || w == b"\\(");
                    if j < n && b[j] == c && !nested {
                        self.string = (k, j + 1);
                        self.pos = k + 1;
                    } else {
                        self.unsure = true;
                    }
                }
                _ => self.pos += 1,
            }
        }
    }
}

/// The end of a JavaScript template string whose body starts at `i`. A
/// `${ .. }` inside holds code, with its own strings and templates; nesting
/// is kept on a list, not by recursion, so deep nesting cannot overflow the
/// stack.
fn template_end(b: &[u8], mut i: usize) -> Option<usize> {
    let n = b.len();
    // Each entry: Some(brace depth) inside `${ }`, None inside a template.
    let mut stack: Vec<Option<usize>> = vec![None];
    while i < n {
        let top = stack.len() - 1;
        match stack[top] {
            None => match b[i] {
                b'\\' => i += 1,
                b'`' => {
                    stack.pop();
                    if stack.is_empty() {
                        return Some(i + 1);
                    }
                }
                b'$' if b.get(i + 1) == Some(&b'{') => {
                    stack.push(Some(0));
                    i += 1;
                }
                _ => {}
            },
            Some(depth) => match b[i] {
                b'{' => stack[top] = Some(depth + 1),
                b'}' if depth == 0 => {
                    stack.pop();
                }
                b'}' => stack[top] = Some(depth - 1),
                b'`' => stack.push(None),
                q @ (b'\'' | b'"') => {
                    i += 1;
                    while i < n && b[i] != q && b[i] != b'\n' {
                        if b[i] == b'\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// Whether a `#if` line's condition is always false: `0`, `(0)`, `0L`,
/// `false`, with or without a comment after it.
fn dead_condition(line: &str) -> bool {
    let line = line.split("//").next().unwrap_or("");
    let line = line.split("/*").next().unwrap_or("");
    let mut w = line.split_whitespace();
    if w.next() != Some("if") {
        return false;
    }
    let cond: String = w
        .collect::<String>()
        .chars()
        .filter(|c| !matches!(c, '(' | ')'))
        .collect();
    matches!(cond.trim_end_matches(['l', 'L', 'u', 'U']), "0" | "false")
}

#[cfg(test)]
mod tests {
    use super::{enclosed, live};

    #[test]
    fn blanks_what_does_not_run_and_keeps_lines() {
        let s = "a /* x\ny */ b\n\"one\" c // d\n";
        assert_eq!(live("a.rs", s), "a     \n     b\n      c     \n");
        let py = "x = 1\n\"\"\"\ndef test_a():\n\"\"\"\n# \"\"\" not a string\ny = 2#z\n";
        let got = live("t.py", py);
        assert_eq!(got.lines().count(), py.lines().count());
        assert!(!got.contains("def test_a"), "{got}");
        assert!(!got.contains("not a string"), "{got}");
        assert!(got.contains("y = 2  "), "{got}");
        assert_eq!(live("a.md", "/*\nx\n*/"), "/*\nx\n*/");
    }

    #[test]
    fn rust_quirks() {
        // Nested comments, raw strings, lifetimes and char literals.
        let s = "/* /* */ still\n */ fn f<'a>(x: &'a str) -> char { 'q' }\nlet r = r#\"\n\"# ;\n";
        let got = live("a.rs", s);
        assert!(!got.contains("still"), "{got}");
        assert!(
            got.contains("fn f<'a>(x: &'a str) -> char {     }"),
            "{got}"
        );
        assert_eq!(got.lines().nth(2).unwrap().trim(), "let r =");
        // A multi-byte char literal is one char.
        assert!(!live("a.rs", "'é' /*\nx*/").contains('x'));
        // '\\' and '\'' end where they should (red team rt_l02).
        let got = live("a.rs", "f(['\\\\', '\"']);\nlet t = 1;\n");
        assert!(got.contains("let t = 1;"), "{got}");
        let got = live("a.rs", "f('\\'');\nlet t = 1;\n");
        assert!(got.contains("let t = 1;"), "{got}");
    }

    #[test]
    fn javascript() {
        // A regex is not a string or a comment opener (rt_l04, rt_l05).
        for line in [
            "x = /\"/g; y",
            "x = /`/g; y",
            "x = /[/*]/; y",
            "return /'/.test(s); y",
        ] {
            let text = format!("{line}\nit('x')\n");
            let got = live("a.test.js", &text);
            assert!(got.ends_with("y\nit(   )\n"), "{line}: {got}");
        }
        // Division is not a regex.
        let got = live("a.test.js", "a = b / c / d\nit('x')\n");
        assert!(got.starts_with("a = b / c / d\n"), "{got}");
        // A template with code, strings and templates inside `${}`.
        let got = live(
            "a.test.js",
            "const t = `${'`'} ${f(`${1}`)}\nit('x')\n`\ny\n",
        );
        assert_eq!(got.lines().last(), Some("y"), "{got}");
        assert!(!got.contains("it("), "{got}");
        // Deep nesting does not overflow the stack.
        let deep = "`${".repeat(100_000);
        assert_eq!(live("a.js", &deep).len(), deep.len());
    }

    #[test]
    fn go_and_c_family() {
        // Go raw strings have no escapes: `C:\` ends at its backtick.
        let go = "p := `C:\\`\nfunc TestA(t *testing.T) {}\n";
        assert!(live("a_test.go", go).contains("func TestA(t *testing.T) {}"));
        let cpp = "a R\"x(\n)\" still\n)x\" b\n#if 0\nTEST(A, B) {}\n#endif\nc\n";
        let got = live("t.cpp", cpp);
        assert!(!got.contains("still") && !got.contains("TEST"), "{got}");
        assert!(got.contains(" b\n") && got.ends_with("c\n"), "{got}");
        let cs = "a @\"x \"\" \n[Fact]\" b\n#if false\n[Fact]\n#else\nc\n#endif\n";
        let got = live("T.cs", cs);
        assert!(
            !got.contains("Fact") && got.contains(" b\n") && got.contains("c\n"),
            "{got}"
        );
        // #if with a real condition is left alone.
        assert!(live("t.cpp", "#if DEBUG\nTEST(A, B) {}\n#endif\n").contains("TEST"));
    }

    /// Each guard of the second read, pinned on its own (fourth review):
    /// with any one of them off, a test it alone covers is no longer seen.
    #[test]
    fn enclosed_guards() {
        // A C `//` line ending in `\` takes the next line into the comment.
        assert_eq!(
            enclosed("a.cpp", "// a \\\nhidden\nnext\n"),
            [false, true, false]
        );
        // An `#if` with no `#endif` does not end the read.
        assert!(enclosed("a.c", "#if X\nint a;\n/*\nhidden\n*/\n")[3]);
        // In Ruby `# if` is a comment, not a directive.
        assert_eq!(enclosed("a.rb", "# if x\nhidden\n# endif\n"), [false; 3]);
        // The line scan alone sees `" /* "` as a string; the reader knows
        // the line starts inside a string that closes before the `/*`.
        assert!(enclosed("a.rs", "let s = \"one\nx \" /* \"\nhidden\n*/\n")[2]);
        // A nesting `/*` that never closes does not stop later pairs.
        assert!(enclosed("a.rs", "let s = b\"/*\";\n/*\nhidden\n*/\n")[2]);
        // A string holding `${..}` is not read by the line scan.
        assert!(enclosed("a.kt", "val q = \"${\"\\\"\"}\" /* \"\nhidden\n*/\n")[1]);
    }

    /// The second read's own match for a nesting `/*` the one pass did not
    /// see, pinned (fifth review): it fails with that match off.
    #[test]
    fn enclosed_nesting_pairs() {
        // The pass reads `*/` in `3 */*` as closing the `/*` in the string,
        // so it never sees the real `/*`; that one is matched on its own.
        assert!(enclosed("a.rs", "let s = \"/*\";\nlet y = 3 */*\nhidden\n*/ 2;\n")[2]);
    }

    /// Nested comments are paired once per file (fifth review): with each
    /// `/*` matched on its own, the scan budget runs out on stray openers
    /// and the last, real comment is not paired.
    #[test]
    fn enclosed_nest_pairs_once_per_file() {
        let s = "/* ".repeat(3000) + "\n/*\nhidden\n*/\n";
        assert!(enclosed("a.rs", &s)[2]);
    }
}
