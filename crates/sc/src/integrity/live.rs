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
        "kt" | "kts" | "scala" | "swift" | "dart" => Lang {
            nested: true,
            triple: true,
            ..c
        },
        "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "hxx" => Lang {
            cpp_raw: true,
            if0: true,
            ..c
        },
        "php" => c,
        "py" => Lang {
            python: true,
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
        let start = b[..j]
            .iter()
            .rposition(|x| !(x.is_ascii_alphanumeric() || *x == b'_' || *x == b'$'))
            .map_or(0, |k| k + 1);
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
    !matches!(p, b')' | b']' | b'}' | b'"' | b'\'' | b'`')
}

/// `s` with comments, string contents and `#if 0` blocks blanked. Files in
/// languages it does not know come back unchanged.
pub(super) fn live<'a>(path: &str, s: &'a str) -> Cow<'a, str> {
    let Some(l) = lang(path) else {
        return Cow::Borrowed(s);
    };
    let b = s.as_bytes();
    let n = b.len();
    let mut blank: Vec<(usize, usize)> = Vec::new();
    // Comments seen so far, for `regex_may_start` to look past.
    let mut comments: Vec<(usize, usize)> = Vec::new();
    let at = |i: usize, p: &[u8]| b.get(i..i + p.len()) == Some(p);
    let to_eol = |i: usize| b[i..].iter().position(|&x| x == b'\n').map_or(n, |k| i + k);
    // The end of a string whose body starts at `i` and which `q` closes,
    // with backslash escapes if `esc`; stops at a line end unless `multi`.
    let close = |mut i: usize, q: &[u8], esc: bool, multi: bool| -> usize {
        while i < n {
            if esc && b[i] == b'\\' {
                i += 2;
                continue;
            }
            if !multi && b[i] == b'\n' {
                return i;
            }
            if at(i, q) {
                return i + q.len();
            }
            i += 1;
        }
        n
    };
    let ident = |i: usize| i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
    let line_start = |i: usize| {
        b[..i]
            .iter()
            .rposition(|&x| x == b'\n')
            .map_or(0, |k| k + 1)
    };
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
            comments.push((start, i));
        } else if l.c_comments && at(i, b"/*") {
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
        } else if l.if0 && ch == b'#' && b[line_start(i)..i].iter().all(|x| x.is_ascii_whitespace())
        {
            let words: Vec<&str> = s[i + 1..to_eol(i)].split_whitespace().collect();
            if !matches!(words.as_slice(), ["if", "0"] | ["if", "false"]) {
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
            i = j.min(n);
        } else if (l.python || l.triple) && (at(i, b"\"\"\"") || (l.python && at(i, b"'''"))) {
            let q = &b[i..i + 3];
            i = close(i + 3, q, true, true);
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
            i = close(j + 1, &q, false, true);
        } else if l.cpp_raw && ch == b'R' && b.get(i + 1) == Some(&b'"') {
            // R"delim( .. )delim", delim at most 16 characters.
            let Some(k) = b[i + 2..].iter().take(17).position(|&x| x == b'(') else {
                i += 1;
                continue;
            };
            let mut q = vec![b')'];
            q.extend_from_slice(&b[i + 2..i + 2 + k]);
            q.push(b'"');
            i = close(i + 3 + k, &q, false, true);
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
            i = close(i + 1, b"\"", true, l.rust);
        } else if ch == b'\'' && l.rust {
            // A char literal ('x', '\n', '\'', '\u{1F600}') or a lifetime ('a).
            if b.get(i + 1) == Some(&b'\\') {
                i = close(i + 1, b"'", true, false);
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
            i = close(i + 1, b"'", true, false);
        } else if ch == b'`' && l.go {
            i = close(i + 1, b"`", false, true);
        } else if ch == b'`' && l.js {
            i = template_end(b, i + 1);
        } else {
            i += 1;
            continue;
        }
        blank.push((start, i.max(start + 1).min(n)));
    }
    if blank.is_empty() {
        return Cow::Borrowed(s);
    }
    let mut o = b.to_vec();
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

/// The end of a JavaScript template string whose body starts at `i`. A
/// `${ .. }` inside holds code, with its own strings and templates; nesting
/// is kept on a list, not by recursion, so deep nesting cannot overflow the
/// stack.
fn template_end(b: &[u8], mut i: usize) -> usize {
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
                        return i + 1;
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
    n
}

#[cfg(test)]
mod tests {
    use super::live;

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
}
