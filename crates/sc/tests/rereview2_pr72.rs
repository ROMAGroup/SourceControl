//! Third review of SourceControl PR #72 at 1c94738 (session_01DUMY7ryjJ7t7sTZLgYF8cw).
//! Each test asserts the safe behaviour.
//! Unix only: the sample projects run through `sh`.

#![cfg(unix)]

use sc::audit::AuditRun;
use sc::repo::{By, CommitOpts, Repo};
use std::fs;
use std::path::{Path, PathBuf};

struct Env {
    _d: tempfile::TempDir,
    root: PathBuf,
    repo: Repo,
}

fn person() -> By {
    By {
        person: Some("p".into()),
        agent: None,
        model: None,
    }
}

fn put(root: &Path, p: &str, s: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}

fn commit(e: &Env, msg: &str) {
    e.repo
        .commit(
            &CommitOpts {
                message: msg.into(),
                by: person(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
}

fn setup(rules: &str, main_files: &[(&str, &str)], change: &[(&str, &str)]) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    let e = Env { _d: d, root, repo };
    put(&e.root, ".sc-visibility", "public **\n");
    put(&e.root, ".sc-governance", rules);
    for (p, s) in main_files {
        put(&e.root, p, s);
    }
    commit(&e, "main");
    e.repo.switch("work", None, true, &person()).unwrap();
    for (p, s) in change {
        put(&e.root, p, s);
    }
    commit(&e, "work");
    e
}

fn run(e: &Env) -> AuditRun {
    let mut rep = e.repo.run_audits("work", "main", None, None).unwrap();
    rep.audits.remove(0)
}

fn survivors(a: &AuditRun) -> Vec<(Option<&str>, Option<u64>)> {
    a.findings
        .iter()
        .filter(|f| f.rule == "mutants:survived")
        .map(|f| (f.path.as_deref(), f.line))
        .collect()
}

/// Checks that always pass: every edit made "survives", so any survivor
/// shows where an edit was made.
const ALWAYS: &str = "check test true\naudit mutants block=medium builtin:mutants\n";

fn quiet(files: &[(&str, &str)]) -> Vec<(String, Option<u64>)> {
    let e = setup(ALWAYS, &[], files);
    let a = run(&e);
    survivors(&a)
        .into_iter()
        .map(|(p, l)| (p.unwrap_or("").to_string(), l))
        .collect()
}

fn only(path: &str, lines: &[u64]) -> Vec<(String, Option<u64>)> {
    lines.iter().map(|&l| (path.to_string(), Some(l))).collect()
}

// ---- Text inside strings is still edited ----

/// A JS/TS template literal inside `${}` of another: its text is edited.
#[test]
fn rr2_72_js_nested_template_literal_text_is_not_edited() {
    let js = "const html = `<ul>${items.map(i => `<li>${i.qty} - ${i.name}</li>`).join(\"\")}</ul>`;\nmodule.exports = html;\n";
    let s = quiet(&[("view.js", js)]);
    assert_eq!(s, vec![], "{s:?}");
}

/// JSX text between tags is shown text, not code.
#[test]
fn rr2_72_jsx_text_is_not_edited() {
    let jsx = "export const Title = ({ page }) => <title>{page} - Site</title>;\n";
    let s = quiet(&[("title.jsx", jsx)]);
    assert_eq!(s, vec![], "{s:?}");
}

/// A PHP heredoc spans lines like a string.
#[test]
fn rr2_72_php_heredoc_is_not_edited() {
    let php = "<?php\n$html = <<<HTML\n<p>a == b</p>\nHTML;\necho $html;\n";
    let s = quiet(&[("page.php", php)]);
    assert_eq!(s, vec![], "{s:?}");
}

/// HTML outside `<?php ?>` is output, not code.
#[test]
fn rr2_72_php_inline_html_is_not_edited() {
    let php = "<?php $n = count($items); ?>\n<p><?= $n ?> - items</p>\n";
    let s = quiet(&[("list.php", php)]);
    assert_eq!(s, vec![], "{s:?}");
}

/// A Ruby heredoc spans lines like a string.
#[test]
fn rr2_72_ruby_heredoc_is_not_edited() {
    let rb = "ACTIVE = <<~SQL\n  SELECT * FROM users WHERE active = true\nSQL\n";
    let s = quiet(&[("query.rb", rb)]);
    assert_eq!(s, vec![], "{s:?}");
}

/// A Rust lifetime and a `'"'` on one line open a string that runs on,
/// so the next string's text is edited and real code later is hidden.
#[test]
fn rr2_72_rust_lifetime_then_quote_char_does_not_flip_strings() {
    let rs = "pub fn quoted(s: &'static str) -> bool { s.contains('\"') }\npub const HELP: &str = \"pass a == b\";\npub fn same(a: i32, b: i32) -> bool { a == b }\n";
    let s = quiet(&[("q.rs", rs)]);
    assert_eq!(s, only("q.rs", &[3]), "{s:?}");
}

/// A C# `@$"…\"` string ends at its `"`; the backslash escapes nothing.
#[test]
fn rr2_72_csharp_verbatim_interpolated_string_ends_at_its_quote() {
    let cs = "class P {\n  string F(string d) { var p = @$\"C:\\{d}\\\"; var m = \"x == y\"; return p + m; }\n}\n";
    // Only the real ` + ` on line 2 may be edited.
    let e = setup(ALWAYS, &[], &[("P.cs", cs)]);
    let a = run(&e);
    let msgs: Vec<&str> = a
        .findings
        .iter()
        .filter(|f| f.rule == "mutants:survived")
        .map(|f| f.message.as_str())
        .collect();
    assert!(msgs.iter().all(|m| !m.contains("`==`")), "{msgs:?}");
}

/// A Kotlin template's own string key is still a string.
#[test]
fn rr2_72_kotlin_string_inside_template_is_not_edited() {
    let kt = "fun f(m: Map<String, Int>) = \"${m[\"a == b\"]}\"\n";
    let s = quiet(&[("f.kt", kt)]);
    assert_eq!(s, vec![], "{s:?}");
}

/// A `"` in a JS regex does not start a string.
#[test]
fn rr2_72_js_regex_quote_does_not_flip_strings() {
    let js = "const n = (s) => s.split(/\"/).length > 1 ? \"has a + b\" : \"\";\n";
    let e = setup(ALWAYS, &[], &[("n.js", js)]);
    let a = run(&e);
    let msgs: Vec<&str> = a
        .findings
        .iter()
        .filter(|f| f.rule == "mutants:survived")
        .map(|f| f.message.as_str())
        .collect();
    assert!(msgs.iter().all(|m| !m.contains("`+`")), "{msgs:?}");
}

// ---- Real code is still hidden ----

/// A line that starts with `*/` and goes on with code.
#[test]
fn rr2_72_code_after_closer_at_line_start_is_edited() {
    let c = "int f(int a, int b) {\n  /* the fast path\n  */ return a == b;\n}\n";
    let s = quiet(&[("f.c", c)]);
    assert_eq!(s, only("f.c", &[3]), "{s:?}");
}

/// A line that starts with a closed `/* */` and goes on with code.
#[test]
fn rr2_72_code_after_inline_comment_at_line_start_is_edited() {
    let c = "int f(int a, int b) {\n  /* fast */ return a == b;\n}\n";
    let s = quiet(&[("f.c", c)]);
    assert_eq!(s, only("f.c", &[2]), "{s:?}");
}

/// rustfmt and black start a wrapped line with its operator: `* (q + 1)`.
#[test]
fn rr2_72_wrapped_line_starting_with_operator_is_edited() {
    let rs = "pub fn f(p: i32, q: i32) -> i32 {\n    p\n        * (q + 1)\n}\n";
    let s = quiet(&[("f.rs", rs)]);
    assert_eq!(s, only("f.rs", &[3]), "{s:?}");
}
