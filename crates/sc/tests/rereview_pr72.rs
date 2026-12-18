//! Re-review of SourceControl PR #72 at 0d9b074 (session_01DUMY7q1acGmaaHJti4LDwS).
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

/// JS/TS template literal spanning lines: text inside is edited.
#[test]
fn rr72_js_template_literal_spanning_lines() {
    let js = "const t = `\n  <p>shown when a == b</p>\n`;\nmodule.exports = t;\n";
    assert_eq!(quiet(&[("view.js", js)]), vec![]);
}

/// Go raw string spanning lines.
#[test]
fn rr72_go_raw_string_spanning_lines() {
    let go = "package p\n\nconst Help = `\nuse a == b here\n`\n";
    assert_eq!(quiet(&[("help.go", go)]), vec![]);
}

/// Rust string spanning lines (plain and raw).
#[test]
fn rr72_rust_string_spanning_lines() {
    let rs = "pub const HELP: &str = \"usage:\n  pass a == b\n\";\npub const RAW: &str = r#\"\n  or a + b\n\"#;\n";
    assert_eq!(quiet(&[("help.rs", rs)]), vec![]);
}

/// Lua long string and long comment with level.
#[test]
fn rr72_lua_long_string_and_levelled_comment() {
    let lua = "local s = [[\n a == b\n]]\n--[==[\n c == d\n]==]\nreturn s\n";
    assert_eq!(quiet(&[("m.lua", lua)]), vec![]);
}

/// Code on the line that opens a multi-line comment is no longer edited:
/// a real `==` is hidden from the red team.
#[test]
fn rr72_code_before_a_comment_opener_is_still_edited() {
    let c = "int f(int a, int b) {\n  return a == b; /* the fast path,\n  see notes */\n}\n";
    let s = quiet(&[("f.c", c)]);
    assert_eq!(s, vec![("f.c".to_string(), Some(2))], "{s:?}");
}

/// Code after a comment closes on the same line is no longer edited.
#[test]
fn rr72_code_after_a_comment_closer_is_still_edited() {
    let c = "int f(int a, int b) {\n  /* the fast\n  path */ return a == b;\n}\n";
    let s = quiet(&[("f.c", c)]);
    assert_eq!(s, vec![("f.c".to_string(), Some(3))], "{s:?}");
}

/// A `"""` inside an ordinary Python string opens nothing, but hides the
/// code after it.
#[test]
fn rr72_python_triple_quote_inside_a_string_hides_code() {
    let py = "MARK = '\"\"\"'\n\ndef same(a, b):\n    return a == b\n";
    let s = quiet(&[("app.py", py)]);
    assert_eq!(s, vec![("app.py".to_string(), Some(4))], "{s:?}");
}
