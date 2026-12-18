//! Independent review of SourceControl PR #72 (builtin:mutants). Each test
//! asserts the safe behaviour and fails on the PR head 25d6dbc.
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

/// docs/audits.md: "never inside quotes or comments". Text inside a
/// string or comment that spans lines is still edited; the edit cannot
/// change behaviour, so it "survives" and blocks at `block=medium`.
#[test]
fn review72_multiline_strings_and_comments_are_not_edited() {
    let py = "def f():\n    \"\"\"\n    True when a == b.\n    \"\"\"\n    return 1\n";
    let c = "/*\n  1 when a == b\n*/\nint x;\n";
    let lua = "local x = 1 -- a == b\n";
    let e = setup(
        ALWAYS,
        &[],
        &[("app.py", py), ("lib.c", c), ("mod.lua", lua)],
    );
    let a = run(&e);
    assert!(
        survivors(&a).is_empty(),
        "comment or string text was edited and reported as a test gap: {:?}",
        survivors(&a)
    );
    assert_eq!(a.blocking, 0, "{a:?}");
}

/// docs/audits.md: edits left when `timeout` runs out are `not-run`, and a
/// mutant counts as caught only when it runs 3x + 5 s longer than the
/// change. Here the one mutant passes its checks in ~3.5 s, under its own
/// limit (~5 s), but the audit's time left (~3 s) cuts it short and it is
/// counted as caught: the score claims a test caught a bug none did.
#[test]
fn review72_running_out_of_audit_time_is_not_a_catch() {
    let app = "def add(a, b):\n    return a + b\n";
    let run_sh = "if grep -q 'a - b' app.py; then sleep 3.5; fi\nexit 0\n";
    let e = setup(
        "check test sh tests/run.sh\naudit mutants block=medium timeout=3 builtin:mutants\n",
        &[],
        &[("app.py", app), ("tests/run.sh", run_sh)],
    );
    let a = run(&e);
    let score = a.findings.iter().find(|f| f.rule == "mutants:score");
    assert!(
        !score.is_some_and(|s| s.message.starts_with("1 of 1")),
        "a mutant cut short by the audit's time limit counted as caught: {a:?}"
    );
}
