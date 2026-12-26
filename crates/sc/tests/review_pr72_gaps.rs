//! Test gaps found reviewing SourceControl PR #72 (builtin:mutants): each
//! passes on the head 25d6dbc and fails when the fix it names is undone.
//! Unix only: the sample projects run through `sh`.

#![cfg(unix)]

use sc::audit::{AuditRun, Severity};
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

const RULES: &str = "check test python3 tests/test_app.py\naudit mutants builtin:mutants\n";
const APP: &str = "def add(a, b):\n    return a + b\n\ndef same(a, b):\n    return a == b\n";
const WEAK_TESTS: &str = "import sys\nsys.path.insert(0, '.')\nfrom app import add, same\nassert add(0, 0) == 0\nassert same(1, 1)\nassert not same(1, 2)\n";

/// RT MU-3, files taken in turn: `rt_mu3_*` pads with one line repeated,
/// which the identical-line rule alone defeats. Distinct padding lines
/// still must not take every pick.
#[test]
fn review72_gap_distinct_padding_does_not_take_every_pick() {
    let pad: String = (0..200).map(|i| format!("assert {i} == {i}\n")).collect();
    let tests = WEAK_TESTS.replace("from app", "import aaa_pad\nfrom app");
    let e = setup(
        RULES,
        &[],
        &[
            ("aaa_pad.py", &pad),
            ("app.py", APP),
            ("tests/test_app.py", &tests),
        ],
    );
    let a = run(&e);
    assert!(
        survivors(&a).contains(&(Some("app.py"), Some(2))),
        "the padding took every pick: {a:?}"
    );
}

/// RT MU-3, lines spread over each file: picks reach the end of a long file.
#[test]
fn review72_gap_picks_spread_over_a_long_file() {
    let code: String = (0..100).map(|i| format!("x{i} = {i} + 1\n")).collect();
    let e = setup(ALWAYS, &[], &[("app.py", &code)]);
    let a = run(&e);
    let last = survivors(&a).iter().filter_map(|s| s.1).max();
    assert!(
        last.is_some_and(|l| l > 60),
        "picks bunched at the start: {last:?}"
    );
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule == "mutants:not-sampled" && f.path.as_deref() == Some("app.py")),
        "untried lines not reported: {a:?}"
    );
}

/// RT MU-7 at the default block level: no mutant run at all must fail
/// the audit, not leave a `medium` that does not block.
#[test]
fn review72_gap_no_mutant_run_fails_at_the_default_level() {
    let tests = format!("import time\ntime.sleep(5)\n{WEAK_TESTS}");
    let e = setup(
        "check test python3 tests/test_app.py\naudit mutants timeout=8 builtin:mutants\n",
        &[],
        &[("app.py", APP), ("tests/test_app.py", &tests)],
    );
    let a = run(&e);
    assert!(!a.completed, "{a:?}");
    assert!(a.blocking >= 1, "{a:?}");
}

/// docs/audits.md: edits left when `timeout` runs out are `medium`.
/// Baseline ~2 s, so the first mutant runs and the second does not fit.
#[test]
fn review72_gap_edits_left_out_of_time_are_medium() {
    let tests = format!("import time\ntime.sleep(2)\n{WEAK_TESTS}");
    let e = setup(
        "check test python3 tests/test_app.py\naudit mutants timeout=6 builtin:mutants\n",
        &[],
        &[("app.py", APP), ("tests/test_app.py", &tests)],
    );
    let a = run(&e);
    assert!(a.completed, "{a:?}");
    let f = a.findings.iter().find(|f| f.rule == "mutants:not-run");
    assert_eq!(f.map(|f| f.severity), Some(Severity::Medium), "{a:?}");
}

/// Test code that is not itself a check script is never edited
/// (`is_test_code`); only check scripts were covered.
#[test]
fn review72_gap_test_helpers_are_never_edited() {
    let e = setup(
        ALWAYS,
        &[],
        &[
            ("tests/helpers.py", "def same(a, b):\n    return a == b\n"),
            ("src/thing_test.go", "var ok = 1 + 1\n"),
        ],
    );
    let a = run(&e);
    assert!(survivors(&a).is_empty(), "{:?}", survivors(&a));
}

/// T134: held-out tests from the target branch are run, not just the
/// change's copy left out (which only fails the baseline).
#[test]
fn review72_gap_target_holdouts_actually_run() {
    let hidden =
        "import sys\nsys.path.insert(0, '.')\nfrom app import add\nassert add(2, 3) == 5\n";
    let e = setup(
        "check hidden python3 hidden/check.py\nholdout hidden/**\naudit mutants builtin:mutants\n",
        &[("hidden/check.py", hidden)],
        &[
            ("app.py", "def add(a, b):\n    return a + b\n"),
            ("hidden/check.py", "pass\n"),
        ],
    );
    let a = run(&e);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule == "mutants:score" && f.message.starts_with("1 of 1")),
        "{a:?}"
    );
}

/// The same where the change has a file for the folder they are in, as
/// `redteam_integrity::rv138_a_held_out_*` has it for `sc verify`.
#[test]
fn rv138_held_out_tests_are_in_the_audits_copy_whatever_is_in_their_place() {
    let hidden =
        "import sys\nsys.path.insert(0, '.')\nfrom app import add\nassert add(2, 3) == 5\n";
    let e = setup(
        "check hidden python3 hidden/check.py\nholdout hidden/**\naudit mutants builtin:mutants\n",
        &[("hidden/check.py", hidden)],
        &[("app.py", "def add(a, b):\n    return a + b\n")],
    );
    fs::remove_dir_all(e.root.join("hidden")).unwrap();
    put(&e.root, "hidden", "a file\n");
    commit(&e, "in its place");
    let a = run(&e);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule == "mutants:score" && f.message.starts_with("1 of 1")),
        "{a:?}"
    );
}

/// RT MU-9 (part fixed): the checks get a private `HOME` and temp
/// directory, not the user's.
#[test]
fn review72_gap_checks_get_a_private_home_and_tmp() {
    let home = std::env::var("HOME").unwrap_or_default();
    let tmp = std::env::temp_dir();
    let tmp = tmp.to_string_lossy().trim_end_matches('/').to_string();
    let rules = format!(
        "check test sh -c 'test \"$HOME\" != \"{home}\" && test -n \"$TMPDIR\" && test \"${{TMPDIR%/}}\" != \"{tmp}\"'\naudit mutants builtin:mutants\n"
    );
    let e = setup(&rules, &[], &[("app.py", APP)]);
    let a = run(&e);
    assert!(
        !a.findings.iter().any(|f| f.rule == "mutants:checks-fail"),
        "the checks saw the user's HOME or temp directory: {a:?}"
    );
}
