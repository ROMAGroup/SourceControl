//! The mutation red team, `builtin:mutants`: breaks the lines a change adds
//! and runs the branch's checks on each break. Threat ids match
//! docs/security/threat-model.md. Unix only: the sample project is Python
//! run through `sh`.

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

const RULES: &str = "check test python3 tests/test_app.py\naudit mutants builtin:mutants\n";

/// `add` is tested only with zeros, so `+` to `-` goes unnoticed;
/// `same` is tested both ways, so breaking `==` is caught.
const APP: &str = "def add(a, b):\n    return a + b\n\ndef same(a, b):\n    return a == b\n";
const WEAK_TESTS: &str = "import sys\nsys.path.insert(0, '.')\nfrom app import add, same\nassert add(0, 0) == 0\nassert same(1, 1)\nassert not same(1, 2)\n";

fn survivors(a: &AuditRun) -> Vec<(Option<&str>, Option<u64>)> {
    a.findings
        .iter()
        .filter(|f| f.rule == "mutants:survived")
        .map(|f| (f.path.as_deref(), f.line))
        .collect()
}

#[test]
fn a_bug_the_tests_miss_is_a_finding_and_one_they_catch_is_not() {
    let e = setup(
        RULES,
        &[],
        &[("app.py", APP), ("tests/test_app.py", WEAK_TESTS)],
    );
    let a = run(&e);
    assert!(a.completed, "{a:?}");
    assert_eq!(survivors(&a), vec![(Some("app.py"), Some(2))], "{a:?}");
    let s = a
        .findings
        .iter()
        .find(|f| f.rule == "mutants:survived")
        .unwrap();
    assert_eq!(s.severity, Severity::Medium);
    assert!(s.message.contains("`+` to `-`"), "{}", s.message);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule == "mutants:score" && f.message.starts_with("1 of 2")),
        "{a:?}"
    );
    // Medium does not block at the default level.
    assert_eq!(a.blocking, 0);
}

#[test]
fn good_tests_leave_no_survivor() {
    let strong = format!("{WEAK_TESTS}assert add(2, 3) == 5\n");
    let e = setup(
        RULES,
        &[],
        &[("app.py", APP), ("tests/test_app.py", &strong)],
    );
    let a = run(&e);
    assert!(survivors(&a).is_empty(), "{a:?}");
}

/// Only what the change adds is broken, and never the test side.
#[test]
fn only_added_product_lines_are_broken() {
    let e = setup(
        RULES,
        &[("app.py", APP), ("tests/test_app.py", WEAK_TESTS)],
        &[
            (
                "app.py",
                &format!("{APP}\ndef label():\n    return 'a == b'  # x + y\n"),
            ),
            (
                "tests/test_app.py",
                &format!("{WEAK_TESTS}assert 1 + 1 == 2\n"),
            ),
            ("README.md", "a - b\n"),
        ],
    );
    let a = run(&e);
    assert!(a.completed, "{a:?}");
    assert!(survivors(&a).is_empty(), "{a:?}");
    // Nothing to break, so nothing ran, and the result says so (RT MU-4).
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule == "mutants:score" && f.message.contains("nothing was run")),
        "{a:?}"
    );
    assert_eq!(a.blocking, 0, "{a:?}");
}

/// The checks must pass on the change before any mutant says anything.
#[test]
fn failing_checks_are_reported_not_mutated() {
    let e = setup(
        RULES,
        &[],
        &[
            ("app.py", APP),
            ("tests/test_app.py", "raise SystemExit(1)\n"),
        ],
    );
    let a = run(&e);
    assert_eq!(a.findings[0].rule, "mutants:checks-fail");
    assert_eq!(a.findings[0].severity, Severity::High);
    assert_eq!(a.blocking, 1);
}

/// T133: a mutant that never ends is stopped and counts as caught; a red
/// team with no checks to run fails closed.
#[test]
fn t133_a_stuck_mutant_is_stopped_and_no_checks_fails_closed() {
    let app = "def count(n):\n    i = 0\n    while i < n:\n        i = i + 1\n    return i\n";
    let tests =
        "import sys\nsys.path.insert(0, '.')\nfrom app import count\nassert count(3) == 3\n";
    let e = setup(RULES, &[], &[("app.py", app), ("tests/test_app.py", tests)]);
    let t = std::time::Instant::now();
    let a = run(&e);
    assert!(t.elapsed().as_secs() < 60, "took {:?}", t.elapsed());
    assert!(a.completed, "{a:?}");
    assert!(survivors(&a).is_empty(), "{a:?}");

    let none = setup("audit mutants builtin:mutants\n", &[], &[("app.py", APP)]);
    let a = run(&none);
    assert!(!a.completed);
    assert_eq!(a.findings[0].severity, Severity::Critical);
    assert!(a.blocking >= 1);
}

/// T134: held-out tests come from the target branch, so a change that
/// guts its copy of them cannot make a bug look caught or missed.
#[test]
fn t134_held_out_tests_come_from_the_target_branch() {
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
    assert!(a.completed, "{a:?}");
    assert!(
        survivors(&a).is_empty(),
        "the change's gutted copy of a held-out test was used: {a:?}"
    );
}

#[test]
fn sites_skip_quotes_comments_and_words() {
    use sc::audit::{apply_mutation, mutation_sites};
    let sites =
        |l: &str| -> Vec<String> { mutation_sites(1, l).iter().map(|m| m.describe()).collect() };
    assert_eq!(
        sites("if a == b && c > d {"),
        ["`==` to `!=`", "`&&` to `||`", "`>` to `<=`"]
    );
    assert!(sites("// a == b").is_empty());
    assert_eq!(sites("x = a + b  # c - d"), ["`+` to `-`"]);
    assert_eq!(sites("x = a + b; // c - d"), ["`+` to `-`"]);
    assert!(sites("let s = \"a == b\";").is_empty());
    assert!(sites("let v: Vec<u8> = x-1;").is_empty());
    assert!(sites("is_true(untrue)").is_empty());
    assert_eq!(sites("ok = true"), ["`true` to `false`"]);
    let m = &mutation_sites(2, "    return a + b")[0];
    assert_eq!(
        apply_mutation("x\n    return a + b\ny\n", m).as_deref(),
        Some("x\n    return a - b\ny\n")
    );
    assert_eq!(apply_mutation("x\n", m), None);
}
