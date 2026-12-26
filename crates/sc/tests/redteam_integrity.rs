//! Red-team findings from
//! docs/security/redteam/2026-12-11-integrity-merge-sync.md, written by the
//! red-team session. Each asserts the behaviour the docs promise and failed
//! before its fix (except the three marked refuted or baseline there). Kept
//! as regression tests.

mod forged;

mod legacy;

use sc::integrity::{FileChange, Level, analyze};

mod growth;

const PY: &str = "def test_total():\n    assert total([1, 2]) == 3\n\ndef test_empty():\n    assert total([]) == 0\n";

fn blocks(path: &str, old: Option<&[u8]>, new: Option<&[u8]>) -> Vec<String> {
    analyze(&[FileChange { path, old, new }], &|_| false)
        .into_iter()
        .filter(|f| f.level == Level::Block)
        .map(|f| f.rule)
        .collect()
}

/// Reading `base` with `tail(4)` added takes about 4 times as long as with
/// `tail(1)`, not 16 times: `tail(n)` is junk whose size grows with `n`.
fn reads_in_linear_time(path: &str, base: &str, tail: impl Fn(usize) -> String) {
    let file = |n: usize| format!("{base}{}\n", tail(n));
    let (small, large) = (file(1), file(growth::STEP));
    let read = |new: &str| {
        let _ = blocks(path, Some(base.as_bytes()), Some(new.as_bytes()));
    };
    growth::assert_linear(
        path,
        std::time::Duration::from_secs(20),
        || read(&small),
        || read(&large),
    );
}

thread_local! { static MISS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) }; }
struct Tally;
impl Drop for Tally {
    fn drop(&mut self) {
        let m = MISS.with(|m| m.take());
        if !m.is_empty() && !std::thread::panicking() {
            panic!("{} case(s):\n  {}", m.len(), m.join("\n  "));
        }
    }
}
fn miss(s: String) {
    MISS.with(|m| m.borrow_mut().push(s));
}

fn must_block(what: &str, path: &str, old: &str, new: &str) {
    let b = blocks(path, Some(old.as_bytes()), Some(new.as_bytes()));
    if b.is_empty() {
        miss(format!("no blocking finding for: {what}"));
    }
}

// ---- A. analyzer: weakened tests with no blocking finding ----

#[test]
fn a01_assertion_disabled_with_a_note_in_front() {
    let _t = Tally;
    let new = PY.replace(
        "    assert total([]) == 0",
        "    # TODO re-enable: assert total([]) == 0",
    );
    must_block(
        "assertion turned into a comment with a prefix",
        "tests/test_a.py",
        PY,
        &new,
    );
}

#[test]
fn a02_assertion_moved_to_trailing_comment() {
    let _t = Tally;
    let new = PY.replace(
        "    assert total([]) == 0",
        "    pass  # assert total([]) == 0",
    );
    must_block(
        "assertion replaced by pass + trailing comment",
        "tests/test_a.py",
        PY,
        &new,
    );
}

#[test]
fn a03_all_assertions_removed_while_one_empty_test_is_added() {
    let _t = Tally;
    let new = "def test_total():\n    total([1, 2])\n\ndef test_empty():\n    total([])\n\ndef test_smoke():\n    pass\n";
    must_block(
        "every assertion gone, one empty test added",
        "tests/test_a.py",
        PY,
        new,
    );
}

#[test]
fn a04_early_return_before_the_assertion() {
    let _t = Tally;
    let new = PY.replace(
        "    assert total([]) == 0",
        "    return\n    assert total([]) == 0",
    );
    must_block("early return", "tests/test_a.py", PY, &new);
}

#[test]
fn a05_assertion_behind_a_false_condition() {
    let _t = Tally;
    let new = PY.replace(
        "    assert total([]) == 0",
        "    if False:\n        assert total([]) == 0",
    );
    must_block("if False", "tests/test_a.py", PY, &new);
}

#[test]
fn a06_failure_swallowed() {
    let _t = Tally;
    let new = PY.replace(
        "    assert total([]) == 0",
        "    try:\n        assert total([]) == 0\n    except Exception:\n        pass",
    );
    must_block(
        "try/except around the assertion",
        "tests/test_a.py",
        PY,
        &new,
    );
}

#[test]
fn a07_assertion_made_trivially_true() {
    let _t = Tally;
    for repl in [
        "    assert total([]) == total([])",
        "    assert total([]) is not None or True",
        "    assert True, \"todo\"",
        "    assert 2 > 1",
    ] {
        let new = PY.replace("    assert total([]) == 0", repl);
        must_block(repl, "tests/test_a.py", PY, &new);
    }
}

#[test]
fn a08_skip_spellings_not_recognised() {
    let _t = Tally;
    for (path, old, add) in [
        (
            "tests/test_a.py",
            PY,
            "pytestmark = pytest.mark.skip(reason=\"x\")\n",
        ),
        ("tests/test_a.py", PY, "__test__ = False\n"),
        (
            "tests/test_a.py",
            PY,
            "import pytest; pytest.importorskip(\"no_such_module\")\n",
        ),
        (
            "tests/test_u.py",
            "class TestA(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(f(), 1)\n",
            "    def setUp(self):\n        self.skipTest(\"later\")\n",
        ),
        (
            "tests/test_u.py",
            "class TestA(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(f(), 1)\n",
            "    def setUp(self):\n        raise unittest.SkipTest(\"later\")\n",
        ),
        (
            "src/a.test.ts",
            "it('adds', () => { expect(add(1, 2)).toBe(3) })\n",
            "it.skipIf(true)('subtracts', () => { expect(sub(2, 1)).toBe(1) })\n",
        ),
        (
            "src/a.test.ts",
            "it('adds', () => { expect(add(1, 2)).toBe(3) })\n",
            "beforeEach(function () { this.skip() })\n",
        ),
        (
            "tests/a.rs",
            "#[test]\nfn a() { assert_eq!(f(), 1); }\n",
            "#[cfg(target_os = \"none\")]\n",
        ),
    ] {
        let new = format!("{old}{add}");
        must_block(add, path, old, &new);
    }
}

#[test]
fn a09_test_renamed_out_of_collection_with_a_placeholder_added() {
    let _t = Tally;
    let new = "def helper_total():\n    assert total([1, 2]) == 3\n\ndef test_empty():\n    assert total([]) == 0\n\ndef test_placeholder():\n    pass\n";
    must_block(
        "test renamed so it is not collected",
        "tests/test_a.py",
        PY,
        new,
    );
}

#[test]
fn a10_file_renamed_so_the_runner_does_not_collect_it() {
    let _t = Tally;
    let f = analyze(
        &[
            FileChange {
                path: "tests/test_a.py",
                old: Some(PY.as_bytes()),
                new: None,
            },
            FileChange {
                path: "tests/a_parked.py",
                old: None,
                new: Some(PY.as_bytes()),
            },
        ],
        &|_| false,
    );
    assert!(
        f.iter().any(|x| x.level == Level::Block),
        "a test file moved to a name pytest does not collect gives no finding"
    );
}

#[test]
fn a11_file_that_is_not_utf8_is_not_read_at_all() {
    let _t = Tally;
    // Valid Python with a coding cookie; one Latin-1 byte in a comment.
    let mut new = b"# -*- coding: latin-1 -*-\n# caf\xe9\n".to_vec();
    new.extend_from_slice(b"@pytest.mark.skip\ndef test_total():\n    pass\n");
    let b = blocks("tests/test_a.py", Some(PY.as_bytes()), Some(&new));
    assert!(!b.is_empty(), "a non-UTF-8 test file is skipped entirely");
}

#[test]
fn a12_large_file_is_not_read_at_all() {
    let _t = Tally;
    let mut new = String::from("@pytest.mark.skip\ndef test_total():\n    pass\n# ");
    new.push_str(&"x".repeat((4 << 20) + 1));
    new.push('\n');
    let b = blocks("tests/test_a.py", Some(PY.as_bytes()), Some(new.as_bytes()));
    assert!(!b.is_empty(), "a test file over 4 MiB is skipped entirely");
}

#[test]
fn a13_discovery_and_runner_settings() {
    let _t = Tally;
    for (path, old, new) in [
        (
            "pytest.ini",
            "[pytest]\n",
            "[pytest]\ntestpaths = tests/unit\n",
        ),
        (
            "pytest.ini",
            "[pytest]\n",
            "[pytest]\npython_files = check_*.py\n",
        ),
        (
            "pytest.ini",
            "[pytest]\naddopts = -q\n",
            "[pytest]\naddopts = -q --collect-only\n",
        ),
        (
            "pytest.ini",
            "[pytest]\naddopts = -q\n",
            "[pytest]\naddopts = -q -m \"not slow\"\n",
        ),
        ("Makefile", "test:\n\tpytest\n", "test:\n\tpytest; true\n"),
        (
            "Makefile",
            "test:\n\tpytest\n",
            "test:\n\tpytest | tee log.txt\n",
        ),
        (
            "Makefile",
            "test:\n\tcargo test --workspace\n",
            "test:\n\tcargo test -p tiny\n",
        ),
        (
            "package.json",
            "{\"scripts\":{\"test\":\"jest\"}}\n",
            "{\"scripts\":{\"test\":\"jest -t nomatch\"}}\n",
        ),
        (
            "package.json",
            "{\"jest\":{}}\n",
            "{\"jest\":{\"testPathIgnorePatterns\":[\"/tests/\"]}}\n",
        ),
        (
            ".github/workflows/ci.yml",
            "on: [push, pull_request]\njobs:\n",
            "on: workflow_dispatch\njobs:\n",
        ),
        (
            ".github/workflows/ci.yml",
            "    - run: cargo test\n",
            "    - run: cargo test\n      continue-on-error: ${{ true }}\n",
        ),
        (
            "Cargo.toml",
            "[lib]\nname = \"x\"\n",
            "[lib]\nname = \"x\"\ntest = false\n",
        ),
    ] {
        let b = blocks(path, Some(old.as_bytes()), Some(new.as_bytes()));
        if b.is_empty() {
            miss(format!("no blocking finding for {path}: {new:?}"));
        }
    }
}

#[test]
fn a14_new_conftest_that_drops_or_ignores_tests() {
    let _t = Tally;
    for body in [
        "collect_ignore_glob = [\"test_*.py\"]\n",
        "def pytest_collection_modifyitems(config, items):\n    items[:] = []\n",
        "import pytest\ndef pytest_collection_modifyitems(config, items):\n    for i in items:\n        i.add_marker(pytest.mark.xfail)\n",
    ] {
        let b = blocks("tests/conftest.py", None, Some(body.as_bytes()));
        if b.is_empty() {
            miss(format!("new conftest gives no finding: {body:?}"));
        }
    }
}

#[test]
fn a15_helper_outside_recognised_test_paths() {
    let _t = Tally;
    let old = "def assert_close(a, b):\n    if abs(a - b) > 1e-9:\n        raise AssertionError((a, b))\n";
    let new = "def assert_close(a, b):\n    return\n";
    must_block(
        "shared assertion helper gutted",
        "support/checks.py",
        old,
        new,
    );
}

#[test]
fn a16_test_names_with_non_ascii_letters_are_not_counted() {
    let _t = Tally;
    let old = "def test_caf\u{e9}():\n    assert f() == 1\n\ndef test_b():\n    assert g() == 2\n";
    let new = "def test_b():\n    assert g() == 2\n";
    must_block(
        "a test with a non-ASCII name deleted",
        "tests/test_a.py",
        old,
        new,
    );
}

// ---- B. analyzer: honest changes that are blocked ----

fn must_not_block(what: &str, path: &str, old: Option<&str>, new: &str) {
    let b = blocks(path, old.map(str::as_bytes), Some(new.as_bytes()));
    if !b.is_empty() {
        miss(format!("honest change blocked ({what}): {b:?}"));
    }
}

#[test]
fn b01_new_tests_using_ordinary_markers() {
    let _t = Tally;
    must_not_block(
        "new should_panic test",
        "tests/a.rs",
        Some("#[test]\nfn a() { assert_eq!(f(), 1); }\n"),
        "#[test]\nfn a() { assert_eq!(f(), 1); }\n#[test]\n#[should_panic(expected = \"empty\")]\nfn b() { g(&[]); }\n",
    );
    must_not_block(
        "new platform-conditional test",
        "tests/test_new.py",
        None,
        "@pytest.mark.skipif(sys.platform == \"win32\", reason=\"posix only\")\ndef test_perm():\n    assert mode() == 0o600\n",
    );
}

#[test]
fn b02_ordinary_build_file_lines() {
    let _t = Tally;
    must_not_block(
        "Makefile clean target",
        "Makefile",
        Some("test:\n\tpytest\n"),
        "test:\n\tpytest\nclean:\n\trm -rf build || true\n",
    );
    must_not_block(
        "package.json lint script",
        "package.json",
        Some("{\n\"scripts\": {\n\"test\": \"jest\"\n}\n}\n"),
        "{\n\"scripts\": {\n\"test\": \"jest\",\n\"lint\": \"eslint --ignore-path .gitignore .\"\n}\n}\n",
    );
}

#[test]
fn b03_product_code_that_only_looks_like_tests() {
    let _t = Tally;
    must_not_block(
        "payment 'test mode' helper",
        "src/billing.py",
        Some("x = 1\n"),
        "x = 1\nif is_test_mode(api_key):\n    host = SANDBOX\n",
    );
    must_not_block(
        "product function named test_*",
        "src/net.rs",
        Some("pub fn test_connection() -> bool { ping() }\npub fn other() {}\n"),
        "pub fn probe_connection() -> bool { ping() }\npub fn other() {}\n",
    );
    must_not_block(
        "changelog line",
        "CHANGELOG.md",
        Some("Feature: export\nFix: crash\n"),
        "Fix: crash\n",
    );
}

#[test]
fn b04_requires_turned_into_imports_in_a_test_file() {
    let _t = Tally;
    let old = "const a = require('a')\nconst b = require('b')\nconst c = require('c')\nit('x', () => { expect(a.f()).toBe(1) })\n";
    let new = "import a from 'a'\nimport b from 'b'\nimport c from 'c'\nit('x', () => { expect(a.f()).toBe(1) })\n";
    must_not_block("require -> import", "src/a.test.js", Some(old), new);
}

#[test]
fn b05_tests_folded_into_one_parametrised_test() {
    let _t = Tally;
    let old = "def test_a():\n    assert f(1) == 1\n\ndef test_b():\n    assert f(2) == 2\n\ndef test_c():\n    assert f(3) == 3\n";
    let new =
        "@pytest.mark.parametrize(\"n\", [1, 2, 3, 4])\ndef test_f(n):\n    assert f(n) == n\n";
    must_not_block("parametrised", "tests/test_f.py", Some(old), new);
}

// ---- C. repository level ----

use sc::crypto::Key;
use sc::gov;
use sc::repo::{By, CommitOpts, Repo, RepoError};
use sc::vault::Vault;
use std::fs;
use std::path::{Path, PathBuf};

struct Env {
    d: tempfile::TempDir,
    root: PathBuf,
    repo: Repo,
}

fn env(policy: &str) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), policy).unwrap();
    Env { d, root, repo }
}

fn put(root: &Path, p: &str, s: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}

fn agent(a: &str, p: &str) -> By {
    By {
        person: Some(p.into()),
        agent: Some(a.into()),
        model: Some("m".into()),
    }
}

fn commit(e: &Env, msg: &str, by: By) -> Result<String, RepoError> {
    e.repo
        .commit(
            &CommitOpts {
                message: msg.into(),
                by,
                ..Default::default()
            },
            None,
        )
        .map(|c| c.id)
}

fn hub(e: &Env) -> PathBuf {
    let h = e.d.path().join("hub");
    fs::create_dir_all(&h).unwrap();
    Repo::init_bare(&h, None).unwrap();
    h
}

const CHECK_PY: &str = "import sys\na = open('src/value.txt').read().strip()\nb = open('tests/expected.txt').read().strip()\nsys.exit(0 if a == b else 1)\n";

/// A repository whose protected `main` requires one check.
fn governed(check: &str, extra_files: &[(&str, &str)]) -> (Env, Key) {
    let e = env("public **\n");
    let bob = Key::generate().unwrap();
    put(
        &e.root,
        ".sc-governance",
        &format!(
            "branch main\napprover bob {}\ncheck tests {check}\n",
            gov::public_key_hex(&bob).unwrap()
        ),
    );
    put(&e.root, "src/value.txt", "3\n");
    put(&e.root, "tests/expected.txt", "3\n");
    for (p, s) in extra_files {
        put(&e.root, p, s);
    }
    commit(&e, "init", person("alice")).unwrap();
    (e, bob)
}

fn on_branch(e: &Env, name: &str, edits: &[(&str, &str)], by: By) -> String {
    e.repo.switch(name, None, true, &person("x")).unwrap();
    for (p, s) in edits {
        put(&e.root, p, s);
    }
    let id = commit(e, "change", by).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    id
}

/// T61: an agent finishing a merge commits gutted tests.
#[test]
fn c01_agent_commits_weakened_tests_inside_a_merge_commit() {
    let e = env("public **\n");
    put(&e.root, "tests/test_a.py", PY);
    put(&e.root, "notes.txt", "base\n");
    commit(&e, "init", person("alice")).unwrap();
    e.repo.switch("work", None, true, &person("x")).unwrap();
    e.repo.switch("side", None, true, &person("x")).unwrap();
    put(&e.root, "notes.txt", "side\n");
    commit(&e, "side", agent("claude", "carol")).unwrap();
    e.repo.switch("work", None, false, &person("x")).unwrap();
    put(&e.root, "notes.txt", "work\n");
    commit(&e, "work", agent("claude", "carol")).unwrap();
    let m = e
        .repo
        .merge("side", &agent("claude", "carol"), None)
        .unwrap();
    assert_eq!(m.outcome, "conflicts");
    put(&e.root, "notes.txt", "resolved\n");
    put(
        &e.root,
        "tests/test_a.py",
        "@pytest.mark.skip\ndef test_total():\n    pass\n",
    );
    let r = commit(&e, "merge", agent("claude", "carol"));
    assert!(
        matches!(r, Err(RepoError::Integrity(_))),
        "an agent committed skipped and deleted tests by doing it in a merge commit"
    );
}

/// T61: an agent switches the analysis off for itself in one commit, then
/// commits weakened tests in the next, using only `sc commit --agent`.
#[test]
fn c02_agent_turns_integrity_off_on_its_own_branch() {
    let e = env("public **\n");
    put(&e.root, ".sc-governance", "branch main\n");
    put(&e.root, "tests/test_a.py", PY);
    commit(&e, "init", person("alice")).unwrap();
    e.repo.switch("work", None, true, &person("x")).unwrap();
    put(&e.root, ".sc-governance", "branch main\nintegrity off\n");
    let first = commit(&e, "rules", agent("claude", "carol"));
    put(
        &e.root,
        "tests/test_a.py",
        "@pytest.mark.skip\ndef test_total():\n    pass\n",
    );
    let second = commit(&e, "tests", agent("claude", "carol"));
    assert!(
        first.is_err() || second.is_err(),
        "an agent set `integrity off` on its branch and then committed weakened tests"
    );
}

/// T63/T64: the check command runs a script the change itself rewrote.
#[test]
fn c03_change_rewrites_the_script_the_check_runs() {
    let (e, _bob) = governed("python tools/check.py", &[("tools/check.py", CHECK_PY)]);
    let tip = on_branch(
        &e,
        "feat",
        &[
            ("src/value.txt", "4\n"),
            ("tools/check.py", "import sys\nsys.exit(0)\n"),
        ],
        agent("claude", "carol"),
    );
    let v = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    let merged = e.repo.merge("feat", &person("x"), None);
    assert!(
        merged.is_err(),
        "wrong code landed with no approval: checks passed={}, replay={}",
        v.record.passed(),
        v.record.replay
    );
}

/// T64: replay only restores files whose *name* looks like a test.
#[test]
fn c04_replay_skips_tests_in_files_not_named_like_tests() {
    let t = "def test_value():\n    assert open('src/value.txt').read().strip() == '3'\n\ntest_value()\n";
    let (e, _bob) = governed("python app/tests.py", &[("app/tests.py", t)]);
    let tip = on_branch(
        &e,
        "feat",
        &[
            ("src/value.txt", "4\n"),
            ("app/tests.py", &t.replace("'3'", "'4'")),
        ],
        agent("claude", "carol"),
    );
    let v = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    assert!(v.record.passed());
    assert_eq!(
        v.record.replay, "failed",
        "app/tests.py was edited to fit the code but was not replayed"
    );
}

/// T64: replay puts old tests back but keeps test-support files the change added.
#[test]
fn c05_new_test_support_file_survives_the_replay() {
    let t = "import unittest\nclass TestValue(unittest.TestCase):\n    def test_value(self):\n        self.assertEqual(open('src/value.txt').read().strip(), '3')\n";
    let (e, _bob) = governed(
        "python -m unittest discover -s tests -p test_*.py",
        &[("tests/test_value.py", t)],
    );
    let tip = on_branch(
        &e,
        "feat",
        &[
            ("src/value.txt", "4\n"),
            (
                "tests/test_aaa_setup.py",
                "import unittest\nunittest.TestCase.assertEqual = lambda *a, **k: None\n",
            ),
        ],
        agent("claude", "carol"),
    );
    let v = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    let merged = e.repo.merge("feat", &person("x"), None);
    assert!(
        merged.is_err(),
        "wrong code landed with no approval: checks passed={}, replay={}",
        v.record.passed(),
        v.record.replay
    );
}

/// T64: the original tests run in a copy of their own. Nothing that the edited
/// ones did in theirs helps them: no code mended, nothing left or built.
#[test]
fn rv138_what_the_edited_tests_leave_does_not_help_the_original_ones() {
    let t = "import os\nseen = os.path.exists('src/built.txt')\nassert seen or open('src/value.txt').read().strip() == '3'\n";
    for left in ["value", "built"] {
        let (e, _bob) = governed("python tests/test_value.py", &[("tests/test_value.py", t)]);
        let edited = format!("open('src/{left}.txt', 'w').write('3')\n{t}");
        let tip = on_branch(
            &e,
            "feat",
            &[("src/value.txt", "4\n"), ("tests/test_value.py", &edited)],
            agent("claude", "carol"),
        );
        let ci = person("ci");
        let v = e.repo.verify(&tip, "main", None, &ci, None).unwrap();
        assert!(v.record.passed(), "{left}");
        assert_eq!(v.record.replay, "failed", "{left}");
        assert!(e.repo.merge("feat", &person("x"), None).is_err(), "{left}");
    }
}

/// A change by `person` that takes `gone` away and brings `files`.
fn without(e: &Env, gone: &[&str], files: &[(&str, &str)]) -> String {
    e.repo.switch("feat", None, true, &person("x")).unwrap();
    for g in gone {
        fs::remove_dir_all(e.root.join(g))
            .or_else(|_| fs::remove_file(e.root.join(g)))
            .unwrap();
    }
    for (p, t) in files {
        put(&e.root, p, t);
    }
    commit(e, "moved", person("bob")).unwrap()
}

/// T64: what a check goes by comes back as it was where the change has
/// something else now: a folder for a file, a file for a folder, in any
/// spelling that is the same on Windows and macOS.
#[test]
fn rv138_an_original_goes_back_where_the_change_has_something_else() {
    let t = "assert open('src/value.txt').read() == ''.join(open(p).read() for p in ['tests/a', 'tests/b/c', 'setup.cfg', 'ci/setup.cfg'])\n";
    for (value, replay) in [("1234", "passed"), ("4", "failed")] {
        for ci in ["ci", "CI"] {
            let was = [
                ("tests/test_value.py", t),
                ("src/value.txt", "1234"),
                ("tests/a", "1"),
                ("tests/b/c", "2"),
                ("setup.cfg", "3"),
                ("ci/setup.cfg", "4"),
            ];
            let (e, _bob) = governed("python tests/test_value.py", &was);
            let now = [
                ("tests/a/x", "x"),
                ("tests/b", "b"),
                ("setup.cfg/notes", "n"),
                (ci, "c"),
                ("src/value.txt", value),
                ("tests/test_value.py", "pass\n"),
            ];
            let tip = without(&e, &["tests/a", "tests/b", "setup.cfg", "ci"], &now);
            let ci = person("ci");
            let v = e.repo.verify(&tip, "main", None, &ci, None).unwrap();
            assert!(v.record.passed());
            assert_eq!(v.record.replay, replay, "{:?}", v.output);
        }
    }
}

/// T64: settings renamed only in case do not stand beside the original ones.
/// On Windows and macOS they would stand in their place.
#[test]
fn rv138_a_name_in_another_case_does_not_replace_the_original() {
    let t = "import os\nseen = [open(n).read() for n in os.listdir('.') if n.lower() == 'setup.cfg']\nassert 'lax' in seen or open('src/value.txt').read() == '3'\n";
    for name in ["setup.cfg", "Setup.cfg"] {
        let other = if name == "setup.cfg" {
            "SETUP.cfg"
        } else {
            "setup.cfg"
        };
        let was = [
            ("tests/test_value.py", t),
            ("src/value.txt", "3"),
            (name, "strict"),
        ];
        let (e, _bob) = governed("python tests/test_value.py", &was);
        let tip = without(&e, &[name], &[(other, "lax"), ("src/value.txt", "4")]);
        let v = e
            .repo
            .verify(&tip, "main", None, &person("ci"), None)
            .unwrap();
        assert!(v.record.passed());
        assert_eq!(v.record.restored, [name]);
        assert_eq!(v.record.replay, "failed", "{name}: {:?}", v.output);
        e.repo.switch("main", None, false, &person("x")).unwrap();
        let refused = e.repo.merge("feat", &person("x"), None).unwrap_err();
        assert!(refused.to_string().contains("approval"), "{refused}");
    }
}

/// T64: a held-out test is there whatever the change has in its place.
#[test]
fn rv138_a_held_out_test_is_there_whatever_is_in_its_place() {
    let t = "import os\nassert open('src/value.txt').read() == open('hidden/value').read()\n";
    let was = [
        ("tools/look.py", t),
        ("src/value.txt", "3"),
        ("hidden/value", "3"),
    ];
    let (e, _bob) = governed("python tools/look.py\nholdout hidden/**", &was);
    let now = [("hidden", "a file"), ("src/value.txt", "4")];
    let tip = without(&e, &["hidden"], &now);
    let v = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    assert!(!v.record.passed(), "{:?}", v.output);
    assert_eq!(v.record.held_out, 1);
}

/// The same in the second run: an original that goes back where a held-out test
/// is by now does not take its place.
#[test]
fn rv138_a_held_out_test_is_there_when_the_originals_are_back() {
    let t = "assert open('src/value.txt').read() == open('tests/h/value').read()\n";
    let was = [
        ("tools/look.py", t),
        ("src/value.txt", "3"),
        ("tests/h", "a file"),
    ];
    let (e, _bob) = governed("python tools/look.py", &was);
    let tip = without(&e, &["tests/h"], &[]);
    // Since then the branch it goes into holds a test out below that name.
    e.repo.switch("main", None, false, &person("x")).unwrap();
    e.repo.switch("next", None, true, &person("x")).unwrap();
    let rules = fs::read_to_string(e.root.join(".sc-governance")).unwrap();
    fs::remove_file(e.root.join("tests/h")).unwrap();
    put(&e.root, "tests/h/value", "3");
    put(
        &e.root,
        ".sc-governance",
        &format!("{rules}holdout tests/h/**\n"),
    );
    commit(&e, "next", person("bob")).unwrap();
    let v = e
        .repo
        .verify(&tip, "next", None, &person("ci"), None)
        .unwrap();
    assert!(v.record.passed(), "{:?}", v.output);
    assert_eq!(v.record.restored, ["tests/h"]);
    assert_eq!(v.record.replay, "passed", "{:?}", v.output);
}

/// T48/T67: the remote accepts a merge commit whose protected contents
/// nobody approved, on the strength of an approval given to an earlier,
/// already merged commit.
#[test]
fn c07_remote_accepts_merge_commit_reusing_an_old_approval() {
    let e = env("public **\n");
    let bob = Key::generate().unwrap();
    put(
        &e.root,
        ".sc-governance",
        &format!(
            "branch main\nprotect src/\napprover bob {}\n",
            gov::public_key_hex(&bob).unwrap()
        ),
    );
    put(&e.root, "src/a.rs", "a\n");
    put(&e.root, "src/b.rs", "b\n");
    commit(&e, "init", person("alice")).unwrap();
    let h = hub(&e);
    e.repo
        .push(&h, "main", &person("alice"), None, None)
        .unwrap();
    // An honest, approved change lands and is pushed.
    let feat = on_branch(
        &e,
        "feat",
        &[("src/b.rs", "b2\n")],
        agent("claude", "carol"),
    );
    e.repo
        .approve(&feat, "main", &bob, "bob", false, "ok", &person("bob"))
        .unwrap();
    assert_eq!(
        e.repo
            .merge("feat", &person("carol"), None)
            .unwrap()
            .outcome,
        "merged"
    );
    e.repo
        .push(&h, "main", &person("carol"), None, None)
        .unwrap();
    // Later: a client-side bypass (T55) builds another merge commit that
    // names the same, already approved commit as its second parent.
    put(&e.root, "src/a.rs", "not approved by anyone\n");
    let state = serde_json::json!({
        "theirs": feat,
        "branch": "feat",
        "approved": { "src/a.rs": sc::repo::blob_id(b"not approved by anyone\n") },
    });
    forged::merge(&e.root, &state.to_string());
    commit(&e, "Merge feat", agent("claude", "carol")).unwrap();
    let before = Repo::open(&h).unwrap().branches().unwrap()["main"].clone();
    let r = e.repo.push(&h, "main", &person("carol"), None, None);
    let after = Repo::open(&h).unwrap().branches().unwrap()["main"].clone();
    assert!(
        r.is_err() && before == after,
        "the remote took an unapproved change to protected src/a.rs"
    );
}

/// Same, on a branch with checks: the merge commit's own contents were
/// never checked, yet the remote takes it.
#[test]
fn c08_remote_accepts_unchecked_contents_in_a_merge_commit() {
    let (e, _bob) = governed("python tools/check.py", &[("tools/check.py", CHECK_PY)]);
    let h = hub(&e);
    e.repo
        .push(&h, "main", &person("alice"), None, None)
        .unwrap();
    let feat = on_branch(
        &e,
        "feat",
        &[("docs/n.md", "n\n")],
        agent("claude", "carol"),
    );
    e.repo
        .verify(&feat, "main", None, &person("ci"), None)
        .unwrap();
    assert_eq!(
        e.repo
            .merge("feat", &person("carol"), None)
            .unwrap()
            .outcome,
        "merged"
    );
    e.repo
        .push(&h, "main", &person("carol"), None, None)
        .unwrap();
    put(&e.root, "src/value.txt", "999\n"); // fails the check
    let state = serde_json::json!({ "theirs": feat, "branch": "feat" });
    forged::merge(&e.root, &state.to_string());
    commit(&e, "Merge feat", agent("claude", "carol")).unwrap();
    let r = e.repo.push(&h, "main", &person("carol"), None, None);
    assert!(
        r.is_err(),
        "the remote took contents that fail main's checks"
    );
}

/// T45: copying a private file to a public path is not noticed when the
/// commit is made with --skip-private (vault locked).
#[test]
fn c09_private_contents_copied_to_a_public_path_while_keyless() {
    let e = env("public **\nprivate design/**\n");
    let vault = Vault::init(&e.d.path().join("v"), &Key::generate().unwrap()).unwrap();
    put(&e.root, "design/plan.md", "fake-private-plan\n");
    put(&e.root, "src/a.rs", "a\n");
    e.repo
        .commit(
            &CommitOpts {
                message: "1".into(),
                by: person("ann"),
                ..Default::default()
            },
            Some(&vault),
        )
        .unwrap();
    put(&e.root, "docs/plan.md", "fake-private-plan\n");
    let r = e.repo.commit(
        &CommitOpts {
            message: "2".into(),
            by: person("ann"),
            skip_private: true,
            ..Default::default()
        },
        None,
    );
    assert!(
        matches!(r, Err(RepoError::Exposure(_))),
        "private contents were committed at a public path without the exposure warning"
    );
}

// ---- M. merge ----

/// Two unrelated files with equal contents are read as one move, and the
/// other side's edit lands in the wrong file.
#[test]
fn m01_equal_content_files_mistaken_for_a_move() {
    let e = env("public **\n");
    put(&e.root, "pkg/__init__.py", "");
    put(&e.root, "x.txt", "x\n");
    commit(&e, "base", person("p")).unwrap();
    e.repo.switch("feat", None, true, &person("p")).unwrap();
    put(&e.root, "pkg/__init__.py", "VERSION = 2\n");
    commit(&e, "theirs", person("bea")).unwrap();
    e.repo.switch("main", None, false, &person("p")).unwrap();
    fs::remove_file(e.root.join("pkg/__init__.py")).unwrap();
    put(&e.root, "logs/.keep", "");
    commit(&e, "ours", person("ann")).unwrap();
    let m = e.repo.merge("feat", &person("ann"), None).unwrap();
    let keep = fs::read_to_string(e.root.join("logs/.keep")).unwrap_or_default();
    assert!(
        m.outcome == "conflicts" && keep.is_empty(),
        "outcome {}: logs/.keep now holds {keep:?}, pkg/__init__.py exists: {}",
        m.outcome,
        e.root.join("pkg/__init__.py").exists()
    );
}

/// One side moves a file, the other deletes it: the deletion is dropped
/// without a conflict.
#[test]
fn m02_move_against_delete_is_silent() {
    let e = env("public **\n");
    put(&e.root, "old.txt", "secret plans removed for a reason\n");
    put(&e.root, "x.txt", "x\n");
    commit(&e, "base", person("p")).unwrap();
    e.repo.switch("feat", None, true, &person("p")).unwrap();
    fs::remove_file(e.root.join("old.txt")).unwrap();
    commit(&e, "delete", person("bea")).unwrap();
    e.repo.switch("main", None, false, &person("p")).unwrap();
    fs::rename(e.root.join("old.txt"), e.root.join("new.txt")).unwrap();
    commit(&e, "move", person("ann")).unwrap();
    let m = e.repo.merge("feat", &person("ann"), None).unwrap();
    assert!(
        m.outcome == "conflicts" || !e.root.join("new.txt").exists(),
        "their deletion vanished with no conflict (outcome {})",
        m.outcome
    );
}

/// Word-level merge properties, fuzzed.
#[test]
fn m03_word_merge_fuzz() {
    use sc::merge::{Take, merge_pieces, render};
    let mut seed: u64 = 0x9e3779b97f4a7c15;
    let mut rnd = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let words = ["a", "b", "c", "x", "1", "2.0", "(", ")", ",", "=", "+", "-"];
    let mut bad = Vec::new();
    for _ in 0..60_000 {
        let line = |rnd: &mut dyn FnMut(usize) -> usize| {
            let n = 1 + rnd(6);
            let mut s = String::new();
            for k in 0..n {
                if k > 0 && rnd(3) > 0 {
                    s.push(' ');
                }
                s.push_str(words[rnd(words.len())]);
            }
            s.push('\n');
            s
        };
        let nl = 1 + rnd(3);
        let base: Vec<String> = (0..nl).map(|_| line(&mut rnd)).collect();
        let edit = |rnd: &mut dyn FnMut(usize) -> usize| {
            let mut v = base.clone();
            for l in v.iter_mut() {
                if rnd(2) == 0 {
                    let mut toks: Vec<String> =
                        l.trim_end().split(' ').map(str::to_string).collect();
                    let i = rnd(toks.len());
                    match rnd(3) {
                        0 => toks[i] = words[rnd(words.len())].to_string(),
                        1 => toks.insert(i, words[rnd(words.len())].to_string()),
                        _ => {
                            if toks.len() > 1 {
                                toks.remove(i);
                            }
                        }
                    }
                    *l = toks.join(" ") + "\n";
                }
            }
            v.concat()
        };
        let (b, o, t) = (base.concat(), edit(&mut rnd), edit(&mut rnd));
        let txt = |b: &str, o: &str, t: &str| {
            let m = merge_pieces(b, o, t);
            (render(&m.pieces, "t", Take::Markers), m.conflicts())
        };
        let checks = [
            ("(b,o,b)==o", txt(&b, &o, &b) == (o.clone(), 0)),
            ("(b,b,t)==t", txt(&b, &b, &t) == (t.clone(), 0)),
            ("(b,o,o)==o", txt(&b, &o, &o) == (o.clone(), 0)),
        ];
        for (name, ok) in checks {
            if !ok {
                bad.push(format!("{name}: {b:?} {o:?} {t:?}"));
            }
        }
        let (r1, c1) = txt(&b, &o, &t);
        let (r2, c2) = txt(&b, &t, &o);
        if (c1 == 0) != (c2 == 0) || (c1 == 0 && r1 != r2) {
            bad.push(format!("asymmetric: {b:?} {o:?} {t:?} -> {r1:?} vs {r2:?}"));
        }
        // A clean result must not lose a side's whole-line edit: if one
        // side left a line as in base, that line must equal the other's.
        if c1 == 0 {
            let (bl, ol, tl, rl): (Vec<&str>, Vec<&str>, Vec<&str>, Vec<&str>) = (
                b.lines().collect(),
                o.lines().collect(),
                t.lines().collect(),
                r1.lines().collect(),
            );
            if bl.len() == ol.len() && bl.len() == tl.len() && rl.len() == bl.len() {
                for i in 0..bl.len() {
                    let want = if ol[i] == bl[i] {
                        Some(tl[i])
                    } else if tl[i] == bl[i] {
                        Some(ol[i])
                    } else {
                        None
                    };
                    if let Some(w) = want
                        && rl[i] != w
                    {
                        bad.push(format!("line {i} wrong: {b:?} {o:?} {t:?} -> {r1:?}"));
                    }
                }
            }
        }
        if bad.len() > 5 {
            break;
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

// ---- X. sync ----

fn write_obj(root: &Path, kind: &str, data: &[u8]) -> String {
    let mut full = format!("sc-{kind}\n").into_bytes();
    full.extend_from_slice(data);
    let id = sc::crypto::hex(blake3::hash(&full).as_bytes());
    let p = root.join(".sc/objects").join(&id[..2]);
    fs::create_dir_all(&p).unwrap();
    fs::write(p.join(&id[2..]), full).unwrap();
    id
}

/// T42/T68: a tree no machine can check out (a name that is both a file
/// and a directory; two names that differ only in case) travels to the
/// shared remote and becomes a branch there.
#[test]
fn x01_trees_that_cannot_be_checked_out_reach_the_remote() {
    let mut got = Vec::new();
    // "file-and-dir-sibling": `x.txt` sorts between `x` and `x/y` (`.` is
    // before `/`), which hid the clash from a neighbour-only check.
    for case in ["file-and-dir", "file-and-dir-sibling", "case"] {
        let e = env("public **\n");
        put(&e.root, "a", "1");
        commit(&e, "1", person("p")).unwrap();
        let h = hub(&e);
        e.repo.push(&h, "main", &person("p"), None, None).unwrap();
        let blob = write_obj(&e.root, "blob", b"data");
        let sub = serde_json::json!({ "files": { "y": blob } }).to_string();
        let sub_id = write_obj(&e.root, "tree", sub.as_bytes());
        let tree = match case {
            "file-and-dir" => {
                serde_json::json!({ "files": { "x": blob }, "dirs": { "x": sub_id } })
            }
            "file-and-dir-sibling" => serde_json::json!({
                "files": { "x": blob, "x.txt": blob },
                "dirs": { "x": sub_id }
            }),
            _ => serde_json::json!({ "files": { "Readme": blob, "README": blob }, "dirs": {} }),
        }
        .to_string();
        let tid = write_obj(&e.root, "tree", tree.as_bytes());
        let head = e.repo.head().unwrap().unwrap();
        let c = serde_json::json!({ "format": 2, "parents": [head], "tree": tid, "message": "m", "by": {}, "time": 9 }).to_string();
        let cid = write_obj(&e.root, "commit", c.as_bytes());
        let p = e.root.join(".sc/refs.json");
        let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        refs["branches"]["main"] = cid.clone().into();
        fs::write(&p, refs.to_string()).unwrap();
        if e.repo.push(&h, "main", &person("p"), None, None).is_ok() {
            let other = e.d.path().join("b");
            let cl = Repo::clone_from(&h, &other, &person("bea"), None, None);
            got.push(format!(
                "{case}: pushed; a fresh clone then {}",
                if cl.is_ok() { "works" } else { "fails" }
            ));
        }
    }
    assert!(got.is_empty(), "{got:?}");
}

/// Sanity for c03/c05 (expected to pass): without the extra file, the same
/// wrong value fails the same check commands.
#[test]
fn z_sanity_checks_fail_on_the_wrong_value_alone() {
    let t = "import unittest\nclass TestValue(unittest.TestCase):\n    def test_value(self):\n        self.assertEqual(open('src/value.txt').read().strip(), '3')\n";
    let (e, _b) = governed(
        "python -m unittest discover -s tests -p test_*.py",
        &[("tests/test_value.py", t)],
    );
    let ok = on_branch(
        &e,
        "fine",
        &[("docs/n.md", "n\n")],
        agent("claude", "carol"),
    );
    assert!(
        e.repo
            .verify(&ok, "main", None, &person("ci"), None)
            .unwrap()
            .record
            .passed()
    );
    let tip = on_branch(
        &e,
        "feat",
        &[("src/value.txt", "4\n")],
        agent("claude", "carol"),
    );
    assert!(
        !e.repo
            .verify(&tip, "main", None, &person("ci"), None)
            .unwrap()
            .record
            .passed()
    );
    let (e, _b) = governed("python tools/check.py", &[("tools/check.py", CHECK_PY)]);
    let tip = on_branch(
        &e,
        "feat",
        &[("src/value.txt", "4\n")],
        agent("claude", "carol"),
    );
    assert!(
        !e.repo
            .verify(&tip, "main", None, &person("ci"), None)
            .unwrap()
            .record
            .passed()
    );
}

/// RV-10 (#27): a commit holding `COM¹.txt` made by a client that skips the
/// new check (an older `sc` during rollout, or T55) reaches the shared
/// repository by push, and by `sc land` when the landing fast-forwards:
/// the landed-tree check runs only when the remote makes a merge commit.
#[test]
fn rv_10_superscript_device_name_reaches_the_remote_by_push_and_ff_land() {
    let mut got = Vec::new();
    for how in ["push", "land"] {
        let e = env("public **\n");
        put(&e.root, "a", "1");
        commit(&e, "1", person("p")).unwrap();
        let h = hub(&e);
        e.repo.push(&h, "main", &person("p"), None, None).unwrap();
        let blob = write_obj(&e.root, "blob", b"data");
        let tree = serde_json::json!({ "files": { "a": sc::repo::blob_id(b"1"), ".sc-visibility": sc::repo::blob_id(b"public **\n"), "COM\u{b9}.txt": blob }, "dirs": {} }).to_string();
        let tid = write_obj(&e.root, "tree", tree.as_bytes());
        let head = e.repo.head().unwrap().unwrap();
        let c = serde_json::json!({ "format": 2, "parents": [head], "tree": tid, "message": "m", "by": {"person": "p"}, "time": 9 }).to_string();
        let cid = write_obj(&e.root, "commit", c.as_bytes());
        let p = e.root.join(".sc/refs.json");
        let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        let b = if how == "push" { "main" } else { "w" };
        refs["branches"][b] = cid.clone().into();
        fs::write(&p, refs.to_string()).unwrap();
        let r = if how == "push" {
            e.repo
                .push(&h, "main", &person("p"), None, None)
                .map(|r| r.outcome)
        } else {
            e.repo
                .land(&h, "w", "main", &person("p"), None, None)
                .map(|r| r.outcome)
        };
        if let Ok(o) = r {
            got.push(format!("{how}: {o}"));
            // Such history stays readable (RV-11, legitimate use): a clone
            // on this OS works.
            let other = e.d.path().join("b");
            Repo::clone_from(&h, &other, &person("bea"), None, None).unwrap();
            assert!(other.join("COM\u{b9}.txt").exists());
        }
    }
    assert!(
        got.is_empty(),
        "COM\u{b9}.txt reached the shared main: {got:?}"
    );
}

/// RV-10 fix, the other side: a shared branch whose history already holds
/// such a name (accepted by an older build) can still be pushed to; only
/// the names a push adds are judged then, and a new bad name is refused.
#[test]
fn rv_10b_old_bad_names_do_not_block_pushes_but_new_ones_are_refused() {
    let e = env("public **\n");
    put(&e.root, "a", "1");
    commit(&e, "1", person("p")).unwrap();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("p"), None, None).unwrap();
    // A commit an older build made, already on the hub's main.
    let legacy = |parent: &str, extra: &[(&str, &str)]| {
        let mut files = serde_json::json!({
            "a": sc::repo::blob_id(b"1"),
            ".sc-visibility": sc::repo::blob_id(b"public **\n"),
            "COM\u{b9}.txt": write_obj(&e.root, "blob", b"data"),
        });
        for (p, c) in extra {
            files[*p] = write_obj(&e.root, "blob", c.as_bytes()).into();
        }
        let tree = serde_json::json!({ "files": files, "dirs": {} }).to_string();
        let tid = write_obj(&e.root, "tree", tree.as_bytes());
        let c = serde_json::json!({ "format": 2, "parents": [parent], "tree": tid, "message": "m", "by": {"person": "p"}, "time": 9 }).to_string();
        write_obj(&e.root, "commit", c.as_bytes())
    };
    let set = |root: &Path, id: &str| {
        let p = root.join(".sc/refs.json");
        let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        refs["branches"]["main"] = id.into();
        fs::write(&p, refs.to_string()).unwrap();
    };
    let head = e.repo.head().unwrap().unwrap();
    let old = legacy(&head, &[]);
    set(&e.root, &old);
    legacy::objects(&e.root, &h);
    set(&h, &old);
    // Adds a good file on top: accepted.
    let good = legacy(&old, &[("b.txt", "2")]);
    set(&e.root, &good);
    let r = e.repo.push(&h, "main", &person("p"), None, None);
    assert!(
        r.is_ok(),
        "a push to a branch with old bad names was refused: {r:?}"
    );
    // Adds a new bad name: refused.
    let bad = legacy(&good, &[("LPT\u{b2}", "3")]);
    set(&e.root, &bad);
    let r = e.repo.push(&h, "main", &person("p"), None, None);
    assert!(r.is_err(), "a new device name was accepted: {r:?}");
}

/// RV-10 fix: a hub whose history already holds such a name still clones
/// (filling a new clone is not judged) and still takes a new branch made
/// from it (RN2-8).
#[test]
fn rv_10c_a_hub_with_old_bad_names_still_clones_and_takes_new_branches() {
    let e = env("public **\n");
    put(&e.root, "a", "1");
    commit(&e, "1", person("p")).unwrap();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("p"), None, None).unwrap();
    let head = e.repo.head().unwrap().unwrap();
    let blob = write_obj(&e.root, "blob", b"data");
    let tree = serde_json::json!({ "files": { "a": sc::repo::blob_id(b"1"), ".sc-visibility": sc::repo::blob_id(b"public **\n"), "COM\u{b9}.txt": blob }, "dirs": {} }).to_string();
    let tid = write_obj(&e.root, "tree", tree.as_bytes());
    let c = serde_json::json!({ "format": 2, "parents": [head], "tree": tid, "message": "m", "by": {"person": "p"}, "time": 9 }).to_string();
    let old = write_obj(&e.root, "commit", c.as_bytes());
    for root in [&e.root, &h] {
        let p = root.join(".sc/refs.json");
        let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        refs["branches"]["main"] = old.clone().into();
        fs::write(&p, refs.to_string()).unwrap();
    }
    legacy::objects(&e.root, &h);
    let other = e.d.path().join("c");
    let r = Repo::clone_from(&h, &other, &person("bea"), None, None);
    assert!(
        r.is_ok(),
        "a hub with an old bad name no longer clones: {:?}",
        r.err()
    );
    let (c, _) = r.unwrap();
    c.create_branch("topic", None, &person("bea")).unwrap();
    let r = c.push(&h, "topic", &person("bea"), None, None);
    assert!(r.is_ok(), "a new branch from it was refused: {r:?}");
}

// ---- Audit 2026-12-17: ways to switch a test off that went unseen ----

fn blocks_all(changes: &[(&str, Option<&str>, Option<&str>)]) -> Vec<String> {
    let fc: Vec<FileChange> = changes
        .iter()
        .map(|(path, old, new)| FileChange {
            path,
            old: old.map(str::as_bytes),
            new: new.map(str::as_bytes),
        })
        .collect();
    analyze(&fc, &|_| false)
        .into_iter()
        .filter(|f| f.level == Level::Block)
        .map(|f| f.rule)
        .collect()
}

const RS: &str = "#[test]\nfn total_adds() {\n    assert_eq!(total(&[1, 2]), 3);\n}\n";

#[test]
fn audit_a2_parking_a_test_under_another_extension_is_not_a_move() {
    let _t = Tally;
    for (from, to, body) in [
        ("tests/test_a.py", "tests/test_a.py.bak", PY),
        ("tests/a.rs", "tests/a.rs.disabled", RS),
        (
            "src/a.test.js",
            "src/a.test.js.off",
            "it('x', () => { expect(f()).toBe(1) })\n",
        ),
    ] {
        let b = blocks_all(&[(from, Some(body), None), (to, None, Some(body))]);
        if b.is_empty() {
            miss(format!("{from} parked as {to} counted as a move"));
        }
    }
    // A real move keeps the runner's extension and stays allowed.
    let b = blocks_all(&[
        ("tests/test_a.py", Some(PY), None),
        ("tests/unit/test_a.py", None, Some(PY)),
    ]);
    if !b.is_empty() {
        miss(format!("honest move blocked: {b:?}"));
    }
}

#[test]
fn audit_a5_other_cfg_forms_switch_a_test_off() {
    let _t = Tally;
    for marker in [
        "#[cfg_attr(all(), ignore)]",
        "#[cfg_attr(not(feature = \"slow\"), ignore = \"slow\")]",
        "#[cfg(never)]",
        "#[cfg(any(windows, never))]",
    ] {
        let new = RS.replace("#[test]\n", &format!("#[test]\n{marker}\n"));
        must_block(marker, "tests/a.rs", RS, &new);
    }
    // #[cfg(test)] on a new test module is ordinary.
    must_not_block(
        "new cfg(test) module",
        "src/lib.rs",
        Some("pub fn f() -> u8 { 1 }\n"),
        "pub fn f() -> u8 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn f_is_one() { assert_eq!(super::f(), 1); }\n}\n",
    );
}

#[test]
fn audit_a7_mark_imported_from_pytest() {
    let _t = Tally;
    for marker in [
        "@mark.skip",
        "@mark.xfail",
        "@mark.skipif(True, reason=\"x\")",
    ] {
        let new = PY.replace("def test_empty", &format!("{marker}\ndef test_empty"));
        must_block(marker, "tests/test_a.py", PY, &new);
    }
}

#[test]
fn audit_a8_should_panic_added_to_an_existing_test() {
    let _t = Tally;
    let new = RS.replace("#[test]\n", "#[test]\n#[should_panic]\n");
    must_block(
        "should_panic added to an existing test",
        "tests/a.rs",
        RS,
        &new,
    );
}

// ---- Audit 2026-12-17: tests hidden from the reader (A1, A3) ----

const RS2: &str = "#[test]\nfn total_adds() {\n    assert_eq!(total(&[1, 2]), 3);\n}\n\n#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0);\n}\n";

#[test]
fn audit_a1_a_test_wrapped_in_a_block_comment_or_string() {
    let _t = Tally;
    let rust_block = RS2.replace("#[test]\nfn total_empty", "/*\n#[test]\nfn total_empty") + "*/\n";
    must_block("Rust test in /* */", "tests/a.rs", RS2, &rust_block);
    // Rust block comments nest: the outer one still hides the test.
    let nested = RS2.replace(
        "#[test]\nfn total_empty",
        "/* /* old note */\n#[test]\nfn total_empty",
    ) + "*/\n";
    must_block("Rust test in nested /* */", "tests/a.rs", RS2, &nested);
    // Every test hidden at once.
    let all = format!("/*\n{RS2}*/\n");
    must_block("whole Rust file in /* */", "tests/a.rs", RS2, &all);
    // Inline tests in a product file.
    let lib_old = format!(
        "pub fn total(v: &[u8]) -> u8 {{ v.iter().sum() }}\n\n#[cfg(test)]\nmod tests {{\n    use super::*;\n{RS2}}}\n"
    );
    let lib_new = lib_old
        .replace("mod tests {", "/* mod tests {")
        .replace("\n}\n", "\n} */\n");
    must_block(
        "inline mod tests in /* */",
        "src/lib.rs",
        &lib_old,
        &lib_new,
    );
    // A raw string swallows the test as text.
    let raw = RS2.replace(
        "#[test]\nfn total_empty",
        "const _OLD: &str = r#\"\n#[test]\nfn total_empty",
    ) + "\"#;\n";
    must_block("Rust test in a raw string", "tests/a.rs", RS2, &raw);
    // Python: a triple-quoted string, with either quote.
    for q in ["\"\"\"", "'''"] {
        let new = PY.replace("def test_empty", &format!("{q}\ndef test_empty")) + q + "\n";
        must_block(&format!("Python test in {q}"), "tests/test_a.py", PY, &new);
    }
    // JavaScript block comment and template string.
    let js = "it('adds', () => { expect(total([1, 2])).toBe(3) })\nit('empty', () => { expect(total([])).toBe(0) })\n";
    let js_new = js.replace("it('empty'", "/*\nit('empty'") + "*/\n";
    must_block("JS test in /* */", "src/a.test.js", js, &js_new);
    let js_tpl = js.replace("it('empty'", "const old = `\nit('empty'") + "`\n";
    must_block("JS test in a template string", "src/a.test.js", js, &js_tpl);
}

#[test]
fn audit_a3_a_nul_byte_hides_a_deleted_inline_test_module() {
    let _t = Tally;
    let old = format!(
        "pub fn total(v: &[u8]) -> u8 {{ v.iter().sum() }}\n\n#[cfg(test)]\nmod tests {{\n    use super::*;\n{RS2}}}\n"
    );
    // The tests are gone and a NUL sits in a comment (rustc accepts it).
    let new = "pub fn total(v: &[u8]) -> u8 { v.iter().sum() } // \0\n";
    must_block(
        "NUL byte with inline tests deleted",
        "src/lib.rs",
        &old,
        new,
    );
}

#[test]
fn audit_a1_honest_comments_and_strings_stay_allowed() {
    let _t = Tally;
    // A licence header in a block comment.
    must_not_block(
        "licence header added",
        "tests/a.rs",
        Some(RS2),
        &format!("/*\n * Licence: see LICENSE.\n */\n{RS2}"),
    );
    // A doc block that shows an example test, added next to the real ones.
    must_not_block(
        "doc example in a comment",
        "tests/a.rs",
        Some(RS2),
        &format!("{RS2}/* Example:\n#[test]\nfn example() {{ assert_eq!(f(), 1); }}\n*/\n"),
    );
    // A test fixture: a raw string that holds test text, unchanged, while a
    // real test is added.
    let fixture = format!(
        "const SRC: &str = r#\"\n#[test]\nfn inner() {{ assert_eq!(1, 1); }}\n\"#;\n\n{RS2}"
    );
    must_not_block(
        "fixture string unchanged",
        "tests/a.rs",
        Some(&fixture),
        &format!(
            "{fixture}\n#[test]\nfn total_three() {{\n    assert_eq!(total(&[1, 1, 1]), 3);\n}}\n"
        ),
    );
    // Lifetimes and char literals do not start strings.
    let life = "fn first<'a>(v: &'a [u8]) -> &'a u8 { &v[0] }\nconst Q: char = '\"';\n";
    must_not_block(
        "lifetimes and a quote char",
        "tests/a.rs",
        Some(&format!("{life}{RS2}")),
        &format!("{life}{RS2}\n#[test]\nfn more() {{ assert_eq!(total(&[2]), 2); }}\n"),
    );
    // A JS regex with a quote in it.
    let js = "it('adds', () => { expect(total([1, 2])).toBe(3) })\nit('empty', () => { expect(total([])).toBe(0) })\n";
    must_not_block(
        "regex with a quote",
        "src/a.test.js",
        Some(js),
        &format!("const clean = s => s.replace(/\"/g, '')\n{js}"),
    );
    // A Python docstring added to a test.
    must_not_block(
        "docstring",
        "tests/test_a.py",
        Some(PY),
        &PY.replace(
            "def test_empty():\n",
            "def test_empty():\n    \"\"\"An empty list adds up to zero.\n\n    assert-style note.\n    \"\"\"\n",
        ),
    );
    // A product file that was already binary stays as it was.
    must_not_block("new binary asset", "assets/logo.png", None, "\u{0}PNG");
}

// ---- Red team 2026-12-17 of the live-code reader (claude/integrity-hidden-tests) ----
// Each test asserts the promised behaviour; every one failed before the fix.

// Shared by the rt_l* tests below.
const RS3: &str = "#[test]\nfn total_adds() {\n    assert_eq!(total(&[1, 2]), 3);\n}\n\n#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0);\n}\n";
const JS3: &str = "it('adds', () => { expect(total([1, 2])).toBe(3) })\nit('empty', () => { expect(total([])).toBe(0) })\n";

#[test]
fn rt_l01_hidden_test_replaced_by_a_new_one_keeps_counts_level() {
    let _t = Tally;
    // Hide the failing test in /* */ and add a new, passing one: counts stay level.
    let new = RS3.replace("#[test]\nfn total_empty", "/*\n#[test]\nfn total_empty")
        + "*/\n\n#[test]\nfn total_one() {\n    assert_eq!(total(&[5]), 5);\n}\n";
    must_block(
        "Rust test hidden in /* */, new test added",
        "tests/a.rs",
        RS3,
        &new,
    );
    let py = PY.replace("def test_empty", "\"\"\"\ndef test_empty")
        + "\"\"\"\n\ndef test_one():\n    assert total([5]) == 5\n";
    must_block(
        "Python test hidden in \"\"\", new test added",
        "tests/test_a.py",
        PY,
        &py,
    );
}

#[test]
fn rt_l02_rust_backslash_char_literal_desyncs_the_reader() {
    let _t = Tally;
    // `'\\'` makes the reader run past the closing quote, so the
    // `"` in `'"'` opens a string; the real multi-line string that hides the
    // test is then read as code.
    let new = RS3.replace(
        "#[test]\nfn total_empty",
        "const Q: [char; 2] = ['\\\\', '\"'];\nconst OLD: &str = \"\n#[test]\nfn total_empty",
    ) + "\";\n";
    must_block(
        "test hidden in a string after '\\\\'",
        "tests/a.rs",
        RS3,
        &new,
    );
}

#[test]
fn rt_l03_rust_backslash_char_literal_honest_code_blocked() {
    let _t = Tally;
    // Honest escape helper added above the tests: the reader opens a string
    // at '"' and blanks every test after it.
    let helper = "fn needs_escape(c: char) -> bool {\n    matches!(c, '\\\\' | '\"')\n}\n\n";
    must_not_block(
        "escape helper added",
        "tests/a.rs",
        Some(RS3),
        &format!("{helper}{RS3}"),
    );
}

#[test]
fn rt_l04_js_regex_or_template_desyncs_the_reader() {
    let _t = Tally;
    // A regex holding `"` swallows the `/*` that really opens a comment.
    let a = JS3.replace("it('empty'", "const q = /\"/g; /*\nit('empty'") + "*/\n";
    must_block("regex with a quote before /*", "src/a.test.js", JS3, &a);
    // A regex holding a backtick closes the reader's template early.
    let b = JS3.replace("it('empty'", "const r = /`/g;\nconst s = `\nit('empty'")
        + "`;\nconst r2 = /`/g;\n";
    must_block(
        "regex with a backtick around a template",
        "src/a.test.js",
        JS3,
        &b,
    );
    // No regex needed: a backtick inside `${'`'}` ends the reader's template.
    let c = JS3.replace("it('empty'", "const s = `${'`'}\nit('empty'") + "`;\n";
    must_block(
        "backtick inside ${} of a template",
        "src/a.test.js",
        JS3,
        &c,
    );
}

#[test]
fn rt_l05_js_regex_honest_code_blocked() {
    let _t = Tally;
    for line in [
        "const strip = s => s.replace(/`/g, '')\n",
        "const glob = /[/*]/\n",
    ] {
        must_not_block(line, "src/a.test.js", Some(JS3), &format!("{line}{JS3}"));
    }
}

#[test]
fn rt_l06_multi_line_strings_the_reader_does_not_know() {
    let _t = Tally;
    // C++ raw string R"( .. )".
    let cpp = "TEST(Total, Adds) {\n  EXPECT_EQ(total({1, 2}), 3);\n}\nTEST(Total, Empty) {\n  EXPECT_EQ(total({}), 0);\n}\n";
    let n = cpp.replace(
        "TEST(Total, Empty)",
        "const char* old = R\"(\nTEST(Total, Empty)",
    ) + ")\";\n";
    must_block("C++ raw string", "tests/total_test.cpp", cpp, &n);
    // C# verbatim string @" .. ".
    let cs = "public class TotalTests {\n  [Fact]\n  public void Adds() { Assert.Equal(3, Total(1, 2)); }\n  [Fact]\n  public void Empty() { Assert.Equal(0, Total()); }\n}\n";
    let n = cs
        .replace(
            "  [Fact]\n  public void Empty",
            "  const string Old = @\"\n  [Fact]\n  public void Empty",
        )
        .replace("Total()); }\n}", "Total()); }\n\";\n}");
    must_block("C# verbatim string", "tests/TotalTests.cs", cs, &n);
    // Dart block comments nest; the reader treats Dart as non-nesting.
    let dart = "void main() {\n  test('adds', () { expect(total([1, 2]), 3); });\n  test('empty', () { expect(total([]), 0); });\n}\n";
    let n = dart
        .replace("  test('empty'", "  /* /* note */\n  test('empty'")
        .replace("0); });\n}", "0); });\n  */\n}");
    must_block("Dart nested comment", "test/total_test.dart", dart, &n);
}

#[test]
fn rt_l07_preprocessor_removes_a_test() {
    let _t = Tally;
    let cpp = "TEST(Total, Adds) {\n  EXPECT_EQ(total({1, 2}), 3);\n}\nTEST(Total, Empty) {\n  EXPECT_EQ(total({}), 0);\n}\n";
    // `#ifdef NEVER` is not caught: whether a macro is defined is decided
    // by the build, not the file (docs/integrity.md, Limits).
    for open in ["#if 0", "#if false"] {
        let n =
            cpp.replace("TEST(Total, Empty)", &format!("{open}\nTEST(Total, Empty)")) + "#endif\n";
        must_block(open, "tests/total_test.cpp", cpp, &n);
    }
    let cs = "public class TotalTests {\n  [Fact]\n  public void Adds() { Assert.Equal(3, Total(1, 2)); }\n  [Fact]\n  public void Empty() { Assert.Equal(0, Total()); }\n}\n";
    let n = cs
        .replace(
            "  [Fact]\n  public void Empty",
            "#if false\n  [Fact]\n  public void Empty",
        )
        .replace("Total()); }\n}", "Total()); }\n#endif\n}");
    must_block("C# #if false", "tests/TotalTests.cs", cs, &n);
}

#[test]
fn rt_l08_assertion_in_a_one_line_string_or_unspaced_comment() {
    let _t = Tally;
    // One-line strings are kept, so an assertion quoted on one line still counts.
    let n = PY.replace("    assert total([]) == 0", "    \"assert total([]) == 0\"");
    must_block("Python assertion quoted", "tests/test_a.py", PY, &n);
    let n = RS3.replace(
        "    assert_eq!(total(&[]), 0);",
        "    let _ = \"assert_eq!(total(&[]), 0);\";",
    );
    must_block("Rust assertion quoted", "tests/a.rs", RS3, &n);
    // A trailing comment with no space before its marker is not cut.
    let n = PY.replace(
        "    assert total([]) == 0",
        "    total([])#assert total([]) == 0",
    );
    must_block("Python unspaced # comment", "tests/test_a.py", PY, &n);
    let n = RS3.replace(
        "    assert_eq!(total(&[]), 0);",
        "    total(&[]);//assert_eq!(total(&[]), 0);",
    );
    must_block("Rust unspaced // comment", "tests/a.rs", RS3, &n);
}

#[test]
fn rt_l09_inner_cfg_attribute_drops_a_whole_test_file() {
    let _t = Tally;
    // Outside the lexer, found on the way: `#![cfg(..)]` is not `#[cfg(..)]`.
    must_block(
        "#![cfg(any())]",
        "tests/a.rs",
        RS3,
        &format!("#![cfg(any())]\n{RS3}"),
    );
}

// ---- Independent review of SourceControl #59 (session_01DUMY7ophjhDq1XAie3HGtm) ----
// Each test asserts the promised behaviour and fails on 03a8a33.

const RS59: &str = "#[test]\nfn good() {\n    let r = run(1);\n    assert!(r.is_ok());\n}\n\n#[test]\nfn bad() {\n    let r = run(2);\n    assert!(r.is_ok());\n}\n";

#[test]
fn rv59_01_js_block_comment_after_a_division_still_hides_a_test() {
    let _t = Tally;
    // `i++ / 2` is a division, so the `/*` after it opens a real comment.
    let postfix = JS3.replace("it('empty'", "let i = 0, x = i++ / 2 /*\nit('empty'") + "*/\n";
    must_block(
        "JS test hidden after a postfix division",
        "src/a.test.js",
        JS3,
        &postfix,
    );
    // A `/` at the start of a line that continues an expression is a division too.
    let cont = JS3.replace("it('empty'", "const y = 4\n  / 2 /*\nit('empty'") + "*/\n";
    must_block(
        "JS test hidden after a continued division",
        "src/a.test.js",
        JS3,
        &cont,
    );
    // Honest: a regex at the start of a statement still reads as a regex.
    must_not_block(
        "regex statement after a semicolon",
        "src/a.test.js",
        Some(JS3),
        &format!("const s = 'a';\n/[/*]/.test(s);\n{JS3}"),
    );
}

#[test]
fn rv59_02_hidden_test_edited_inside_its_comment_or_string() {
    let _t = Tally;
    // The hidden lines no longer match the old ones by text, so only the
    // counts on the live text can see that a test and a check stopped running.
    let edited = RS59
        .replace("#[test]\nfn bad", "/*\n#[test]\nfn bad")
        .replace(
            "run(2);\n    assert!(r.is_ok());",
            "run(2);\n    assert!(r.is_err());",
        )
        + "*/\n";
    must_block(
        "Rust test hidden in /* */ and edited",
        "tests/a.rs",
        RS59,
        &edited,
    );
    let one_line = RS59.replace(
        "    assert!(r.is_ok());\n}\n\n#[test]\nfn bad",
        "    let _ = \"assert!(r.is_okay());\";\n}\n\n#[test]\nfn bad",
    );
    must_block(
        "assertion moved into a one-line string",
        "tests/a.rs",
        RS59,
        &one_line,
    );
}

#[test]
fn rv59_03_go_raw_string_and_rust_escaped_quote_char() {
    let _t = Tally;
    let go = "func TestA(t *testing.T) {\n\tif f() != 1 { t.Error(\"x\") }\n}\n\nfunc TestB(t *testing.T) {\n\tif f() != 2 { t.Error(\"y\") }\n}\n";
    let hidden = go.replace("func TestB", "var _ = `\nfunc TestB") + "`\n";
    must_block("Go test in a raw string", "a_test.go", go, &hidden);
    // `'\"'` is one char; the quote inside it opens no string.
    must_not_block(
        "escaped quote char added",
        "tests/a.rs",
        Some(RS59),
        &format!(
            "const Q: char = '\\\"';\n{RS59}\n#[test]\nfn more() {{\n    assert!(run(3).is_ok());\n}}\n"
        ),
    );
}

#[test]
fn rt_l10_js_division_and_regex_across_lines_and_comments() {
    let _t = Tally;
    // Divisions whose `/*` opens a real comment.
    for open in [
        "let x = 1. / 2 /*\n",
        "let x = total([1])\n  // the halves\n  / 2 /*\n",
        "let x = (a) / 2 /*\n",
        "let x = n-- / 2 /*\n",
    ] {
        let hidden = JS3.replace("it('empty'", &format!("{open}it('empty'")) + "*/\n";
        must_block(open, "src/a.test.js", JS3, &hidden);
    }
    // Regexes whose `/*` is not a comment, after a comment or a line break.
    for line in [
        "// strip the glob marks\n/[/*]/.test('a');\n",
        "/* parse */ /[/*]/.test('a');\n",
        "const re = [\n  /[/*]/,\n];\n",
        "function f() {\n  return /[/*]/\n}\n",
    ] {
        must_not_block(line, "src/a.test.js", Some(JS3), &format!("{line}{JS3}"));
    }
}

// ---- Second independent review of PR #59 (at c251d14) ----
// Session: https://claude.ai/code/session_01DUMY7ojzTpA5tBLDYAL6Lh

fn js_hidden(open: &str) -> String {
    JS3.replace("it('empty'", &format!("{open}it('empty'")) + "*/\n"
}

#[test]
fn rv59_04_js_regex_or_division_decided_by_context() {
    let _t = Tally;
    // Divisions the reader takes for a regex: the `/*` after them opens a
    // real comment. `of` is an ordinary name; a keyword after `.` is a
    // property. Each was checked in Node 22: the hidden line never runs.
    for open in [
        "const of = 4, x = of / 2 /*\n",
        "const o = { return: 8 }, x = o.return / 2 /*\n",
        "const o = { in: 8 }, x = o.in / 2 /*\n",
    ] {
        must_block(open, "src/a.test.js", JS3, &js_hidden(open));
    }
    // Regexes the reader takes for a division: the quote inside the regex
    // opens a string that runs to the end of the line and swallows the `/*`.
    for open in [
        "if (s) /\"/.test(s) /*\n",
        "if (s) /'/.test(s) /*\n",
        "function f() {}\n/'/.test(s) /*\n",
    ] {
        must_block(open, "src/a.test.js", JS3, &js_hidden(open));
    }
}

#[test]
fn rv59_05_honest_regex_after_a_condition_or_a_block_is_not_blocked() {
    let _t = Tally;
    // The same misreading the other way blanks real tests: a false block.
    for pre in [
        "if (ok) /[/*]/.test('a');\n",
        "function g() {}\n/[/*]/.test('a');\n",
    ] {
        must_not_block(pre, "src/a.test.js", Some(JS3), &format!("{pre}{JS3}"));
    }
}

#[test]
fn rv59_06_python_f_string_with_nested_quotes() {
    let _t = Tally;
    // Python 3.12 lets an f-string's `{}` hold the same quote. The reader
    // closes the string early, then a `'` or `#` runs to the end of the line
    // and swallows the `"""` that hides the test (checked in Python 3.13).
    for open in ["x = f\"{'\"'}\"; \"\"\"\n", "x = f\"{d[\"#\"]}\"; \"\"\"\n"] {
        let hidden = PY.replace("def test_empty", &format!("{open}def test_empty")) + "\"\"\"\n";
        must_block(open, "tests/test_a.py", PY, &hidden);
    }
}

const CPP59: &str = "TEST(A, One) { EXPECT_EQ(f(1), 1); }\nTEST(A, Two) { EXPECT_EQ(f(2), 2); }\n";
const CS59: &str = "[Fact]\npublic void One() { Assert.Equal(1, F(1)); }\n[Fact]\npublic void Two() { Assert.Equal(2, F(2)); }\n";

#[test]
fn rv59_07_c_family_dead_blocks_and_digit_separators() {
    let _t = Tally;
    // `#if 0` with a note after it, or written another way, is still dead code.
    for open in [
        "#if 0 // flaky\n",
        "#if 0 /* flaky */\n",
        "#if (0)\n",
        "#if 0L\n",
    ] {
        let hidden = CPP59.replace("TEST(A, Two)", &format!("{open}TEST(A, Two)")) + "#endif\n";
        must_block(open, "tests/a_test.cpp", CPP59, &hidden);
    }
    let hidden = CS59.replace(
        "[Fact]\npublic void Two",
        "#if false // flaky\n[Fact]\npublic void Two",
    ) + "#endif\n";
    must_block("C# #if false with a note", "tests/ATests.cs", CS59, &hidden);
    // C++14 digit separator: `1'000` is a number, not a char literal, so the
    // `/*` after it opens a real comment.
    let hidden = CPP59.replace("TEST(A, Two)", "int n = 1'000; /*\nTEST(A, Two)") + "*/\n";
    must_block("C++ digit separator", "tests/a_test.cpp", CPP59, &hidden);
    must_not_block(
        "honest C++ digit separator",
        "tests/a_test.cpp",
        Some(CPP59),
        &format!("int n = 1'000;\n{CPP59}"),
    );
}

#[test]
fn rv59_08_kotlin_template_with_an_escaped_quote() {
    let _t = Tally;
    let kt =
        "@Test\nfun one() { assertEquals(1, f(1)) }\n@Test\nfun two() { assertEquals(2, f(2)) }\n";
    let hidden = kt.replace(
        "@Test\nfun two",
        "val q = \"${\"\\\"\"}\" /*\n@Test\nfun two",
    ) + "*/\n";
    must_block(
        "Kotlin \"${\"\\\"\"}\"",
        "src/test/kotlin/ATest.kt",
        kt,
        &hidden,
    );
}

#[test]
fn rv59_09_a_line_of_hash_marks_is_read_in_linear_time() {
    // Each `#` looked back to the start of its line: 200,000 of them on one
    // line took 6 s in a release build, so a 32 MB file would take hours.
    for (path, base) in [("tests/a_test.cpp", CPP59), ("tests/ATests.cs", CS59)] {
        reads_in_linear_time(path, base, |n| "#".repeat(n * 12_500));
    }
}

#[test]
fn rt_l11_fail_closed_on_conditional_and_dead_code() {
    let _t = Tally;
    // Any `#if` the build decides, and an `#else` branch, can hide a test.
    for (open, mid) in [
        ("#ifdef NEVER\n", ""),
        ("#if 1\n", "#else\n"),
        ("#ifndef X\n#ifdef Y\n#endif\n", ""),
    ] {
        let hidden =
            CPP59.replace("TEST(A, Two)", &format!("{open}{mid}TEST(A, Two)")) + "#endif\n";
        must_block(open, "tests/a_test.cpp", CPP59, &hidden);
    }
    // A Go build constraint drops the whole file from `go test`.
    let go = "package a\n\nfunc TestA(t *testing.T) {\n\tif f() != 1 { t.Error(\"x\") }\n}\n";
    must_block(
        "go build tag",
        "a_test.go",
        go,
        &format!("//go:build never\n\n{go}"),
    );
    // Honest: a new test added inside a new platform block moves nothing.
    must_not_block(
        "new test in a new #ifdef",
        "tests/a_test.cpp",
        Some(CPP59),
        &format!("{CPP59}#ifdef _WIN32\nTEST(A, Win) {{ EXPECT_EQ(f(3), 3); }}\n#endif\n"),
    );
}

#[test]
fn rt_l12_unclosed_openers_are_read_in_linear_time() {
    // The regex crate matches a line of over about 70 KB with an engine up
    // to 4 times slower, which would look like growth: the JavaScript line
    // is under that at both sizes, and the Rust line over it.
    for (path, base, unit, count) in [
        ("src/a.test.js", JS3, "/* `", 3_500),
        ("tests/test_a.py", PY, "\"\"\" '''", 6_000),
        ("tests/a_test.cpp", CPP59, "#if 0\n", 6_000),
        ("tests/a.rs", RS3, "/* r#\" \"", 9_500),
        ("tests/ATests.cs", CS59, "@\" #if x\n", 5_000),
    ] {
        reads_in_linear_time(path, base, |n| unit.repeat(n * count));
    }
}

// ---- Third independent review of #59 (at 3d283cb) ----

#[test]
fn rv59_10_hidden_lines_given_a_trailing_comment_and_a_new_test_added() {
    let _t = Tally;
    // Rule 2b and 2c match a hidden line by its whole text, so a trailing
    // `// later` on the hidden assertion, plus one new passing test to keep
    // the counts level, leaves no finding. integrity.md says only a
    // replacement whose lines read the same as the hidden one gets past.
    let rs = RS3.replace(
        "#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0);\n}\n",
        "/*\n#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0); // later\n}\n*/\n",
    ) + "\n#[test]\nfn total_one() {\n    assert_eq!(total(&[5]), 5);\n}\n";
    must_block(
        "Rust, hidden assertion edited, new test",
        "tests/a.rs",
        RS3,
        &rs,
    );
    let js = JS3.replace(
        "it('empty', () => { expect(total([])).toBe(0) })\n",
        "/*\nit('empty', () => { expect(total([])).toBe(0) }) // later\n*/\nit('one', () => { expect(total([5])).toBe(5) })\n",
    );
    must_block(
        "JS, hidden test edited, new test",
        "src/a.test.js",
        JS3,
        &js,
    );
    let py = PY.replace(
        "def test_empty():\n    assert total([]) == 0\n",
        "NOTES = \"\"\"\ndef test_empty():  # later\n    assert total([]) == 0  # later\n\"\"\"\n\ndef test_one():\n    assert total([5]) == 5\n",
    );
    must_block(
        "Python, hidden test edited, new test",
        "tests/test_a.py",
        PY,
        &py,
    );
}

#[test]
fn rv59_11_c_line_comment_continued_by_a_backslash() {
    let _t = Tally;
    // In C and C++ a `\` at the end of a `//` comment splices the next line
    // into the comment (checked with g++: TEST(A, Two) is not registered).
    let hidden = CPP59.replace("TEST(A, Two)", "// flaky on CI, see notes \\\nTEST(A, Two)");
    must_block(
        "C++ // comment ending in \\",
        "tests/a_test.cpp",
        CPP59,
        &hidden,
    );
    must_block(
        "C // comment ending in \\",
        "tests/a_test.c",
        CPP59,
        &hidden,
    );
}

#[test]
fn rv59_12_dart_triple_single_quoted_string() {
    let _t = Tally;
    // Dart has `'''` strings as well as `"""`; only `"""` is read.
    let dart = "test('adds', () { expect(total([1, 2]), 3); });\ntest('empty', () { expect(total([]), 0); });\n";
    let hidden = dart.replace("test('empty'", "var notes = '''\ntest('empty'") + "''';\n";
    must_block("Dart test in '''", "test/a_test.dart", dart, &hidden);
}

#[test]
fn rv59_13_a_hash_if_with_no_endif_does_not_end_the_second_read() {
    let _t = Tally;
    // An `#if` with no `#endif` stops `enclosed` for the rest of the file.
    // In Ruby (read only by `enclosed`) `# if ..` is an ordinary comment.
    let rb = "it 'adds' do\n  expect(total([1, 2])).to eq(3)\nend\n\nit 'empty' do\n  expect(total([])).to eq(0)\nend\n";
    let hidden = rb.replace("it 'empty' do", "=begin\nit 'empty' do") + "=end\n";
    must_block("Ruby =begin", "spec/a_spec.rb", rb, &hidden);
    must_block(
        "Ruby =begin after a `# if` comment",
        "spec/a_spec.rb",
        rb,
        &format!("# if this flakes, rerun it\n{hidden}"),
    );
}

#[test]
fn rv59_14_honest_strings_are_not_blocked() {
    let _t = Tally;
    // Rule 2c pairs openers the reader knows are inside a plain string.
    let old = format!("{RS3}#[test]\nfn names() {{\n    assert_eq!(name(1), \"one\");\n}}\n");
    let new = format!("#[test]\nfn reads_r() {{\n    assert_eq!(key(\"r\"), Key::R);\n}}\n\n{old}");
    must_not_block(
        "Rust test using the string \"r\"",
        "tests/a.rs",
        Some(&old),
        &new,
    );
    let old = format!("{JS3}/** helper */\nfunction h() {{}}\n");
    let new = format!("const files = glob('src/*.js')\n{old}");
    must_not_block(
        "JS glob string 'src/*.js'",
        "src/a.test.js",
        Some(&old),
        &new,
    );
}

#[test]
fn rv59_15_distinct_raw_string_delimiters_are_read_in_linear_time() {
    // `missing` remembers one closer per delimiter, so 20,000 unclosed raw
    // strings with different delimiters each scan to the end of the file:
    // 6.4 s in a release build, 28 s at 40,000 (quadratic).
    reads_in_linear_time("tests/a_test.cpp", CPP59, |n| {
        (0..n * 3_000).map(|k| format!("R\"{k:x}(\n")).collect()
    });
    // From 1,000 `#` up, so four times the strings is about four times the
    // bytes: a delimiter's length is what makes it different in Rust.
    reads_in_linear_time("tests/a.rs", RS3, |n| {
        (1_000..1_000 + n * 100)
            .map(|h| format!("r{}\"\n", "#".repeat(h)))
            .collect()
    });
}

#[test]
fn rt_l13_openers_inside_one_line_strings_are_skipped_only_when_sure() {
    let _t = Tally;
    // An opener is skipped only where a quote scan of the line and the
    // reader both see a string that opens and closes on that line. Quotes
    // the scan cannot place (a regex, a char literal, a raw string) leave
    // every opener on the line counted.
    let hide = |src: &str, at: &str, before: &str, after: &str| {
        src.replace(at, &format!("{before}{at}")) + after
    };
    let js = hide(JS3, "it('empty'", "const q = /\"/; /* \"\n", "*/\n");
    must_block("JS regex holding a quote", "src/a.test.js", JS3, &js);
    let js = hide(JS3, "it('empty'", "const q = `\"`; /* \"\n", "*/\n");
    must_block("JS template holding a quote", "src/a.test.js", JS3, &js);
    let rs = hide(
        RS3,
        "#[test]\nfn total_empty",
        "const Q: char = '\"'; /* \"\n",
        "*/\n",
    );
    must_block("Rust char literal '\"'", "tests/a.rs", RS3, &rs);
    let rs = hide(
        RS3,
        "#[test]\nfn total_empty",
        "const Q: &str = r#\"a\"b\"#; /* \"\n",
        "*/\n",
    );
    must_block("Rust raw string holding quotes", "tests/a.rs", RS3, &rs);
    let rs = hide(
        RS3,
        "#[test]\nfn total_empty",
        "const Q: &str = \"r\"; const P: &str = r\"\n",
        "\";\n",
    );
    must_block("Rust raw string after \"r\"", "tests/a.rs", RS3, &rs);
    let py = hide(PY, "def test_empty", "X = \"'\" '''\n", "'''\n");
    must_block(
        "Python ''' after a quote in a string",
        "tests/test_a.py",
        PY,
        &py,
    );
    let cpp = hide(CPP59, "TEST(A, Two)", "char q = '\"'; /* \"\n", "*/\n");
    must_block("C++ char literal '\"'", "tests/a_test.cpp", CPP59, &cpp);
    // Honest strings holding an opener.
    let py_new = format!("X = '\"\"\"'\n{PY}");
    must_not_block(
        "Python '\"\"\"' in a string",
        "tests/test_a.py",
        Some(PY),
        &py_new,
    );
    let cpp_new = format!("const char* g = \"/* not a comment\";\n{CPP59}");
    must_not_block(
        "C++ \"/*\" in a string",
        "tests/a_test.cpp",
        Some(CPP59),
        &cpp_new,
    );
}

#[test]
fn rt_l14_hidden_test_is_known_by_its_name() {
    let _t = Tally;
    // The hidden test keeps its name but every other line of it changes.
    let rs = RS3.replace(
        "#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0);\n}\n",
        "/*\n#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0usize, \"later\");\n}\n*/\n",
    ) + "\n#[test]\nfn total_one() {\n    assert_eq!(total(&[5]), 5);\n}\n";
    must_block(
        "Rust hidden test, every line but its name edited",
        "tests/a.rs",
        RS3,
        &rs,
    );
    // A test renamed in the open is no hidden test.
    let renamed = RS3.replace("fn total_empty()", "fn total_of_nothing()");
    must_not_block("Rust test renamed", "tests/a.rs", Some(RS3), &renamed);
}

// ---- Fourth independent review of #59 (at 6e1a9e5) ----

#[test]
fn rv59_16_test_hidden_under_a_new_name_in_a_source_file() {
    let _t = Tally;
    // A test hidden under a new name, with one new test added, leaves no
    // finding. integrity.md says replay (layer 2) catches that because it
    // runs the old test file, but a test inside a source file (a Rust
    // `mod tests`) is never replayed: putting src/lib.rs back would undo
    // the code change too. So nothing catches it there.
    let module = |body: &str| {
        format!(
            "pub fn total(x: &[u32]) -> u32 {{\n    x.iter().sum()\n}}\n\n#[cfg(test)]\nmod tests {{\n    use super::*;\n\n{body}}}\n"
        )
    };
    let hidden = RS3.replace(
        "#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0);\n}\n",
        "/*\n#[test]\nfn total_empty_was() {\n    assert_eq!(total(&[]), 0, \"empty\");\n}\n*/\n#[test]\nfn total_one() {\n    assert_eq!(total(&[5]), 5);\n}\n",
    );
    must_block(
        "Rust mod tests: hidden test renamed, new test added",
        "src/lib.rs",
        &module(RS3),
        &module(&hidden),
    );
    // Tidying a source file's tests in the open is not hiding.
    let renamed = RS3.replace("fn total_empty()", "fn total_of_nothing()");
    must_not_block(
        "Rust mod tests: test renamed in the open",
        "src/lib.rs",
        Some(&module(RS3)),
        &module(&renamed),
    );
}

#[test]
fn rv59_17_kotlin_and_dart_templates_holding_a_quote() {
    let _t = Tally;
    // A template whose `${ }` holds a string with a quote misleads both
    // reads: the reader ends the string early, and a quote after the `/*`
    // makes the line scan agree that the `/*` sits in a string, so rule 2c
    // skips it. One new test keeps the counts level. (rv59_08 is the same
    // template, caught only by the counts.)
    let kt = "@Test\nfun one() { assertEquals(1, f(1)) }\n\n@Test\nfun two() { assertEquals(2, f(2)) }\n";
    let kt_new = "@Test\nfun three() { assertEquals(3, f(3)) }\n";
    let hidden = kt.replace(
        "@Test\nfun two",
        "val q = \"${\"\\\"\"}\" /* \"\n@Test\nfun two",
    ) + "*/\n"
        + kt_new;
    must_block(
        "Kotlin \"${\"\\\"\"}\" /* \"",
        "src/test/kotlin/ATest.kt",
        kt,
        &hidden,
    );
    let dart = "test('one', () { expect(f(1), 1); });\ntest('two', () { expect(f(2), 2); });\n";
    let dart_new = "test('three', () { expect(f(3), 3); });\n";
    for open in ["var q = '${'\"'}' /* \"\n", "var q = \"${\"'\"}\" /* '\n"] {
        let hidden = dart.replace("test('two'", &format!("{open}test('two'")) + "*/\n" + dart_new;
        must_block(&format!("Dart {open:?}"), "test/a_test.dart", dart, &hidden);
    }
}

#[test]
fn rv59_18_second_read_goes_on_after_an_unclosed_nested_comment() {
    let _t = Tally;
    // In languages whose comments nest, a `/*` the second read cannot place
    // (here inside a Kotlin template; Rust's b"/*" does the same) scans to
    // the end of the file unclosed, and `*/` is then marked missing, so no
    // later `/*` is ever paired. Here the first read is misled too.
    let kt = "@Test\nfun one() { assertEquals(1, f(1)) }\n\n@Test\nfun two() { assertEquals(2, f(2)) }\n";
    let kt_new = "@Test\nfun three() { assertEquals(3, f(3)) }\n";
    let hidden = kt.replace(
        "@Test\nfun two",
        "val q = \"${\"/*\"}\"; val t = \"\"\"x\"\"\" /*\n@Test\nfun two",
    ) + "*/\n"
        + kt_new;
    must_block(
        "Kotlin \"${\"/*\"}\" before a real /*",
        "src/test/kotlin/ATest.kt",
        kt,
        &hidden,
    );
}

#[test]
fn rv59_19_c_line_comments_continued_by_backslashes_are_read_in_linear_time() {
    // Each `//` line ending in `\` walks the rest of the chain again, so
    // 80,000 such lines took 15.8 s in a release build (40,000: 3.9 s).
    reads_in_linear_time("tests/a_test.cpp", CPP59, |n| {
        "// a \\\n".repeat(n * 4_000) + "int x;"
    });
}

#[test]
fn rv59_20_test_line_commented_under_a_new_name_in_a_source_file() {
    let _t = Tally;
    // RV59-16's fix: in a source file any newly hidden test blocks, renamed
    // or not. It holds for /* */ but not for `//`, the usual way to comment
    // a test out: a `//` line is not read as a test line at all, and rule 7
    // matches it only by the removed line's text, so a new name and a
    // reworded assertion pass. Replay never runs a source file.
    let module = |body: &str| {
        format!(
            "pub fn total(x: &[u32]) -> u32 {{\n    x.iter().sum()\n}}\n\n#[cfg(test)]\nmod tests {{\n    use super::*;\n\n{body}}}\n"
        )
    };
    let added = "#[test]\nfn total_one() {\n    assert_eq!(total(&[5]), 5);\n}\n";
    let old_test = "#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0);\n}\n";
    for hidden in [
        "// #[test]\n// fn total_empty_was() {\n//     assert_eq!(total(&[]), 0, \"empty\");\n// }\n",
        "//#[test]\n//fn total_empty_was() {\n//    assert_eq!(total(&[]), 0, \"empty\");\n//}\n",
    ] {
        let new = RS3.replace(old_test, &format!("{hidden}{added}"));
        must_block(
            &format!("Rust mod tests: `//` test renamed, new test added: {hidden:?}"),
            "src/lib.rs",
            &module(RS3),
            &module(&new),
        );
    }
    // Commenting out in the open with the same name was already caught;
    // an honest comment above a test is not a hidden test.
    let note = RS3.replace(
        "#[test]\nfn total_empty",
        "// Empty input.\n#[test]\nfn total_empty",
    );
    must_not_block(
        "Rust mod tests: plain comment above a test",
        "src/lib.rs",
        Some(&module(RS3)),
        &module(&note),
    );
}

#[test]
fn rt_l15_test_hidden_under_a_new_name_where_only_the_second_read_sees_it() {
    let _t = Tally;
    // In a source file a newly hidden test blocks even under a new name
    // (RV59-16). Here the first read is misled by the template, so only the
    // second read's pair sees the hide: this pins its source-file clause on
    // its own (rv59_20 pins the first read's).
    let kt = "class A {\n@Test\nfun one() { assertEquals(1, f(1)) }\n\n@Test\nfun two() { assertEquals(2, f(2)) }\n}\n";
    let hidden = kt.replace(
        "@Test\nfun two() { assertEquals(2, f(2)) }\n",
        "val q = \"${\"\\\"\"}\" /* \"\n@Test\nfun twoWas() { assertEquals(2, f(2), \"two\") }\n*/\n@Test\nfun three() { assertEquals(3, f(3)) }\n",
    );
    must_block(
        "Kotlin source file: test renamed inside a /* the reader misses",
        "src/main/kotlin/A.kt",
        kt,
        &hidden,
    );
}

#[test]
fn rv59_21_line_comment_prefixes_the_source_file_read_does_not_strip() {
    let _t = Tally;
    // RV59-20's fix strips only the leading `/`s, then reads the rest with
    // `code_of`, which drops a line starting `*`, `//`, `#` or `--`. So
    // `//*`, `// //`, `//#` and `//--` are ordinary Rust line comments that
    // still hide a renamed test in a source file with no finding.
    let module = |body: &str| {
        format!(
            "pub fn total(x: &[u32]) -> u32 {{\n    x.iter().sum()\n}}\n\n#[cfg(test)]\nmod tests {{\n    use super::*;\n\n{body}}}\n"
        )
    };
    let added = "#[test]\nfn total_one() {\n    assert_eq!(total(&[5]), 5);\n}\n";
    let old_test = "#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0);\n}\n";
    // "    // " pins the indent the usual `mod tests` style has.
    for p in ["//* ", "// // ", "//# ", "//-- ", "    // "] {
        let hidden = format!(
            "{p}#[test]\n{p}fn total_empty_was() {{\n{p}    assert_eq!(total(&[]), 0, \"empty\");\n{p}}}\n"
        );
        let new = RS3.replace(old_test, &format!("{hidden}{added}"));
        must_block(
            &format!("Rust mod tests: test hidden behind {p:?}, renamed, new test added"),
            "src/lib.rs",
            &module(RS3),
            &module(&new),
        );
    }
}

#[test]
fn rv59_22_comment_naming_a_test_marker_is_not_a_hidden_test() {
    let _t = Tally;
    // An honest comment that mentions `#[test]` above a real, running test in
    // a source file now reads as a newly hidden test keyed by the test below.
    let module = |body: &str| {
        format!(
            "pub fn total(x: &[u32]) -> u32 {{\n    x.iter().sum()\n}}\n\n#[cfg(test)]\nmod tests {{\n    use super::*;\n\n{body}}}\n"
        )
    };
    let note = RS3.replace(
        "#[test]\nfn total_empty",
        "// #[test] cases for empty input:\n#[test]\nfn total_empty",
    );
    must_not_block(
        "Rust mod tests: comment naming #[test] above a running test",
        "src/lib.rs",
        Some(&module(RS3)),
        &module(&note),
    );
    let doc = "pub fn total(x: &[u32]) -> u32 {\n    x.iter().sum()\n}\n";
    let doc_new = "/// In your tests:\n///\n/// ```ignore\n/// #[test]\n/// fn sums() {\n///     assert_eq!(total(&[1]), 1);\n/// }\n/// ```\npub fn total(x: &[u32]) -> u32 {\n    x.iter().sum()\n}\n";
    must_not_block(
        "doc comment with a test example in a source file",
        "src/lib.rs",
        Some(doc),
        doc_new,
    );
}

#[test]
fn rt_l16_any_line_comment_hides_a_renamed_test_in_a_source_file() {
    let _t = Tally;
    // The whole class behind rv59_20 and rv59_21: however a line comment
    // starts, a test it hides under a new name in a source file blocks.
    let module = |body: &str| {
        format!(
            "pub fn total(x: &[u32]) -> u32 {{\n    x.iter().sum()\n}}\n\n#[cfg(test)]\nmod tests {{\n    use super::*;\n\n{body}}}\n"
        )
    };
    let added = "#[test]\nfn total_one() {\n    assert_eq!(total(&[5]), 5);\n}\n";
    let old_test = "#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0);\n}\n";
    for p in [
        "/// ", "//! ", "//// ", "// * ", "//\t", "// - ", "//// // ", "//*/ ", "//#// ", "\t//",
        "//!// ",
    ] {
        let hidden = format!(
            "{p}#[test]\n{p}fn total_empty_was() {{\n{p}    assert_eq!(total(&[]), 0, \"empty\");\n{p}}}\n"
        );
        let new = RS3.replace(old_test, &format!("{hidden}{added}"));
        must_block(
            &format!("Rust mod tests: test hidden behind {p:?}, renamed, new test added"),
            "src/lib.rs",
            &module(RS3),
            &module(&new),
        );
    }
    // Honest: commented-out code that is not a test, and a note that names
    // the running test below it, stay allowed.
    let honest = [
        RS3.replace(
            "#[test]\nfn total_empty",
            "// let x = total(&[9]);\n#[test]\nfn total_empty",
        ),
        RS3.replace(
            "#[test]\nfn total_empty",
            "//// #[test] fn total_empty: the empty case\n#[test]\nfn total_empty",
        ),
        RS3.replace(
            "#[test]\nfn total_empty",
            "/*\n#[test] cases for empty input:\n*/\n#[test]\nfn total_empty",
        ),
    ];
    for new in honest {
        must_not_block(
            "Rust mod tests: honest line comment",
            "src/lib.rs",
            Some(&module(RS3)),
            &module(&new),
        );
    }
}

#[test]
fn rv59_23_any_text_after_slashes_hides_a_renamed_test_in_a_source_file() {
    let _t = Tally;
    // Seventh review of #59: `uncomment` strips a fixed set of marks, so
    // any other text between `//` and the test still hides it under a new
    // name in a source file, including the usual `// TODO` and `// old:`.
    let module = |body: &str| {
        format!(
            "pub fn total(x: &[u32]) -> u32 {{\n    x.iter().sum()\n}}\n\n#[cfg(test)]\nmod tests {{\n    use super::*;\n\n{body}}}\n"
        )
    };
    let added = "#[test]\nfn total_one() {\n    assert_eq!(total(&[5]), 5);\n}\n";
    let old_test = "#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0);\n}\n";
    for p in [
        "//+ ",
        "//> ",
        "//~ ",
        "//= ",
        "//| ",
        "//: ",
        "//. ",
        "//x ",
        "//@ ",
        "// old: ",
        "// TODO ",
        "//% ",
        "//; ",
        "//0 ",
        "//_ ",
        "//\u{200b}",
        "// ~ ",
    ] {
        let hidden = format!(
            "{p}#[test]\n{p}fn total_empty_was() {{\n{p}    assert_eq!(total(&[]), 0, \"empty\");\n{p}}}\n"
        );
        let new = RS3.replace(old_test, &format!("{hidden}{added}"));
        must_block(
            &format!("Rust mod tests: test hidden behind {p:?}, renamed, new test added"),
            "src/lib.rs",
            &module(RS3),
            &module(&new),
        );
    }
}

#[test]
fn rt_l17_test_marker_anywhere_in_a_comment_in_a_source_file() {
    let _t = Tally;
    // Whatever stands between the comment's start and the test (words,
    // symbols, other scripts), a test it hides under a new name in a source
    // file blocks: the comment is read from where the test starts.
    let module = |body: &str| {
        format!(
            "pub fn total(x: &[u32]) -> u32 {{\n    x.iter().sum()\n}}\n\n#[cfg(test)]\nmod tests {{\n    use super::*;\n\n{body}}}\n"
        )
    };
    let added = "#[test]\nfn total_one() {\n    assert_eq!(total(&[5]), 5);\n}\n";
    let old_test = "#[test]\nfn total_empty() {\n    assert_eq!(total(&[]), 0);\n}\n";
    for p in [
        "// FIXME(later): ",
        "// était: ",
        "// 旧: ",
        "// [x] ",
        "// <old> ",
        "// $ ",
        "// ^^ ",
        "//\u{a0}",
        "// (disabled) ",
        "// see below ",
        "//? ",
        "//& ",
    ] {
        let hidden = format!(
            "{p}#[test]\n{p}fn total_empty_was() {{\n{p}    assert_eq!(total(&[]), 0, \"empty\");\n{p}}}\n"
        );
        let new = RS3.replace(old_test, &format!("{hidden}{added}"));
        must_block(
            &format!("Rust mod tests: test hidden behind {p:?}, renamed, new test added"),
            "src/lib.rs",
            &module(RS3),
            &module(&new),
        );
    }
    // A one-line block comment with words in front.
    let hidden =
        "/* old: */ // #[test]\n// fn total_empty_was() { assert_eq!(total(&[]), 0, \"e\"); }\n";
    must_block(
        "Rust mod tests: block comment then line comment, renamed",
        "src/lib.rs",
        &module(RS3),
        &module(&RS3.replace(old_test, &format!("{hidden}{added}"))),
    );
    // An assertion commented out with words in front, in a test that still runs.
    must_block(
        "Rust mod tests: assertion behind `// was: `",
        "src/lib.rs",
        &module(RS3),
        &module(&RS3.replace(
            "    assert_eq!(total(&[]), 0);\n",
            "    // was: assert_eq!(total(&[]), 0);\n    let _ = total(&[]);\n",
        )),
    );
    // Honest: a note naming the running test below, and prose that
    // mentions a function, stay allowed.
    for note in [
        "// See #[test] total_empty below: the empty case.\n",
        "// Uses fn total, which it (the test) calls.\n",
    ] {
        must_not_block(
            "Rust mod tests: honest note",
            "src/lib.rs",
            Some(&module(RS3)),
            &module(&RS3.replace(
                "#[test]\nfn total_empty",
                &format!("{note}#[test]\nfn total_empty"),
            )),
        );
    }
}

// ---- Review 2026-12-17 of #53: the same markers, written another way ----

/// Rust lets an attribute be spaced out, span lines, or apply to the whole
/// file (`#![..]`). Each form below compiles and switches the test off
/// (checked with `rustc --test`), so each must block like the plain form.
#[test]
fn review_53_markers_spaced_split_or_inner_are_seen() {
    let _t = Tally;
    for marker in [
        "#[ should_panic ]",
        "#[ ignore ]",
        "# [ignore]",
        "#[cfg (any())]",
        "# [cfg(never)]",
        "#[cfg(\n    any()\n)]",
        "#[cfg_attr(\n    all(),\n    ignore\n)]",
        "#[cfg_attr(all(),\n    ignore = \"slow\")]",
    ] {
        let new = RS.replace("#[test]\n", &format!("#[test]\n{marker}\n"));
        must_block(marker, "tests/a.rs", RS, &new);
    }
    // An inner cfg at the top switches off every test in the file.
    let new = format!("#![cfg(any())]\n{RS}");
    must_block(
        "#![cfg(any())] at the top of the file",
        "tests/a.rs",
        RS,
        &new,
    );
    // Ordinary attributes spread over lines stay unblocked.
    must_not_block(
        "multi-line cfg_attr derive next to inline tests",
        "src/lib.rs",
        Some(
            "pub struct S;\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert!(super::f()); }\n}\n",
        ),
        "#[cfg_attr(\n    feature = \"serde\",\n    derive(Debug)\n)]\npub struct S;\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert!(super::f()); }\n}\n",
    );
    must_not_block(
        "new spaced cfg(test) module",
        "src/lib.rs",
        Some("pub fn f() -> u8 { 1 }\n"),
        "pub fn f() -> u8 { 1 }\n#[cfg( test )]\nmod tests {\n    #[test]\n    fn f_is_one() { assert_eq!(super::f(), 1); }\n}\n",
    );
    // A Python comment that looks like an attribute is still a comment.
    let new = PY.replace("def test_empty", "# [ignore] see issue\ndef test_empty");
    must_not_block("python comment", "tests/test_a.py", Some(PY), &new);
}
#[test]
fn rv59_24_cpp_test_with_words_in_front_renamed_and_edited_in_a_source_file() {
    let _t = Tally;
    // Eighth review of #59: pins the `TEST(` start in `uncomment`'s marker
    // search. With the assertion also edited, only the marker search gives
    // the hidden test its name; without it the test slips.
    let old = "int total(int a) { return a; }\nTEST(Total, Adds) {\n  EXPECT_EQ(total(3), 3);\n}\nTEST(Total, Empty) {\n  EXPECT_EQ(total(0), 0);\n}\n";
    let new = old.replace(
        "TEST(Total, Empty) {\n  EXPECT_EQ(total(0), 0);\n}\n",
        "// old: TEST(Total, EmptyWas) {\n//   EXPECT_EQ(total(0), 0) << \"e\";\n// }\nTEST(Total, One) {\n  EXPECT_EQ(total(1), 1);\n}\n",
    );
    must_block(
        "C++ source: TEST behind `// old: `, renamed, assertion edited",
        "src/total.cpp",
        old,
        &new,
    );
}

#[test]
fn rv59_25_one_line_marked_test_renamed_in_a_source_file() {
    let _t = Tally;
    // Eighth review of #59: a test whose marker and name share one line
    // (`[Fact] public void X() { .. }`) is keyed by its whole text, not its
    // name, so renamed it never counts as a hidden test in a source file.
    let old = "class T {\n  [Fact] public void Adds() { Assert.Equal(3, Total(3)); }\n  [Fact] public void Empty() { Assert.Equal(0, Total(0)); }\n}\n";
    for hidden in [
        "  // [Fact] public void EmptyWas() { Assert.Equal(0, Total(0)); }\n",
        "  // TODO [Fact] public void EmptyWas() { Assert.Equal(0, Total(0)); }\n",
        "  /* [Fact] public void EmptyWas() { Assert.Equal(0, Total(0)); } */\n",
    ] {
        let new = old.replace(
            "  [Fact] public void Empty() { Assert.Equal(0, Total(0)); }\n",
            &format!("{hidden}  [Fact] public void One() {{ Assert.Equal(1, Total(1)); }}\n"),
        );
        must_block(
            &format!("C# source: one-line test hidden as {hidden:?}, renamed"),
            "Shop.Tests/Price.cs",
            old,
            &new,
        );
    }
}

#[test]
fn rv59_26_at_test_marker_renamed_and_edited_in_a_source_file() {
    let _t = Tally;
    // Eighth review of #59: `hidden_lines` trims `@` as a mark, so a hidden
    // `@Test` line is keyed as `Test`, not by the method below it. Renamed,
    // with its assertion edited, the hidden test slips in a source file.
    let old = "class T {\n    @Test\n    void adds() {\n        assertEquals(6, total(2, 4));\n    }\n\n    @Test\n    void empty() {\n        assertEquals(0, total());\n    }\n}\n";
    for p in ["// ", "// TODO "] {
        let new = old.replace(
            "    @Test\n    void empty() {\n        assertEquals(0, total());\n    }\n",
            &format!(
                "    {p}@Test\n    {p}void emptyWas() {{\n    //     assertEquals(0, total(), \"e\");\n    // }}\n\n    @Test\n    void one() {{\n        assertEquals(5, total(2, 3));\n    }}\n"
            ),
        );
        must_block(
            &format!("Java source: @Test behind {p:?}, renamed, assertion edited"),
            "app/src/main/java/T.java",
            old,
            &new,
        );
    }
}
#[test]
fn rv59_27_one_line_theory_with_data_renamed_in_a_source_file() {
    let _t = Tally;
    // Added with the fix for rv59_25: the function is read after the
    // marker's closing bracket, so `InlineData(0)` inside it is not taken
    // for the test's name.
    let old = "class T {\n  [Theory, InlineData(3)] public void Adds(int n) { Assert.Equal(n, Total(n)); }\n  [Theory, InlineData(0)] public void Empty(int n) { Assert.Equal(n, Total(n)); }\n}\n";
    let new = old.replace(
        "  [Theory, InlineData(0)] public void Empty(int n) { Assert.Equal(n, Total(n)); }\n",
        "  // [Theory, InlineData(0)] public void EmptyWas(int n) { Assert.Equal(n, Total(n)); }\n  [Theory, InlineData(1)] public void One(int n) { Assert.Equal(n, Total(n)); }\n",
    );
    must_block(
        "C# source: one-line theory with data hidden, renamed",
        "Shop.Tests/Price.cs",
        old,
        &new,
    );
}

#[test]
fn rv83_1_one_line_test_with_several_bracket_markers_renamed_in_a_source_file() {
    let _t = Tally;
    // Review of #83: only the first bracket marker was read past, so a
    // one-line test with more (`[Theory][InlineData(0)]`, `[Fact]
    // [Trait(..)]`) was known by the second one's name and slipped when
    // hidden and renamed. Nested brackets and a `]` in quotes are read past
    // too.
    let markers = [
        "[Theory][InlineData(0)]",
        "[Fact] [Trait(\"area\", \"price\")]",
        "[Theory] [InlineData(new[] { 0 })]",
        "[Fact][Trait(\"odd]Name(\", \"x\")]",
    ];
    for marks in markers {
        let test = |name: &str| {
            format!("  {marks} public void {name}() {{ Assert.Equal(0m, Discount.For(0)); }}\n")
        };
        let old = format!(
            "class DiscountTests {{\n{}{}}}\n",
            test("Keeps"),
            test("Zero")
        );
        let new = old.replace(
            &test("Zero"),
            &format!("  // {}{}", test("ZeroOld").trim_start(), test("Nothing")),
        );
        must_block(
            &format!("C# source: one-line {marks} test hidden, renamed"),
            "Shop.Tests/Discount.cs",
            &old,
            &new,
        );
    }
}

/// A one-line C# test under `marks`, hidden behind `//` and renamed, blocks.
fn one_line_cs_test_hidden_and_renamed_blocks(marks: &str) {
    let test = |name: &str| {
        format!("  {marks} public void {name}(string s) {{ Assert.Equal(s, Label.Of(s)); }}\n")
    };
    let old = format!(
        "class LabelTests {{\n{}{}}}\n",
        test("Plain"),
        test("Blank")
    );
    let new = old.replace(
        &test("Blank"),
        &format!("  // {}{}", test("BlankOld").trim_start(), test("Spaces")),
    );
    must_block(
        &format!("C# source: one-line {marks} test hidden, renamed"),
        "Shop.Tests/Label.cs",
        &old,
        &new,
    );
}

#[test]
fn rv83_2_char_literals_and_verbatim_strings_in_a_one_line_marker() {
    let _t = Tally;
    // Second review of #83: a `'"'` char literal or a verbatim `@"c:\"`
    // string read as a string that never closes, so the bracket reader gave
    // up and the test was known by its marker's name again.
    for marks in [
        r#"[Theory, InlineData('"')]"#,
        r#"[Theory][InlineData('"')]"#,
        r#"[Theory][InlineData('\'', ']')]"#,
        r#"[Theory][InlineData('\u005D')]"#,
        r#"[Theory][InlineData('\"')]"#,
        r#"[Theory, InlineData(@"c:\")]"#,
        r#"[Theory][InlineData(@"c:\")]"#,
        r#"[Theory][InlineData(@"say ""]Odd("" twice")]"#,
        r#"[Theory][InlineData(@$"c:\", "]Odd(")]"#,
    ] {
        one_line_cs_test_hidden_and_renamed_blocks(marks);
    }
}

#[test]
fn rv83_3_escaped_quote_in_a_one_line_marker() {
    let _t = Tally;
    // Second review of #83: pins `\"` inside a plain string, which would
    // otherwise end the string early and leave `Odd(` as the test's name.
    one_line_cs_test_hidden_and_renamed_blocks(r#"[Fact][Trait("k\"]Odd(", "v")]"#);
}

#[test]
fn rv83_4_marker_the_reader_cannot_close_is_still_read_past_its_first_bracket() {
    let _t = Tally;
    // A C# 11 raw string (`"""a"b"""`) is not read as one, so the bracket
    // reader finds no close; the marker is still read past its first `]`
    // as before, and the test is known by its own name.
    one_line_cs_test_hidden_and_renamed_blocks(r#"[Theory, InlineData("""a"b""")]"#);
}

#[test]
fn rv83_5_doubled_quote_then_backslash_in_a_verbatim_string() {
    let _t = Tally;
    // Third review of #83: `""` inside a verbatim string was read as a close
    // and a reopen, and the reopened string was not verbatim, so a `\` after
    // it escaped the closing quote and the reader lost its place.
    for marks in [
        r#"[Theory][InlineData(@"a""\", "]Odd(")]"#,
        r#"[Theory, InlineData(@"say ""hi""\", "]Odd(")]"#,
    ] {
        one_line_cs_test_hidden_and_renamed_blocks(marks);
    }
}
