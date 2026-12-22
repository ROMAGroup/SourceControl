//! Guards of checks and audits (T61, T64, T69, T129, T132) that no other
//! test noticed when they were taken out: which files count as tests, what
//! the replay puts back, and how an audit's result is read.

// Most of these run shell commands that Windows does not have.
#![cfg_attr(windows, allow(dead_code, unused_imports))]

use sc::audit::{AuditRun, Severity};
use sc::integrity::{Level, analyze, is_check_config, is_test_path};
use sc::repo::{By, CommitOpts, Repo};
use std::fs;
use std::path::{Path, PathBuf};

fn put(root: &Path, p: &str, s: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}

fn person() -> By {
    By {
        person: Some("p".into()),
        agent: None,
        model: None,
    }
}

/// `main` with these rules and files, and a branch `feat` that changes some.
fn change(
    rules: &str,
    files: &[(&str, &str)],
    edits: &[(&str, &str)],
) -> (tempfile::TempDir, PathBuf, Repo) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    let commit = || {
        let opts = CommitOpts {
            message: "m".into(),
            by: person(),
            ..Default::default()
        };
        r.commit(&opts, None).unwrap()
    };
    put(&root, ".sc-visibility", "public **\n");
    put(&root, ".sc-governance", rules);
    for (p, s) in files {
        put(&root, p, s);
    }
    commit();
    r.switch("feat", None, true, &person()).unwrap();
    for (p, s) in edits {
        put(&root, p, s);
    }
    commit();
    (d, root, r)
}

/// T61: every folder and file the page on integrity names as tests or as
/// what runs them. A name missing here could be deleted or bent unseen.
#[test]
fn t61_every_named_test_folder_and_check_file_counts() {
    for dir in [
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "e2e",
        "testdata",
        "fixtures",
        "__snapshots__",
        "golden",
        "goldens",
        "snapshots",
        "cypress",
        "integration_tests",
    ] {
        let p = format!("app/{dir}/expected.txt");
        assert!(is_test_path(&p), "{p}");
        let gone = sc::integrity::FileChange {
            path: &p,
            old: Some(b"3\n"),
            new: None,
        };
        let found = analyze(&[gone], &|_| false);
        assert_eq!(found.len(), 1, "{p}");
        assert_eq!(found[0].level, Level::Block);
    }
    for p in [
        ".github/workflows/ci.yml",
        ".circleci/config.yml",
        ".buildkite/pipeline.yml",
        ".gitlab-ci.yml",
        "azure-pipelines.yml",
        "Jenkinsfile",
        "pytest.ini",
        "tox.ini",
        "noxfile.py",
        "setup.cfg",
        ".coveragerc",
        "codecov.yml",
        ".codecov.yml",
        "Makefile",
        "GNUmakefile",
        "justfile",
        "Taskfile.yml",
        ".nycrc",
        ".mocharc.json",
        "package.json",
        "pyproject.toml",
        "Cargo.toml",
        "karma.conf.js",
        "playwright.config.ts",
        "phpunit.xml",
        "nextest.toml",
        "jest.config.js",
        "vitest.config.ts",
        "vite.config.ts",
        "cypress.config.ts",
        "babel.config.js",
    ] {
        assert!(is_check_config(p), "{p}");
    }
    assert!(!is_test_path("src/contest/a.txt") && !is_check_config("src/ci.yml"));
}

/// T64: what the original tests are is more than test files: files the
/// rules list, what configures the checks, and the script a check runs.
#[cfg(unix)]
#[test]
fn t64_the_replay_puts_back_all_that_decides_a_check() {
    for (rules, decides, old, new) in [
        (
            "tests qa/**\ncheck t cmp src/v.txt qa/v.txt\n",
            "qa/v.txt",
            "3\n",
            "4\n",
        ),
        (
            "check t cmp src/v.txt setup.cfg\n",
            "setup.cfg",
            "3\n",
            "4\n",
        ),
        (
            "check t sh tools/t.sh\n",
            "tools/t.sh",
            "grep -q 3 src/v.txt\n",
            "grep -q 4 src/v.txt\n",
        ),
    ] {
        let (_d, _root, r) = change(
            &format!("branch main\n{rules}"),
            &[("src/v.txt", "3\n"), (decides, old)],
            &[("src/v.txt", "4\n"), (decides, new)],
        );
        let v = r.verify("feat", "main", None, &person(), None).unwrap();
        assert!(v.record.passed(), "{decides}");
        assert_eq!(v.record.replay, "failed", "{decides}");
        assert_eq!(v.record.restored, [decides]);
    }
}

/// T69: a file the change adds beside the held-out tests could steer them.
/// It is left out of checks and of audits that run checks.
#[cfg(unix)]
#[test]
fn t69_a_file_added_among_held_out_tests_does_not_run() {
    let (_d, _root, r) = change(
        "branch main\nholdout hidden/**\ncheck t test ! -e hidden/extra -a -e hidden/t\naudit m builtin:mutants\n",
        &[("hidden/t", "secret test\n"), ("src/a.py", "x = 1\n")],
        &[("hidden/extra", "steer\n"), ("src/a.py", "x = 1 + 2\n")],
    );
    let v = r.verify("feat", "main", None, &person(), None).unwrap();
    assert!(v.record.passed(), "{:?}", v.output);
    assert_eq!(v.record.held_out, 1);
    let rules: Vec<String> = v.audits.unwrap().audits[0]
        .findings
        .iter()
        .map(|f| f.rule.clone())
        .collect();
    assert!(rules.contains(&"mutants:score".to_string()), "{rules:?}");
    assert!(
        !rules.contains(&"mutants:checks-fail".to_string()),
        "{rules:?}"
    );
}

/// Runs `sh tools/a.sh`, holding `script`, as the audit of a small change.
#[cfg(unix)]
fn audit(script: &str) -> AuditRun {
    audit_by("sh tools/a.sh", script)
}

#[cfg(unix)]
fn audit_by(command: &str, script: &str) -> AuditRun {
    let (_d, _root, r) = change(
        &format!("branch main\naudit a {command}\n"),
        &[("tools/a.sh", script)],
        &[("b.txt", "1\n")],
    );
    r.run_audits("feat", "main", None, None)
        .unwrap()
        .audits
        .remove(0)
}

/// T129: an audit that was killed did not finish, whatever it wrote.
#[cfg(unix)]
#[test]
fn t129_a_killed_audit_is_not_clean() {
    let a = audit_by("kill -KILL $$", "");
    assert!(!a.completed);
    assert_eq!(
        (a.blocking, a.findings[0].severity),
        (1, Severity::Critical)
    );
}

/// T129: findings past the size that is read are not dropped in silence,
/// though what was read is well formed.
#[cfg(unix)]
#[test]
fn t129_findings_past_the_limit_are_not_dropped_in_silence() {
    // 300 lines of 4 KiB, then the one that matters.
    let a = audit(
        "m=$(printf '%04000d' 0)\nfor i in $(seq 300); do\n  echo \"{\\\"severity\\\":\\\"info\\\",\\\"rule\\\":\\\"r\\\",\\\"message\\\":\\\"$m\\\"}\"\ndone > \"$SC_AUDIT_FINDINGS\"\necho '{\"severity\":\"critical\",\"rule\":\"hole\"}' >> \"$SC_AUDIT_FINDINGS\"\nexit 1\n",
    );
    assert!(!a.completed);
    assert_eq!(a.blocking, 1);
    assert_eq!(a.findings[0].rule, "audit-output-too-large");
}

/// What an audit prints is shown to a person: no terminal codes, nothing
/// that turns text around.
#[cfg(unix)]
#[test]
fn an_audits_output_is_shown_without_control_characters() {
    let a = audit("printf 'one\\033[2J\\342\\200\\256two\\n'\n");
    assert!(a.completed);
    assert_eq!(a.tail, "one[2Jtwo\n");
}

/// T130: Python must not load modules from where the caller's settings or
/// the audited files say.
#[cfg(unix)]
#[test]
fn t130_an_audit_does_not_inherit_python_settings() {
    let (d, root, _r) = change(
        "branch main\naudit a sh tools/a.sh\n",
        &[("tools/a.sh", "env > \"$OUT\"\n")],
        &[("b.txt", "1\n")],
    );
    let out = d.path().join("seen");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .current_dir(&root)
        .args(["audits", "feat", "--into", "main"])
        .env_remove("SC_AGENT")
        .env("SC_PERSON", "ci")
        .env("SC_SECRET_PLACE", "/somewhere")
        .env("PYTHONPATH", "/planted")
        .env("PYTHONSTARTUP", "/planted/a.py")
        .env("OUT", &out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let seen = fs::read_to_string(&out).unwrap();
    assert!(!seen.contains("/planted"), "{seen}");
    assert!(!seen.contains("SC_SECRET_PLACE"), "{seen}");
    assert!(seen.contains("PYTHONSAFEPATH=1"), "{seen}");
}
