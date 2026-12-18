//! Sixth review of SourceControl PR #72 at 0baeae0: changed code files the
//! mutation red team never looked at, and said nothing about.
//! Written by the PR's author session (session_01DUMY7qvptw45RHZwgVYkFW)
//! from the reviewer's notes. Each test asserts the safe behaviour.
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

fn findings<'a>(a: &'a AuditRun, rule: &str) -> Vec<&'a sc::audit::AuditFinding> {
    a.findings.iter().filter(|f| f.rule == rule).collect()
}

/// Every file type a parser reads is edited: `.mts`, `.cts` and `.pyw` were
/// parsed but never picked, so a change in them reported clean.
#[test]
fn review6_pr72_every_parsed_type_is_edited() {
    for (path, text) in [
        (
            "src/a.mts",
            "export const same = (a: number, b: number) => a == b;\n",
        ),
        (
            "src/b.cts",
            "export const same = (a: number, b: number) => a == b;\n",
        ),
        ("src/c.pyw", "def same(a, b):\n    return a == b\n"),
    ] {
        let e = setup(ALWAYS, &[], &[(path, text)]);
        let a = run(&e);
        let s = survivors(&a);
        assert!(
            s.iter().any(|(p, l)| *p == Some(path) && l.is_some()),
            "{path} was not edited: {:?}",
            a.findings
        );
    }
}

/// A code file in a language with no parser is listed, not passed over:
/// `.pyi`, `.hh`, `.hxx`, `.zig`, `.ex`, `.sh` and others.
#[test]
fn review6_pr72_more_code_types_are_listed_as_unsupported() {
    let files = [
        ("src/a.pyi", "def same(a: int, b: int) -> bool: ...\n"),
        (
            "src/b.hh",
            "inline bool same(int a, int b) { return a == b; }\n",
        ),
        (
            "src/c.hxx",
            "inline bool same(int a, int b) { return a == b; }\n",
        ),
        (
            "src/d.zig",
            "fn same(a: i32, b: i32) bool { return a == b; }\n",
        ),
        ("src/e.ex", "def same(a, b), do: a == b\n"),
        ("src/f.sh", "[ \"$1\" = \"$2\" ] && echo same\n"),
    ];
    let e = setup(ALWAYS, &[], &files);
    let a = run(&e);
    let listed: Vec<_> = findings(&a, "mutants:unsupported")
        .iter()
        .map(|f| f.message.clone())
        .collect();
    for (path, _) in files {
        assert!(
            listed.iter().any(|m| m.contains(path)),
            "{path} is not listed as unsupported: {:?}",
            a.findings
        );
    }
}

/// A changed file the red team does not treat as code at all (an unknown
/// type, or no type) is still named, so "clean" never hides it.
#[test]
fn review6_pr72_files_not_treated_as_code_are_named() {
    let e = setup(
        ALWAYS,
        &[],
        &[
            ("src/tool.xyz", "if a == b then ok\n"),
            ("bin/run", "#!/bin/sh\n[ \"$1\" = x ] && exit 1\n"),
        ],
    );
    let a = run(&e);
    let named: Vec<_> = a
        .findings
        .iter()
        .filter(|f| f.rule.starts_with("mutants:"))
        .map(|f| f.message.clone())
        .collect();
    for path in ["src/tool.xyz", "bin/run"] {
        assert!(
            named.iter().any(|m| m.contains(path)),
            "{path} changed but no finding names it: {:?}",
            a.findings
        );
    }
}
