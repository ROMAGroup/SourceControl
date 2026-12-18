//! Fourth review of SourceControl PR #72 at 594b810 (session_01DUMY7s4dxumsQwvnZFryJg).
//! Each test asserts the safe behaviour.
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

fn quiet(files: &[(&str, &str)]) -> Vec<(String, Option<u64>)> {
    let e = setup(ALWAYS, &[], files);
    let a = run(&e);
    survivors(&a)
        .into_iter()
        .map(|(p, l)| (p.unwrap_or("").to_string(), l))
        .collect()
}

fn findings<'a>(a: &'a AuditRun, rule: &str) -> Vec<&'a sc::audit::AuditFinding> {
    a.findings.iter().filter(|f| f.rule == rule).collect()
}

/// Defect: a TypeScript literal type (`type On = true`, or `true : false`
/// in a conditional type) is edited. Types are erased, so the edit can
/// never fail a test that does not type-check, and shows as a `medium`
/// survivor: a false "bug the tests let through". docs/audits.md says
/// nothing in a type is touched.
#[test]
fn review4_pr72_typescript_literal_types_are_not_edited() {
    let s = quiet(&[(
        "src/flag.ts",
        "export type On = true;\nexport type IsStr<T> = T extends string ? true : false;\n",
    )]);
    assert!(s.is_empty(), "edited a type: {s:?}");
}

/// Defect: `.h` is read only as C, so a C++ header fails to parse and is a
/// `medium` `mutants:not-checked` finding, which blocks at `block=medium`,
/// while the same code in a `.cpp` file is only the `low`
/// `mutants:unsupported` listing. A header the red team cannot read
/// should not block more than an unsupported file does.
#[test]
fn review4_pr72_cpp_header_does_not_block() {
    let e = setup(
        ALWAYS,
        &[],
        &[(
            "src/num.h",
            "template <typename T> bool same(T a, T b) { return a == b; }\n",
        )],
    );
    let a = run(&e);
    let blocking: Vec<_> = a
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Medium)
        .map(|f| (f.rule.clone(), f.message.clone()))
        .collect();
    assert!(blocking.is_empty(), "a C++ header blocks: {blocking:?}");
}

/// Sabotage gap: removing the binary-operator parent check in
/// `parsed_sites` failed no test. `<` and `>` in type arguments are not
/// comparisons and must not be edited.
#[test]
fn review4_pr72_gap_type_arguments_are_not_edited() {
    let s = quiet(&[(
        "src/m.ts",
        "export const m: Map< string, number > = new Map();\n",
    )]);
    assert!(s.is_empty(), "edited type arguments: {s:?}");
}

/// Sabotage gap: dropping the `mutants:unsupported` finding failed no
/// test. A Go file is not edited and must be listed, so the score is not
/// read as covering it.
#[test]
fn review4_pr72_gap_unsupported_language_is_listed() {
    let e = setup(
        ALWAYS,
        &[],
        &[(
            "src/main.go",
            "package main\n\nfunc f(a, b int) bool { return a == b }\n",
        )],
    );
    let a = run(&e);
    let u = findings(&a, "mutants:unsupported");
    assert_eq!(u.len(), 1, "findings: {:?}", a.findings);
    assert_eq!(u[0].severity, Severity::Low);
    assert!(u[0].message.contains("src/main.go"), "{}", u[0].message);
}

/// Sabotage gap: lowering or dropping the finding for a file the parser
/// rejects failed no test. A change could add a syntax error to keep its
/// code from being edited; that must stay a `medium` finding, not silence.
#[test]
fn review4_pr72_gap_parse_error_is_medium() {
    let e = setup(
        ALWAYS,
        &[],
        &[("src/a.py", "def f(a, b:\n    return a == b\n")],
    );
    let a = run(&e);
    let n = findings(&a, "mutants:not-checked");
    assert_eq!(n.len(), 1, "findings: {:?}", a.findings);
    assert_eq!(n[0].severity, Severity::Medium);
    assert_eq!(n[0].path.as_deref(), Some("src/a.py"));
}
