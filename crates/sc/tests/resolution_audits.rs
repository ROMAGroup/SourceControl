//! Audits on what a conflict resolution writes, and the parts of audits on
//! landing that only `sc evidence` and the `sc` command line see (review of
//! #81: R81-1, S11, S12, S20). Threat ids match
//! docs/security/threat-model.md.

use sc::crypto::Key;
use sc::gov::{self, CheckRecord};
use sc::repo::{By, CommitOpts, Repo, RepoError};
use std::fs;
use std::path::{Path, PathBuf};

struct Env {
    d: tempfile::TempDir,
    root: PathBuf,
    repo: Repo,
    alice: Key,
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}

fn agent() -> By {
    By {
        person: Some("p".into()),
        agent: Some("claude".into()),
        model: None,
    }
}

fn put(root: &Path, p: &str, s: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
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

/// The built-in risky-code audit: a line that runs a string as code is a
/// `high` finding, which blocks by default. Built in, so it runs the same
/// on every platform.
const RULES: &str = "audit risky builtin:risky-code\n";
const RISKY: &str = "    let r = eval(input);\n";

/// `main` protected (an approver is listed) with `RULES`.
fn repo() -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    let e = Env {
        d,
        root,
        repo,
        alice,
    };
    put(&e.root, ".sc-visibility", "public **\n");
    put(
        &e.root,
        ".sc-governance",
        &format!(
            "branch main\napprover alice {}\n{RULES}",
            gov::public_key_hex(&e.alice).unwrap()
        ),
    );
    put(&e.root, "src/a.rs", "fn a() {\n}\n");
    commit(&e, "main", person("alice")).unwrap();
    e
}

/// Branch `name` from `main`, one file written by an agent.
fn branch(e: &Env, name: &str, path: &str, text: &str) -> String {
    e.repo.switch(name, None, true, &person("x")).unwrap();
    put(&e.root, path, text);
    let tip = commit(e, name, agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    tip
}

fn approve(e: &Env, tip: &str) {
    e.repo
        .approve(
            tip,
            "main",
            &e.alice,
            "alice",
            false,
            "known",
            &person("alice"),
        )
        .unwrap();
}

/// `feat` edits `src/a.rs` one way; then `main` takes another edit of it
/// (clean, verified, merged); `feat` is verified against where it started.
/// Merging `feat` into `main` then conflicts. Returns `feat`'s tip.
fn conflicting(e: &Env, feat_text: &str) -> String {
    let feat = branch(e, "feat", "src/a.rs", feat_text);
    let ours = branch(e, "ours", "src/a.rs", "fn a() {\n    one();\n}\n");
    e.repo
        .verify(&ours, "main", None, &person("ci"), None)
        .unwrap();
    e.repo.merge("ours", &agent(), None).unwrap();
    e.repo
        .verify(&feat, "main", None, &person("ci"), None)
        .unwrap();
    feat
}

/// T140 (R81-1): code an agent writes while resolving a conflict on a
/// protected branch is audited before the merge commit lands. A merge
/// commit's own lines never reach `sc verify` (a verify of it audits
/// nothing: it is its own merge base), so a blocking finding there is
/// refused, not left for an approval nobody is asked for.
#[test]
fn t140_lines_a_conflict_resolution_writes_are_audited() {
    let e = repo();
    let feat = conflicting(&e, "fn a() {\n    two();\n}\n");
    let m = e.repo.merge("feat", &agent(), None).unwrap();
    assert_eq!(m.outcome, "conflicts");
    let before = e.repo.branches().unwrap()["main"].clone();
    // The resolution adds a line neither side had, and the audit blocks it.
    put(
        &e.root,
        "src/a.rs",
        &format!("fn a() {{\n    one();\n    two();\n{RISKY}}}\n"),
    );
    let err = commit(&e, "merge feat", agent()).unwrap_err();
    assert!(matches!(err, RepoError::Governance(_)), "{err}");
    let msg = err.to_string();
    assert!(msg.contains("conflict resolution"), "{msg}");
    assert!(msg.contains("risky (risky:eval-string"), "{msg}");
    assert!(msg.contains("src/a.rs:4"), "{msg}");
    assert!(msg.contains("sc switch feat"), "{msg}");
    // Nothing landed.
    assert_eq!(e.repo.branches().unwrap()["main"], before);
    // A person makes the same commit: refused too, since no approval
    // could cover lines that never go through `sc verify`.
    let err = commit(&e, "merge feat", person("alice")).unwrap_err();
    assert!(matches!(err, RepoError::Governance(_)), "{err}");
    // A resolution that only keeps both sides' lines lands.
    put(&e.root, "src/a.rs", "fn a() {\n    one();\n    two();\n}\n");
    let merged = commit(&e, "merge feat", agent()).unwrap();
    assert_eq!(e.repo.branches().unwrap()["main"], merged);
    assert!(e.repo.check_records(&feat).unwrap().len() == 1);
}

/// Lines either side already had are not the resolution's own: a risky
/// line `feat` brought, which a person approved, does not refuse a
/// resolution that keeps it.
#[test]
fn t140_lines_either_side_had_are_not_the_resolutions() {
    let e = repo();
    let feat = conflicting(&e, &format!("fn a() {{\n{RISKY}}}\n"));
    // feat's own record blocks, so its merge needs alice.
    let err = e.repo.merge("feat", &agent(), None).unwrap_err();
    assert!(err.to_string().contains("audit risky"), "{err}");
    approve(&e, &feat);
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    // Both sides' lines, reordered and reindented: still nothing new.
    put(
        &e.root,
        "src/a.rs",
        &format!(
            "fn a() {{\n{}\n    one();\n}}\n",
            RISKY.trim_end().trim_start()
        ),
    );
    commit(&e, "merge feat", agent()).unwrap();
}

/// Off a protected branch nothing is judged on landing, so nothing is
/// audited at merge time either: the branch's own work is its owner's.
#[test]
fn t140_unprotected_branches_are_not_audited_at_merge_time() {
    let e = repo();
    e.repo.switch("dev", None, true, &person("x")).unwrap();
    put(&e.root, "src/a.rs", "fn a() {\n    one();\n}\n");
    commit(&e, "dev", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    branch(&e, "feat", "src/a.rs", "fn a() {\n    two();\n}\n");
    e.repo.switch("dev", None, false, &person("x")).unwrap();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    put(
        &e.root,
        "src/a.rs",
        &format!("fn a() {{\n    one();\n    two();\n{RISKY}}}\n"),
    );
    commit(&e, "merge feat", agent()).unwrap();
}

/// S11: `sc verify` exits 1 when an audit blocks, so a script or CI that
/// verifies a change sees it as not ready on its own.
#[test]
fn verify_on_the_command_line_exits_one_on_a_blocking_audit() {
    let e = repo();
    branch(&e, "feat", "src/b.rs", &format!("fn b() {{\n{RISKY}}}\n"));
    branch(&e, "fine", "src/c.rs", "fn c() {}\n");
    let run = |b: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
            .args(["verify", b, "--into", "main"])
            .current_dir(&e.root)
            .output()
            .unwrap()
    };
    let out = run("feat");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("risky"), "{said}");
    // The same command on a change no audit blocks exits 0: the 1 above
    // is the audit's doing.
    let out = run("fine");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// S20: with rules that name only audits (no `check` lines), a change put
/// on protected `main` without a merge (the branch pointer moved by hand)
/// is flagged by `sc evidence`, which a remote judging a push shares.
#[test]
fn evidence_flags_a_change_that_skipped_the_merge_under_audit_only_rules() {
    let e = repo();
    let tip = branch(&e, "feat", "src/b.rs", "fn b() {}\n");
    assert!(e.repo.evidence("main", 0, None).unwrap().ok);
    let p = e.root.join(".sc").join("refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"]["main"] = tip.clone().into();
    fs::write(&p, refs.to_string()).unwrap();
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(!ev.ok, "{ev:?}");
    // Even with a passing, clean record for it: it never went through a
    // merge, which is where the approvals and the audits are judged.
    e.repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(!ev.ok, "{ev:?}");
    let c = ev.commits.iter().find(|c| c.id == tip).unwrap();
    assert!(
        c.problem.as_deref().is_some_and(|p| p.contains("directly")),
        "{c:?}"
    );
}

/// S12 (RT VA-17 in `sc evidence`): an approval given before the record
/// that found the blocking findings does not cover them there either,
/// not only at merge time.
#[test]
fn evidence_does_not_count_an_approval_older_than_the_findings() {
    let e = repo();
    let feat = branch(&e, "feat", "src/b.rs", &format!("fn b() {{\n{RISKY}}}\n"));
    let rec = e
        .repo
        .verify(&feat, "main", None, &person("ci"), None)
        .unwrap()
        .record;
    approve(&e, &feat);
    e.repo.merge("feat", &agent(), None).unwrap();
    assert!(e.repo.evidence("main", 0, None).unwrap().ok);
    // A newer record of the same findings, as one made after the approval
    // would be: the approval predates it, so evidence no longer counts it.
    let mut newer: CheckRecord = rec.clone();
    newer.time = rec.time + 3600;
    let p = e
        .root
        .join(".sc")
        .join("checks")
        .join(format!("{feat}.jsonl"));
    let mut text = fs::read_to_string(&p).unwrap();
    text.push_str(&serde_json::to_string(&newer).unwrap());
    text.push('\n');
    fs::write(&p, text).unwrap();
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(!ev.ok, "{ev:?}");
    let _ = &e.d;
}
