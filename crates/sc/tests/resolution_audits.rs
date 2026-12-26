//! Audits on what a conflict resolution writes, and the parts of audits on
//! landing that only `sc evidence` and the `sc` command line see (reviews of
//! #81: R81-1, R81-2, S11, S12, S20, F3, F5, F10). Threat ids match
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
    repo_with(RULES)
}

/// `main` protected (an approver is listed) with `rules`.
fn repo_with(rules: &str) -> Env {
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
            "branch main\napprover alice {}\n{rules}",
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

/// T141 (R81-1): code an agent writes while resolving a conflict on a
/// protected branch is audited before the merge commit lands. A merge
/// commit's own lines reach no `sc verify` before they land, so a
/// blocking finding there is refused, not left for an approval nobody is
/// asked for.
#[test]
fn t141_lines_a_conflict_resolution_writes_are_audited() {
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
    // could cover lines no `sc verify` saw before they landed.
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
fn t141_lines_either_side_had_are_not_the_resolutions() {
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
fn t141_unprotected_branches_are_not_audited_at_merge_time() {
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

/// From `conflicting`: on `tmp`, an unprotected branch cut from `main`,
/// merge `feat` and settle the conflict with `resolution`. Nothing is
/// audited there (the branch is not protected). Returns the merge commit.
fn resolved_off_main(e: &Env, feat_text: &str, resolution: &str) -> String {
    conflicting(e, feat_text);
    e.repo.switch("tmp", None, true, &person("x")).unwrap();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    put(&e.root, "src/a.rs", resolution);
    let tip = commit(e, "merge feat", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    tip
}

/// Moves `main` to `tip` by hand, as a client that skips `sc merge`
/// (or a push from one) would.
fn move_main(e: &Env, tip: &str) {
    let p = e.root.join(".sc").join("refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"]["main"] = tip.into();
    fs::write(&p, refs.to_string()).unwrap();
}

/// T141 (R81-2): a conflict resolution made where `sc commit` does not
/// audit it (an unprotected branch) and moved onto protected `main` by
/// hand is audited when `sc verify` judges it there. The merge commit is
/// its own merge base on `main`, so without this its verify would audit
/// nothing, record no blocking findings and let `sc evidence` (and a
/// remote judging a push) call `main` clean.
#[test]
fn t141_a_resolution_moved_onto_a_protected_branch_by_hand_is_audited() {
    let e = repo();
    let tip = resolved_off_main(
        &e,
        "fn a() {\n    two();\n}\n",
        &format!("fn a() {{\n    one();\n    two();\n{RISKY}}}\n"),
    );
    move_main(&e, &tip);
    assert!(!e.repo.evidence("main", 0, None).unwrap().ok);
    let res = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    let a = res.audits.as_ref().unwrap();
    assert_eq!(a.changed, 1, "only the path the resolution wrote: {a:?}");
    assert!(a.blocking > 0, "{a:?}");
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(!ev.ok, "{ev:?}");
}

/// The same resolution landed with `sc merge tmp` is judged on `tmp`'s
/// whole change, which includes the resolution's lines.
#[test]
fn t141_a_resolution_merged_from_an_unprotected_branch_needs_a_person() {
    let e = repo();
    let tip = resolved_off_main(
        &e,
        "fn a() {\n    two();\n}\n",
        &format!("fn a() {{\n    one();\n    two();\n{RISKY}}}\n"),
    );
    let res = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    assert!(res.audits.as_ref().unwrap().blocking > 0);
    let err = e.repo.merge("tmp", &agent(), None).unwrap_err();
    assert!(matches!(err, RepoError::Governance(_)), "{err}");
}

/// A merge commit verified on `main` is audited on its resolution only:
/// paths either side brought unchanged, and lines either side had, are
/// not the resolution's (each side was judged on its own way in).
#[test]
fn t141_a_merge_commit_on_main_is_audited_on_its_resolution_only() {
    let e = repo();
    // feat also brings a risky line in another file, which alice approved.
    let feat = branch(&e, "feat", "src/b.rs", &format!("fn b() {{\n{RISKY}}}\n"));
    e.repo.switch("feat", None, false, &person("x")).unwrap();
    put(&e.root, "src/a.rs", &format!("fn a() {{\n{RISKY}}}\n"));
    let feat2 = commit(&e, "feat a", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    assert_ne!(feat, feat2);
    let ours = branch(&e, "ours", "src/a.rs", "fn a() {\n    one();\n}\n");
    e.repo
        .verify(&ours, "main", None, &person("ci"), None)
        .unwrap();
    e.repo.merge("ours", &agent(), None).unwrap();
    e.repo
        .verify(&feat2, "main", None, &person("ci"), None)
        .unwrap();
    approve(&e, &feat2);
    e.repo.switch("tmp", None, true, &person("x")).unwrap();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    // Both sides' lines, nothing new.
    put(
        &e.root,
        "src/a.rs",
        &format!("fn a() {{\n    one();\n{RISKY}}}\n"),
    );
    let tip = commit(&e, "merge feat", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    move_main(&e, &tip);
    let a = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap()
        .audits
        .unwrap();
    assert_eq!(a.changed, 1, "src/b.rs came from feat unchanged: {a:?}");
    assert_eq!(a.blocking, 0, "{a:?}");
}

/// F5: "before" is both sides, not `theirs` alone. A risky line `main`
/// already has (approved when it landed) is not the resolution's, so a
/// resolution that keeps it is not refused.
#[test]
fn t141_a_resolution_may_keep_a_line_main_already_had() {
    let e = repo();
    let feat = branch(&e, "feat", "src/a.rs", "fn a() {\n    two();\n}\n");
    let ours = branch(&e, "ours", "src/a.rs", &format!("fn a() {{\n{RISKY}}}\n"));
    e.repo
        .verify(&ours, "main", None, &person("ci"), None)
        .unwrap();
    approve(&e, &ours);
    e.repo.merge("ours", &agent(), None).unwrap();
    e.repo
        .verify(&feat, "main", None, &person("ci"), None)
        .unwrap();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    put(
        &e.root,
        "src/a.rs",
        &format!("fn a() {{\n{RISKY}    two();\n}}\n"),
    );
    let merged = commit(&e, "merge feat", agent()).unwrap();
    assert_eq!(e.repo.branches().unwrap()["main"], merged);
}

/// S12 (RT VA-17, conflicting merge): when the merged result differs from
/// what was approved, `sc evidence` judges `theirs` by its own record, and
/// an approval older than that record does not count there either.
#[test]
fn evidence_does_not_count_an_old_approval_of_a_conflicting_merge() {
    let e = repo();
    let feat = conflicting(&e, &format!("fn a() {{\n{RISKY}}}\n"));
    let rec = e
        .repo
        .check_records(&feat)
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    approve(&e, &feat);
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    put(
        &e.root,
        "src/a.rs",
        &format!("fn a() {{\n    one();\n{RISKY}}}\n"),
    );
    let m = commit(&e, "merge feat", agent()).unwrap();
    e.repo
        .verify(&m, "main", None, &person("ci"), None)
        .unwrap();
    assert!(e.repo.evidence("main", 0, None).unwrap().ok);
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
}

/// F3, F10: a command audit run on a conflict resolution is told only the
/// paths the resolution wrote, and the commit it starts from.
#[cfg(unix)]
#[test]
fn t141_a_command_audit_sees_only_what_the_resolution_wrote() {
    let out = tempfile::tempdir().unwrap();
    let o = out.path();
    let e = repo_with(&format!(
        "{RULES}audit spy cat \"$SC_AUDIT_CHANGED\" > '{c}'; printf '%s' \"$SC_AUDIT_BASE\" > '{b}'; exit 0\n",
        c = o.join("changed").display(),
        b = o.join("base").display()
    ));
    let out = o;
    // feat edits a.rs and adds b.rs; only a.rs conflicts.
    e.repo.switch("feat", None, true, &person("x")).unwrap();
    put(&e.root, "src/a.rs", "fn a() {\n    two();\n}\n");
    put(&e.root, "src/b.rs", "fn b() {}\n");
    let feat = commit(&e, "feat", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    let ours = branch(&e, "ours", "src/a.rs", "fn a() {\n    one();\n}\n");
    e.repo
        .verify(&ours, "main", None, &person("ci"), None)
        .unwrap();
    e.repo.merge("ours", &agent(), None).unwrap();
    e.repo
        .verify(&feat, "main", None, &person("ci"), None)
        .unwrap();
    let parent = e.repo.branches().unwrap()["main"].clone();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    put(&e.root, "src/a.rs", "fn a() {\n    one();\n    two();\n}\n");
    commit(&e, "merge feat", agent()).unwrap();
    let changed = fs::read_to_string(out.join("changed")).unwrap();
    assert!(changed.contains("src/a.rs"), "{changed}");
    assert!(!changed.contains("src/b.rs"), "{changed}");
    assert_eq!(fs::read_to_string(out.join("base")).unwrap(), parent);
}

/// A red team on a conflict resolution runs the checks with the branch's
/// held-out tests.
#[cfg(unix)]
#[test]
fn t134_a_red_team_on_a_resolution_has_the_held_out_tests() {
    let e = repo_with(
        "check hidden python3 hidden/check.py\nholdout hidden/**\naudit mutants block=medium builtin:mutants\n",
    );
    let app = |sum: &str| format!("def add(a, b):\n    return {sum}\n");
    e.repo.switch("start", None, true, &person("x")).unwrap();
    let test = "import sys\nsys.path.insert(0, '.')\nfrom app import add\nassert add(2, 3) == 5\n";
    put(&e.root, "hidden/check.py", test);
    put(&e.root, "app.py", &app("sum([a, b])"));
    let start = commit(&e, "start", person("bob")).unwrap();
    move_main(&e, &start);
    e.repo.switch("main", None, false, &person("x")).unwrap();
    let feat = branch(&e, "feat", "app.py", &app("b + a"));
    let ours = branch(&e, "ours", "app.py", &app("(a + b)"));
    for tip in [&ours, &feat] {
        let v = e.repo.verify(tip, "main", None, &person("ci"), None);
        assert_eq!(v.unwrap().audits.unwrap().blocking, 0);
    }
    e.repo.merge("ours", &agent(), None).unwrap();
    let m = e.repo.merge("feat", &agent(), None).unwrap();
    assert_eq!(m.outcome, "conflicts");
    put(&e.root, "app.py", &app("a + b"));
    commit(&e, "merge feat", agent()).unwrap();
}

/// The copy an audit of a resolution runs on keeps each unchanged file's
/// permissions, so a script in it still runs.
#[cfg(unix)]
#[test]
fn an_audit_of_a_resolution_can_run_the_trees_scripts() {
    use std::os::unix::fs::PermissionsExt;
    let out = tempfile::tempdir().unwrap();
    let ran = out.path().join("ran");
    let rules = format!(
        "{RULES}audit spy ls -l \"$SC_AUDIT_DIR/src\" >> '{}'; exit 0\n",
        ran.display()
    );
    let e = repo_with(&rules);
    let tool = branch(&e, "tool", "src/run.sh", "#!/bin/sh\necho it ran\n");
    let v = e.repo.verify(&tool, "main", None, &person("ci"), None);
    v.unwrap();
    e.repo.merge("tool", &agent(), None).unwrap();
    let run = e.root.join("src/run.sh");
    fs::set_permissions(run, fs::Permissions::from_mode(0o755)).unwrap();
    conflicting(&e, "fn a() {\n    two();\n}\n");
    fs::remove_file(&ran).unwrap();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    put(&e.root, "src/a.rs", "fn a() {\n    one();\n    two();\n}\n");
    commit(&e, "merge feat", agent()).unwrap();

    let ls = fs::read_to_string(ran).unwrap();
    let run = ls.lines().find(|l| l.ends_with("run.sh")).unwrap();
    assert!(run.starts_with("-rwx"), "{ls}");
}

/// T141 (R81-2): the branch's own approval, given before the merge
/// commit's findings were recorded, does not cover new lines its conflict
/// resolution wrote, even when `feat` itself needed that approval.
#[test]
fn t141_an_earlier_approval_does_not_cover_a_hand_moved_resolution() {
    let e = repo();
    let feat = conflicting(&e, &format!("fn a() {{\n{RISKY}}}\n"));
    approve(&e, &feat);
    // Records and approvals are timed to the second.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    e.repo.switch("tmp", None, true, &person("x")).unwrap();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    // feat's approved line, plus one neither side had.
    put(
        &e.root,
        "src/a.rs",
        &format!("fn a() {{\n    one();\n{RISKY}    let s = eval(other);\n}}\n"),
    );
    let tip = commit(&e, "merge feat", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    move_main(&e, &tip);
    let a = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap()
        .audits
        .unwrap();
    assert_eq!((a.changed, a.blocking), (1, 1), "{a:?}");
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(!ev.ok, "{ev:?}");
}

/// T141 (R81-3): the blocking lines of a hand-moved conflict resolution
/// exist only in the merge commit, so an approval of the side branch
/// (`feat`, which is clean) does not cover them in `sc evidence`, and
/// neither does an approval of the merge commit given before `sc verify`
/// found them. Only an approval of the merge commit itself, given after
/// the findings, does.
#[test]
fn t141_only_an_approval_of_the_merge_commit_covers_its_resolution() {
    let e = repo();
    let tip = resolved_off_main(
        &e,
        "fn a() {\n    two();\n}\n",
        &format!("fn a() {{\n    one();\n    two();\n{RISKY}}}\n"),
    );
    let feat = e.repo.branches().unwrap()["feat"].clone();
    move_main(&e, &tip);
    // Approved before anyone recorded what the audits found.
    approve(&e, &tip);
    // Records and approvals are timed to the second.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let a = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap()
        .audits
        .unwrap();
    assert!(a.blocking > 0, "{a:?}");
    let not_ok = |what: &str| {
        let ev = e.repo.evidence("main", 0, None).unwrap();
        assert!(!ev.ok, "{what}: {ev:?}");
        let c = ev.commits.iter().find(|c| c.id == tip).unwrap();
        let p = c.problem.as_deref().unwrap_or_default();
        assert!(p.contains("neither side holds"), "{what}: {p}");
        assert!(
            p.contains(&format!("sc approve {}", &tip[..12])),
            "{what}: {p}"
        );
    };
    not_ok("the merge commit's approval predates the findings");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    approve(&e, &feat);
    not_ok("an approval of the clean side branch");
    approve(&e, &tip);
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(ev.ok, "{ev:?}");
}

/// T141 (R81-4): a merge commit whose files differ from the side branch's
/// is audited on its resolution only, so lines the side branch brought are
/// audited only by the side branch's own record. A side branch nobody
/// verified has none: `sc evidence` must ask for one instead of letting
/// its lines reach protected `main` unaudited.
#[test]
fn t141_lines_from_an_unverified_side_branch_need_its_own_audits() {
    let e = repo();
    // `feat`: a risky new file, plus an edit of `src/a.rs` that conflicts
    // with `main`'s. Never verified.
    e.repo.switch("feat", None, true, &person("x")).unwrap();
    put(
        &e.root,
        "src/b.rs",
        &format!("fn b(input: &str) {{\n{RISKY}}}\n"),
    );
    put(&e.root, "src/a.rs", "fn a() {\n    two();\n}\n");
    let feat = commit(&e, "feat", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    let ours = branch(&e, "ours", "src/a.rs", "fn a() {\n    one();\n}\n");
    e.repo
        .verify(&ours, "main", None, &person("ci"), None)
        .unwrap();
    e.repo.merge("ours", &agent(), None).unwrap();
    // Resolved on an unprotected branch (nothing audited there), clean.
    e.repo.switch("tmp", None, true, &person("x")).unwrap();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    put(&e.root, "src/a.rs", "fn a() {\n    one();\n    two();\n}\n");
    let tip = commit(&e, "merge feat", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    move_main(&e, &tip);
    let a = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap()
        .audits
        .unwrap();
    assert_eq!(a.blocking, 0, "the resolution itself is clean: {a:?}");
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(!ev.ok, "{ev:?}");
    let c = ev.commits.iter().find(|c| c.id == tip).unwrap();
    let p = c.problem.as_deref().unwrap_or_default();
    assert!(
        p.contains(&format!("sc verify {} --into main", &feat[..12])),
        "{p}"
    );
    // Verifying the side branch finds its line, which then needs a person.
    let a = e
        .repo
        .verify(&feat, "main", None, &person("ci"), None)
        .unwrap()
        .audits
        .unwrap();
    assert!(a.blocking > 0, "{a:?}");
    assert!(!e.repo.evidence("main", 0, None).unwrap().ok);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    approve(&e, &feat);
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(ev.ok, "{ev:?}");
}

/// T141 (R81-4): a commit already on `main` (here moved there by hand) is
/// audited against where it landed when verified, not against itself, so
/// verifying it late still sees its lines.
#[test]
fn t141_a_commit_verified_after_it_landed_is_audited_on_its_change() {
    let e = repo();
    let feat = branch(
        &e,
        "feat",
        "src/b.rs",
        &format!("fn b(input: &str) {{\n{RISKY}}}\n"),
    );
    move_main(&e, &feat);
    let a = e
        .repo
        .verify(&feat, "main", None, &person("ci"), None)
        .unwrap()
        .audits
        .unwrap();
    assert_eq!(a.changed, 1, "{a:?}");
    assert!(a.blocking > 0, "{a:?}");
    assert!(!e.repo.evidence("main", 0, None).unwrap().ok);
}

/// T141 (R81-4): a side branch whose tests fail alone (they pass once
/// merged) still has its audits counted: a blocking line it brought needs
/// a person, though the merge commit's own record passes and audits only
/// the resolution.
#[cfg(unix)]
#[test]
fn t141_a_side_branch_whose_tests_fail_alone_still_has_its_audits_counted() {
    let e = repo_with(&format!("{RULES}check t test -f src/c.rs\n"));
    e.repo.switch("feat", None, true, &person("x")).unwrap();
    put(
        &e.root,
        "src/b.rs",
        &format!("fn b(input: &str) {{\n{RISKY}}}\n"),
    );
    put(&e.root, "src/a.rs", "fn a() {\n    two();\n}\n");
    let feat = commit(&e, "feat", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    e.repo.switch("ours", None, true, &person("x")).unwrap();
    put(&e.root, "src/a.rs", "fn a() {\n    one();\n}\n");
    put(&e.root, "src/c.rs", "fn c() {}\n");
    let ours = commit(&e, "ours", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    assert!(
        e.repo
            .verify(&ours, "main", None, &person("ci"), None)
            .unwrap()
            .record
            .passed()
    );
    e.repo.merge("ours", &agent(), None).unwrap();
    // Approved before anyone recorded what the audits found.
    approve(&e, &feat);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let r = e
        .repo
        .verify(&feat, "main", None, &person("ci"), None)
        .unwrap();
    assert!(!r.record.passed(), "feat lacks src/c.rs");
    assert!(r.audits.as_ref().unwrap().blocking > 0, "{:?}", r.audits);
    e.repo.switch("tmp", None, true, &person("x")).unwrap();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    put(&e.root, "src/a.rs", "fn a() {\n    one();\n    two();\n}\n");
    let tip = commit(&e, "merge feat", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    move_main(&e, &tip);
    let r = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    assert!(r.record.passed(), "{:?}", r.record);
    assert_eq!(r.audits.as_ref().unwrap().blocking, 0, "{:?}", r.audits);
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(!ev.ok, "an approval older than feat's findings: {ev:?}");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    approve(&e, &feat);
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(ev.ok, "{ev:?}");
}

/// `feat` = A (adds a risky `src/b.rs`), then B (writes `b_path`).
/// Returns (A, B).
fn feat_a_then_b(e: &Env, b_path: &str, b_text: &str) -> (String, String) {
    e.repo.switch("feat", None, true, &person("x")).unwrap();
    put(
        &e.root,
        "src/b.rs",
        &format!("fn b(input: &str) {{\n{RISKY}}}\n"),
    );
    let a = commit(e, "A", agent()).unwrap();
    put(&e.root, b_path, b_text);
    let b = commit(e, "B", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    (a, b)
}

/// A check result for `b` made while `main` points at `a`, so its audits
/// start at `a` and never see `a`'s lines; then `main` is put back.
fn verify_against_a_moved_main(e: &Env, a: &str, b: &str) {
    let main = e.repo.branches().unwrap()["main"].clone();
    move_main(e, a);
    let r = e
        .repo
        .verify(b, "main", None, &person("ci"), None)
        .unwrap()
        .audits
        .unwrap();
    assert_eq!(
        r.blocking, 0,
        "audited from A, so A's line is unseen: {r:?}"
    );
    move_main(e, &main);
}

/// T141 (R81-5): a check result counts only if its audits started where
/// the change starts on the branch now (or earlier). One made while
/// `main` pointed elsewhere does not let an agent's `sc merge` land a
/// line its audits never saw.
#[test]
fn t141_a_record_audited_from_elsewhere_does_not_cover_a_merge() {
    let e = repo();
    let (a, b) = feat_a_then_b(&e, "src/c.rs", "fn c() {}\n");
    verify_against_a_moved_main(&e, &a, &b);
    assert!(
        e.repo.merge("feat", &agent(), None).is_err(),
        "landed with a record whose audits never saw src/b.rs"
    );
    // Verified from where `feat` starts on `main`, the line is found.
    let r = e
        .repo
        .verify(&b, "main", None, &person("ci"), None)
        .unwrap()
        .audits
        .unwrap();
    assert!(r.blocking > 0, "{r:?}");
    assert!(e.repo.merge("feat", &agent(), None).is_err());
    let _ = &e.d;
}

/// T141 (R81-5): the same holds when `sc evidence` judges a hand-moved
/// merge commit by the side branch's record.
#[test]
fn t141_a_record_audited_from_elsewhere_does_not_cover_a_hand_moved_merge() {
    let e = repo();
    let (a, b) = feat_a_then_b(&e, "src/a.rs", "fn a() {\n    two();\n}\n");
    let ours = branch(&e, "ours", "src/a.rs", "fn a() {\n    one();\n}\n");
    e.repo
        .verify(&ours, "main", None, &person("ci"), None)
        .unwrap();
    e.repo.merge("ours", &agent(), None).unwrap();
    verify_against_a_moved_main(&e, &a, &b);
    e.repo.switch("tmp", None, true, &person("x")).unwrap();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "conflicts"
    );
    put(&e.root, "src/a.rs", "fn a() {\n    one();\n    two();\n}\n");
    let tip = commit(&e, "merge feat", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    move_main(&e, &tip);
    e.repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(!ev.ok, "{ev:?}");
    let c = ev.commits.iter().find(|c| c.id == tip).unwrap();
    let p = c.problem.as_deref().unwrap_or_default();
    assert!(p.contains(&format!("sc verify {}", &b[..12])), "{p}");
}
