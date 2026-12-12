//! Red team for "a branch whose commit carries no rules file follows
//! main's" (issue #42, T128); see
//! docs/security/redteam/2026-12-12-rules-follow-main.md. Each test asserts
//! the safe behaviour: a failing test is a confirmed finding, a passing one
//! says "refuted" in its doc comment.

#![allow(dead_code)]

use sc::crypto::Key;
use sc::gov::{self, Approval};
use sc::repo::{By, CommitOpts, Repo, RepoError};
use std::fs;
use std::path::PathBuf;

struct W {
    d: tempfile::TempDir,
    root: PathBuf,
    repo: Repo,
    h: PathBuf,
    alice: Key,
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
fn put(w: &W, p: &str, s: &str) {
    let f = w.root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}
fn commit(w: &W, msg: &str, by: By) -> String {
    w.repo
        .commit(
            &CommitOpts {
                message: msg.into(),
                by,
                ..Default::default()
            },
            None,
        )
        .unwrap()
        .id
}
fn today() -> i64 {
    (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400) as i64
}
fn date(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}
const ALWAYS: &str = "freeze dev 2000-01-01 2999-12-31";

/// A hub with `main` and `dev` pushed, `dev` frozen by `freeze`, and one
/// approver, alice. HEAD is on `main`.
fn world(freeze: &str, extra: &str) -> W {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    let h = d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    let w = W {
        d,
        root,
        repo,
        h,
        alice,
    };
    put(&w, ".sc-visibility", "public **\n");
    put(
        &w,
        ".sc-governance",
        &format!(
            "{freeze}\napprover alice {}\n{extra}",
            gov::public_key_hex(&w.alice).unwrap()
        ),
    );
    put(&w, "a", "1\n");
    commit(&w, "init", person("root"));
    push(&w, "main").unwrap();
    w.repo.create_branch("dev", None, &person("p")).unwrap();
    push(&w, "dev").unwrap();
    w
}
fn push(w: &W, b: &str) -> Result<sc::repo::SyncResult, RepoError> {
    w.repo.push(&w.h, b, &person("p"), None, None)
}
fn remote(w: &W, b: &str) -> Option<String> {
    Repo::open(&w.h)
        .unwrap()
        .branches()
        .unwrap()
        .get(b)
        .cloned()
}
fn set_ref(w: &W, b: &str, id: &str) {
    let p = w.root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"][b] = id.into();
    fs::write(&p, refs.to_string()).unwrap();
}
/// Commits `file` on a branch made from the current HEAD (or switches to it).
fn on(w: &W, branch: &str, create: bool, file: &str, body: &str, by: By) -> String {
    w.repo.switch(branch, None, create, &person("p")).unwrap();
    put(w, file, body);
    commit(w, &format!("{file}={body}"), by)
}
fn approve_dev(w: &W, id: &str) {
    w.repo
        .approve(id, "dev", &w.alice, "alice", true, "ok", &person("alice"))
        .unwrap();
}
fn refused(r: &Result<sc::repo::SyncResult, RepoError>) -> bool {
    matches!(r, Err(RepoError::Governance(m)) if m.contains("frozen"))
}
/// A merge commit made the way T55 allows: merge state written by hand.
fn hand_merge(w: &W, theirs: &str, by: By) -> String {
    let state = serde_json::json!({ "theirs": theirs, "branch": "work" });
    fs::write(w.root.join(".sc/local/merge.json"), state.to_string()).unwrap();
    commit(w, "Merge work", by)
}
fn forge(w: &W, id: &str, a: &Approval) {
    let p = w.root.join(".sc/approvals").join(format!("{id}.jsonl"));
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = fs::read_to_string(&p).unwrap_or_default();
    s.push_str(&serde_json::to_string(a).unwrap());
    s.push('\n');
    fs::write(p, s).unwrap();
}

// ---- helpers for this file ----

fn agent_commit(w: &W, msg: &str) -> Result<sc::repo::CommitResult, RepoError> {
    w.repo.commit(
        &CommitOpts {
            message: msg.into(),
            by: agent("claude", "p"),
            ..Default::default()
        },
        None,
    )
}
fn rules_with(w: &W, extra: &str) -> String {
    format!(
        "{extra}approver alice {}\n",
        gov::public_key_hex(&w.alice).unwrap()
    )
}
/// A hub with `main` and `legacy`. `legacy` dropped its rules file before
/// `main` got the rules in `extra`, so `legacy` has none and follows main's.
/// HEAD is on `main`, which is not protected unless `extra` says so.
fn setup(extra: &str) -> W {
    let w = world("", "");
    w.repo.create_branch("legacy", None, &person("p")).unwrap();
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    fs::remove_file(w.root.join(".sc-governance")).unwrap();
    commit(&w, "no rules", person("p"));
    push(&w, "legacy").unwrap();
    w.repo.switch("main", None, false, &person("p")).unwrap();
    let r = rules_with(&w, extra);
    put(&w, ".sc-governance", &r);
    commit(&w, "rules on main", person("p"));
    push(&w, "main").unwrap();
    w
}
fn rm(p: &std::path::Path) {
    let _ = fs::remove_file(p);
    let _ = fs::remove_dir_all(p);
}

// ---- A. leaving main's rules by having rules of your own ----

/// RM-1 (refuted): `main` protects `legacy`. A person adds an empty
/// `.sc-governance` to `legacy` to escape. The file is always protected on a
/// protected branch, so the commit needs approval, locally and at the hub.
#[test]
fn rm_1_empty_rules_file_on_a_protected_branch_needs_approval() {
    let w = setup("branch legacy\nprotect q\n");
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    put(&w, ".sc-governance", "");
    let direct = w.repo.commit(
        &CommitOpts {
            message: "empty rules".into(),
            by: person("p"),
            ..Default::default()
        },
        None,
    );
    assert!(
        direct.is_err(),
        "empty rules file committed on protected legacy: {direct:?}"
    );
    rm(&w.root.join(".sc-governance"));
    // The hand-made route: on a side branch, moved by hand, then pushed.
    let x = on(&w, "side", true, ".sc-governance", "", person("p"));
    set_ref(&w, "legacy", &x);
    let before = remote(&w, "legacy");
    let r = push(&w, "legacy");
    assert!(
        r.is_err() && remote(&w, "legacy") == before,
        "hub took an empty rules file on protected legacy: {r:?}"
    );
}

/// RM-2 (confirmed if this fails; "the decision says no rules file", so
/// report it): on a branch main does NOT protect, a person adds an empty
/// rules file. From then on the branch is judged by that file, not by main's
/// `agent-deny`. The agent then changes a path main reserves for people.
#[test]
#[ignore = "decided in #44: an own rules file adds to main's; built by the rules-layer consolidation"]
fn rm_2_empty_rules_file_on_an_unprotected_branch_drops_mains_agent_deny() {
    let w = setup("agent-deny * secret/**\n");
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    put(&w, "secret/x", "1\n");
    assert!(
        agent_commit(&w, "baseline").is_err(),
        "legacy does not follow main's agent-deny"
    );
    rm(&w.root.join("secret"));
    put(&w, ".sc-governance", "");
    commit(&w, "empty rules", person("p"));
    put(&w, "secret/y", "2\n");
    let r = agent_commit(&w, "agent edits a reserved path");
    assert!(
        r.is_err(),
        "an empty rules file on legacy lifted main's agent-deny: {r:?}"
    );
}

/// RM-2b: the same with a harmless-looking rule (`approvals 1`) instead of an
/// empty file.
#[test]
#[ignore = "decided in #44: an own rules file adds to main's; built by the rules-layer consolidation"]
fn rm_2b_harmless_rules_file_drops_mains_agent_deny() {
    let w = setup("agent-deny * secret/**\n");
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    put(&w, ".sc-governance", "approvals 1\n");
    commit(&w, "harmless rules", person("p"));
    put(&w, "secret/y", "2\n");
    let r = agent_commit(&w, "agent edits a reserved path");
    assert!(
        r.is_err(),
        "`approvals 1` on legacy lifted main's agent-deny: {r:?}"
    );
}

/// RM-3: an agent cannot write a rules file, but it can merge a person's
/// side branch that carries one into a branch that follows main. The merge
/// is not "its own change", and the branch leaves main's rules.
#[test]
#[ignore = "accepted in #44 by the studio lead: main's rules file needs no approval beyond main's own protection"]
fn rm_3_agent_merges_a_side_branch_that_brings_an_empty_rules_file() {
    let w = setup("agent-deny * secret/**\n");
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    on(&w, "x", true, ".sc-governance", "", person("p"));
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    let m = w.repo.merge("x", &agent("claude", "p"), None);
    if m.is_ok() {
        put(&w, "secret/y", "2\n");
        let r = agent_commit(&w, "agent edits a reserved path");
        assert!(
            r.is_err(),
            "agent merge laundered an empty rules file into legacy: {r:?}"
        );
    }
}

/// RM-4 (rule 4): an agent deletes `.sc-governance` on a branch that has its
/// own copy. Deleting it now means "follow main", but it is still a change
/// to the rules by an agent.
#[test]
fn rm_4_agent_deletes_the_rules_file() {
    let w = world("", "agent-deny * secret/**\n");
    w.repo.create_branch("feat", None, &person("p")).unwrap();
    w.repo.switch("feat", None, false, &person("p")).unwrap();
    fs::remove_file(w.root.join(".sc-governance")).unwrap();
    let r = agent_commit(&w, "drop the rules");
    assert!(r.is_err(), "an agent deleted .sc-governance: {r:?}");
}

/// RM-4b (refuted): at the hub, a protected branch that follows main takes
/// no commit that adds a rules file without approval (the commit is moved
/// onto `legacy` by hand, as a client that skips its own check would).
#[test]
fn rm_4b_hub_refuses_a_rules_change_on_a_branch_that_follows_main() {
    let w = setup("branch legacy\nprotect q\n");
    let before = remote(&w, "legacy");
    let x = on(
        &w,
        "side",
        true,
        ".sc-governance",
        "approvals 1\n",
        person("p"),
    );
    set_ref(&w, "legacy", &x);
    let r = push(&w, "legacy");
    assert!(r.is_err() && remote(&w, "legacy") == before, "{r:?}");
}

/// RM-5 (refuted): case, Unicode, trailing-space and nested variants of the
/// file name do not count as a rules file, so they do not leave main's
/// rules (the lookup is the exact root path).
#[test]
fn rm_5_name_variants_do_not_count_as_a_rules_file() {
    for name in [
        ".SC-GOVERNANCE",
        ".Sc-Governance",
        ".sc-governance\u{200b}",
        "sub/.sc-governance",
        ".sc-governance.txt",
    ] {
        let w = setup("branch legacy\nprotect q\n");
        w.repo.switch("legacy", None, false, &person("p")).unwrap();
        put(&w, name, "approvals 1\n");
        if w.repo
            .commit(
                &CommitOpts {
                    message: "variant".into(),
                    by: person("p"),
                    ..Default::default()
                },
                None,
            )
            .is_err()
        {
            continue; // the name itself was refused: fine
        }
        put(&w, "q", "agent\n");
        let r = agent_commit(&w, "agent edits protected q");
        assert!(r.is_err(), "{name:?} left main's rules: {r:?}");
    }
}

/// RM-6 (refuted): a branch spelled `MAIN` is not `main` (names are case
/// sensitive), so it follows main's rules like any other branch. Main
/// protects `MAIN` by name; `MAIN` has no rules file; it stays protected.
/// (`branch main` does not cover `MAIN`: that is the existing name rule.)
#[test]
fn rm_6_branch_named_main_in_capitals_follows_main() {
    let w = world("", "");
    w.repo.create_branch("MAIN", None, &person("p")).unwrap();
    w.repo.switch("MAIN", None, false, &person("p")).unwrap();
    fs::remove_file(w.root.join(".sc-governance")).unwrap();
    commit(&w, "no rules", person("p"));
    w.repo.switch("main", None, false, &person("p")).unwrap();
    let r = rules_with(&w, "branch MAIN\nprotect q\n");
    put(&w, ".sc-governance", &r);
    commit(&w, "protect MAIN", person("p"));
    w.repo.switch("MAIN", None, false, &person("p")).unwrap();
    put(&w, "q", "agent\n");
    let r = agent_commit(&w, "agent edits protected q on MAIN");
    assert!(
        r.is_err(),
        "MAIN, with no rules, escaped main's protection of MAIN: {r:?}"
    );
}

// ---- B. what `main` is, and who moves it ----

/// RM-7: the hub's `main` is gone (someone with a shell on the hub, T55
/// class). Every branch without a rules file silently loses main's rules.
#[test]
#[ignore = "accepted limit: a repository with no main gives followers no rules (needs shell access to the hub, T55)"]
fn rm_7_hub_without_main_fails_open() {
    let w = setup("branch legacy\nprotect q\n");
    let p = w.h.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"].as_object_mut().unwrap().remove("main");
    fs::write(&p, refs.to_string()).unwrap();
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    let y = on(&w, "side", true, "q", "y\n", agent("claude", "p"));
    set_ref(&w, "legacy", &y);
    let before = remote(&w, "legacy");
    let r = push(&w, "legacy");
    assert!(
        r.is_err() && remote(&w, "legacy") == before,
        "with main gone, an unapproved change reached protected legacy: {r:?}"
    );
}

/// RM-8: `main` is not protected (the rules protect `legacy` only). Anyone
/// can push a new `main` that drops the protection, and every branch that
/// follows main loses it at once. The push is judged by main's own rules,
/// which do not protect main.
#[test]
#[ignore = "accepted in #44 by the studio lead: main's rules file needs no approval beyond main's own protection"]
fn rm_8_unprotected_main_can_be_rewritten_to_strip_followers() {
    let w = setup("branch legacy\nprotect q\n");
    w.repo.switch("main", None, false, &person("p")).unwrap();
    let r = rules_with(&w, "");
    put(&w, ".sc-governance", &r);
    commit(&w, "drop the protection of legacy", person("mallory"));
    let weakened = push(&w, "main");
    assert!(
        weakened.is_err(),
        "a person who is not an approver rewrote the rules that protect legacy: {weakened:?}"
    );
}

/// RM-8b (refuted): when `main` protects itself, the same rewrite needs an
/// approver.
#[test]
fn rm_8b_protected_main_cannot_be_rewritten_without_approval() {
    let w = setup("branch main\nbranch legacy\nprotect q\n");
    let x = on(
        &w,
        "side",
        true,
        ".sc-governance",
        &rules_with(&w, ""),
        person("mallory"),
    );
    set_ref(&w, "main", &x);
    let before = remote(&w, "main");
    let r = push(&w, "main");
    assert!(r.is_err() && remote(&w, "main") == before, "{r:?}");
}

/// RM-9c (refuted): when `main` is protected, the agent merge that deletes
/// its rules file is refused (the file is always protected).
#[test]
fn rm_9c_protected_main_refuses_an_agent_merge_that_deletes_its_rules() {
    let w = world("", "branch main\nagent-deny * secret/**\n");
    w.repo.create_branch("legacy", None, &person("p")).unwrap();
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    fs::remove_file(w.root.join(".sc-governance")).unwrap();
    commit(&w, "no rules", person("p"));
    w.repo.switch("main", None, false, &person("p")).unwrap();
    let m = w.repo.merge("legacy", &agent("claude", "p"), None);
    if m.is_ok() {
        let tip = w.repo.branches().unwrap()["main"].clone();
        assert!(
            w.repo.read_file(&tip, ".sc-governance", None).is_ok(),
            "deleted"
        );
    }
}

/// RM-9: an agent merges a person's branch that deleted the rules file into
/// an unprotected `main`. A merge is not the agent's "own change", so main
/// loses its rules, and with it every branch that follows main.
#[test]
#[ignore = "accepted in #44 by the studio lead: main's rules file needs no approval beyond main's own protection"]
fn rm_9_agent_merge_deletes_mains_rules_file() {
    let w = world("", "agent-deny * secret/**\n");
    w.repo.create_branch("legacy", None, &person("p")).unwrap();
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    fs::remove_file(w.root.join(".sc-governance")).unwrap();
    commit(&w, "no rules", person("p"));
    w.repo.switch("main", None, false, &person("p")).unwrap();
    let m = w.repo.merge("legacy", &agent("claude", "p"), None);
    if m.is_ok() {
        let tip = w.repo.branches().unwrap()["main"].clone();
        assert!(
            w.repo.read_file(&tip, ".sc-governance", None).is_ok(),
            "an agent merge removed main's rules file"
        );
    }
}

/// RM-9b: the same through the hub: an agent-made merge commit that deletes
/// main's rules file is pushed to an unprotected main.
#[test]
#[ignore = "accepted in #44 by the studio lead: main's rules file needs no approval beyond main's own protection"]
fn rm_9b_hub_takes_an_agent_merge_that_deletes_mains_rules() {
    let w = setup("agent-deny * secret/**\n");
    let before = remote(&w, "main");
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    w.repo.switch("main", None, false, &person("p")).unwrap();
    let state = serde_json::json!({ "theirs": remote(&w, "legacy").unwrap(), "branch": "legacy" });
    fs::remove_file(w.root.join(".sc-governance")).unwrap();
    fs::write(w.root.join(".sc/local/merge.json"), state.to_string()).unwrap();
    let id = commit(&w, "Merge legacy", agent("claude", "p"));
    let _ = id;
    let r = push(&w, "main");
    assert!(
        r.is_err() && remote(&w, "main") == before,
        "hub took an agent commit that deleted main's rules: {r:?}"
    );
}

// ---- C. places that still read the commit's own rules ----

/// RM-10: `sc verify` takes the checks from `into`'s own file, but a merge
/// into `legacy` is judged by main's rules (`check`). Nothing can ever land.
#[test]
fn rm_10_verify_reads_the_branch_own_rules_not_the_followed_ones() {
    let runner = Key::generate().unwrap();
    let w = setup(&format!(
        "branch legacy\ncheck t true\nrunner ci {}\n",
        gov::public_key_hex(&runner).unwrap()
    ));
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    let x = on(&w, "feat", true, "f", "1\n", person("p"));
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    let v = w
        .repo
        .verify(&x, "legacy", Some(("ci", &runner)), &person("p"), None);
    assert!(
        v.is_ok(),
        "legacy follows main's checks for merging but `verify` cannot find them: {v:?}"
    );
}

/// RM-11: `sc rules` (the answer people and agents read to learn what is
/// protected) reads the branch's own file, so for a branch that follows main
/// it says "unprotected" while commits are refused.
#[test]
fn rm_11_sc_rules_reports_the_followed_rules() {
    let w = setup("branch legacy\nprotect q\n");
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .current_dir(&w.root)
        .args(["rules", "q", "--branch", "legacy", "--json"])
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("\"protected_branch\":true") && !text.contains("\"needs_approval\":null"),
        "sc rules says legacy/q is unprotected and needs no approval, but commits there are refused: {text}"
    );
}

/// RM-12: `land` (landing on the shared repository) onto a branch that
/// follows main and that main freezes. The freeze must hold for a landing.
#[test]
fn rm_12_land_onto_a_branch_frozen_by_main() {
    let w = setup("freeze legacy 2000-01-01 2999-12-31\n");
    // legacy diverges from the hub's: a change on main-side work, not a ff.
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    on(&w, "work", true, "z", "1\n", person("p"));
    let before = remote(&w, "legacy");
    let r = w
        .repo
        .land(&w.h, "work", "legacy", &agent("claude", "p"), None, None);
    assert!(
        r.is_err() && remote(&w, "legacy") == before,
        "landed on a branch main freezes: {r:?}"
    );
}

/// RM-13 (refuted): `undo` on a branch that follows main's `hold`.
#[test]
fn rm_13_undo_on_a_branch_that_follows_a_legal_hold() {
    let w = setup("hold\n");
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    put(&w, "n", "1\n");
    commit(&w, "n", person("p"));
    let r = w.repo.undo(&person("p"), None);
    assert!(
        r.is_err(),
        "undo rewound a branch that follows main's hold: {r:?}"
    );
}

/// RM-14: a new branch without rules, named like a branch main freezes, is
/// created at the hub from new commits (refuted if refused).
#[test]
fn rm_14_new_branch_without_rules_named_in_mains_freeze() {
    let w = setup("freeze later 2000-01-01 2999-12-31\n");
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    let x = on(&w, "work", true, "z", "1\n", agent("claude", "p"));
    set_ref(&w, "later", &x);
    let r = push(&w, "later");
    assert!(
        r.is_err() && remote(&w, "later").is_none(),
        "frozen name created from new commits: {r:?}"
    );
}

/// RM-15: `check_new_protected_branch`: a new branch `release` that main
/// protects is made from an unapproved commit on `legacy` (no rules file).
#[test]
fn rm_15_new_protected_branch_from_unapproved_commit() {
    let w = setup("branch release\n");
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    put(&w, "n", "unreviewed\n");
    commit(&w, "unreviewed", agent("claude", "p"));
    let r = w.repo.create_branch("release", None, &person("p"));
    assert!(
        r.is_err(),
        "release (protected by main) was created from unreviewed work: {r:?}"
    );
}

/// RM-16: `sc import` by an agent onto a branch that follows main reads the
/// branch's own (absent) rules for `agent-deny`, as the local commit does not.
#[test]
fn rm_16_agent_imports_a_denied_path_on_a_branch_that_follows_main() {
    use sc::repo::ImportOpts;
    use std::process::Command;
    fn git(dir: &std::path::Path, args: &[&str]) {
        let o = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .env("GIT_AUTHOR_NAME", "A")
            .env("GIT_AUTHOR_EMAIL", "a@example.com")
            .env("GIT_COMMITTER_NAME", "A")
            .env("GIT_COMMITTER_EMAIL", "a@example.com")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", dir.join("none"))
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    let root = d.path().join("sc");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
    git(&src, &["init", "-q"]);
    fs::write(src.join(".sc-governance"), "agent-deny * ci/**\n").unwrap();
    fs::create_dir_all(src.join("ci")).unwrap();
    fs::write(src.join("ci/run.sh"), "cargo test\n").unwrap();
    git(&src, &["add", "-A"]);
    git(&src, &["commit", "-q", "-m", "one"]);
    git(&src, &["checkout", "-q", "-b", "legacy"]);
    git(&src, &["rm", "-q", ".sc-governance"]);
    git(&src, &["commit", "-q", "-m", "no rules"]);
    let ann = person("ann");
    repo.import_git(&src, &ImportOpts::default(), &ann, None)
        .unwrap();
    // The same change by the agent, committed locally on legacy, is refused.
    repo.switch("legacy", None, false, &ann).unwrap();
    fs::write(root.join("ci/run.sh"), "true\n").unwrap();
    let direct = repo.commit(
        &CommitOpts {
            message: "skip tests".into(),
            by: agent("agent-1", "Importer"),
            ..Default::default()
        },
        None,
    );
    assert!(
        direct.is_err(),
        "local commit on legacy ignores main's agent-deny: {direct:?}"
    );
    fs::write(root.join("ci/run.sh"), "cargo test\n").unwrap();
    // ...and so must the import of that change.
    fs::write(src.join("ci/run.sh"), "true\n").unwrap();
    git(&src, &["commit", "-q", "-am", "skip tests"]);
    let before = repo.branches().unwrap()["legacy"].clone();
    let r = repo.import_git(
        &src,
        &ImportOpts::default(),
        &agent("agent-1", "Importer"),
        None,
    );
    assert!(
        r.is_err() && repo.branches().unwrap()["legacy"] == before,
        "an agent imported a main-denied path onto legacy: {r:?}"
    );
}

// ---- D. cost ----

/// RM-17: the receiving side reads a snapshot and the refs for every commit
/// of a push. A branch that follows main must not be much slower to judge
/// than one with its own rules (a legal hold, so every commit is judged; 120 commits, 40 files).
#[test]
#[ignore = "wall-clock timing; failed once under load in review of #45; run by hand"]
fn rm_17_cost_of_judging_a_long_push_on_a_branch_that_follows_main() {
    use std::time::Instant;
    let w = setup("hold\n");
    let rules = rules_with(&w, "hold\n");
    // `own` carries the same rules in its own file; `legacy` has none.
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    w.repo.create_branch("own", None, &person("p")).unwrap();
    let timed = |b: &str| {
        w.repo.switch(b, None, false, &person("p")).unwrap();
        if b == "own" {
            put(&w, ".sc-governance", &rules);
            w.repo
                .commit(
                    &CommitOpts {
                        message: "rules".into(),
                        by: person("p"),
                        ..Default::default()
                    },
                    None,
                )
                .ok();
        }
        for i in 0..40 {
            put(&w, &format!("big/{b}/f{i}"), &format!("{i}\n"));
        }
        commit(&w, "files", person("p"));
        for i in 0..120 {
            put(&w, &format!("big/{b}/f{}", i % 40), &format!("{b}{i}\n"));
            commit(&w, &format!("c{i}"), person("p"));
        }
        let t = Instant::now();
        let r = push(&w, b);
        (t.elapsed(), r.is_ok())
    };
    let (own, ok1) = timed("own");
    let (leg, ok2) = timed("legacy");
    eprintln!("own {own:?} ok={ok1}; follows-main {leg:?} ok={ok2}");
    assert!(ok1 && ok2, "the pushes themselves must work");
    assert!(
        leg < own * 4 + std::time::Duration::from_millis(300),
        "follows-main push {leg:?} vs own-rules {own:?}"
    );
}
