//! Independent review of PR #45 (rules follow main). Each test asserts the
//! correct behaviour; a failing test is a confirmed defect on the PR head.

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

/// `sc evidence` judges every past commit of a follower by `main`'s rules
/// as they are today, not as they were when the commit landed (a branch with
/// its own file is judged by its parent's file). A commit an agent made on
/// `legacy` while nothing protected it is reported as a violation once
/// `main` later starts protecting `legacy`.
#[test]
fn review_evidence_judges_old_follower_commits_by_todays_main() {
    let w = setup("");
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    put(&w, "q", "agent work\n");
    let legit = agent_commit(&w, "routine, legacy unprotected").unwrap().id;
    w.repo.switch("main", None, false, &person("p")).unwrap();
    put(
        &w,
        ".sc-governance",
        &rules_with(&w, "branch legacy\nprotect q\n"),
    );
    commit(&w, "main now protects legacy", person("p"));
    let e = w.repo.evidence("legacy", 0, None).unwrap();
    let c = e.commits.iter().find(|c| c.id == legit).unwrap();
    assert!(
        c.ok,
        "a commit that was legitimate when it landed is reported as a violation: {:?}",
        c.problem
    );
}

/// `sc integrity <rev>` (`Repo::integrity_of`) still reads the commit's own
/// rules, so on a follower it misses `main`'s `tests` lines that
/// `integrity_working` and commits apply. The threat model says integrity
/// follows main.
#[test]
fn review_integrity_of_a_follower_commit_uses_mains_tests_lines() {
    let w = setup("tests checks/**\n");
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    put(
        &w,
        "checks/cases.py",
        "def test_a():\n    assert f(1) == 1\n\ndef test_b():\n    assert f(2) == 2\n",
    );
    commit(&w, "specs", person("p"));
    put(&w, "checks/cases.py", "def test_a():\n    pass\n");
    let working: Vec<String> = w
        .repo
        .integrity_working(None)
        .unwrap()
        .into_iter()
        .map(|f| f.rule)
        .collect();
    assert!(!working.is_empty(), "setup: main's tests line not applied");
    let id = commit(&w, "weaken", person("p"));
    let of: Vec<String> = w
        .repo
        .integrity_of(None, &id, None)
        .unwrap()
        .into_iter()
        .map(|f| f.rule)
        .collect();
    assert_eq!(
        of, working,
        "sc integrity <rev> disagrees with the commit check"
    );
}
