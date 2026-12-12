//! Issue #35: is a protected branch created by push only from commits a
//! protected branch here already had? A failing test is a CONFIRMED
//! finding.

use sc::repo::{By, CommitOpts, Repo, RepoError};
use std::fs;
use std::path::{Path, PathBuf};
fn agent(i: usize) -> By {
    By {
        person: Some("p".into()),
        agent: Some(format!("agent-{i}")),
        model: Some("m".into()),
    }
}
fn person() -> By {
    By {
        person: Some("pat".into()),
        agent: None,
        model: None,
    }
}
fn commit(r: &Repo, msg: &str, by: By) -> Result<String, RepoError> {
    r.commit(
        &CommitOpts {
            message: msg.into(),
            by,
            ..Default::default()
        },
        None,
    )
    .map(|c| c.id)
}
fn write(root: &Path, p: &str, c: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, c).unwrap();
}

struct Two {
    _d: tempfile::TempDir,
    h: PathBuf,
    a: Repo,
    ra: PathBuf,
}
fn two(policy: &str, files: &[(&str, &str)]) -> Two {
    let d = tempfile::tempdir().unwrap();
    let seed = d.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    let r = Repo::init(&seed).unwrap();
    fs::write(seed.join(".sc-visibility"), policy).unwrap();
    for (p, c) in files {
        write(&seed, p, c);
    }
    commit(&r, "start", person()).unwrap();
    let h = d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    r.push(&h, "main", &person(), None, None).unwrap();
    let ra = d.path().join("a");
    let (a, _) = Repo::clone_from(&h, &ra, &agent(1), None, None).unwrap();
    Two { _d: d, h, a, ra }
}

/// Adds `name` at the current commit straight into the refs file, as a
/// client without the local protected-branch check would.
fn skip_local_check_branch(root: &Path, name: &str) {
    let p = root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    let head = refs["head"].as_str().unwrap().to_string();
    let tip = refs["branches"][&head].clone();
    refs["branches"][name] = tip;
    fs::write(&p, serde_json::to_vec_pretty(&refs).unwrap()).unwrap();
}

/// T127 (issue #35): `rel` is protected by the rules already on the hub; `main` is not.
/// Push 1 moves `main` (unprotected, so not judged) to a commit whose own
/// rules also protect `main`. Push 2 creates `rel` at that commit. `main`
/// now counts as a protected branch by its tip's rules, the very rules
/// push 1 brought unreviewed, so `rel` would pass as "created from a
/// commit already on a protected branch".
#[test]
fn t127_protected_branch_from_commits_that_made_main_protected_themselves() {
    let t = two(
        "public **\n",
        &[(".sc-governance", "branch rel\n"), ("a", "1\n")],
    );
    write(&t.ra, ".sc-governance", "branch rel\nbranch main\n");
    write(&t.ra, "a", "unreviewed\n");
    // A person may change the rules; nobody reviewed this commit.
    commit(&t.a, "two, unreviewed", person()).unwrap();
    t.a.push(&t.h, "main", &person(), None, None).unwrap();
    // A client that skips its own check (an older `sc`, or T55) has `rel`
    // at that commit; the hub must judge it on its own.
    skip_local_check_branch(&t.ra, "rel");
    let r = t.a.push(&t.h, "rel", &person(), None, None);
    let hub = Repo::open(&t.h).unwrap();
    assert!(
        !hub.branches().unwrap().contains_key("rel"),
        "protected rel was created on the hub from unreviewed commits ({r:?})"
    );
}

/// T127, the move that brought `at`: `main` is pushed (unprotected) to C,
/// whose rules protect `main`; later a judged push brings a merge whose
/// second parent descends from C. Only the first push put C on `main`'s
/// line, and it was not judged, so `rel` at C is still refused. Crediting
/// the later move because C is under its merge's second parent would let
/// it through (build stage, after the red team's RP-5).
#[test]
fn t127_a_later_merge_does_not_vouch_for_an_earlier_unjudged_commit() {
    let t = two(
        "public **\n",
        &[(".sc-governance", "branch rel\n"), ("a", "1\n")],
    );
    write(&t.ra, ".sc-governance", "branch rel\nbranch main\n");
    write(&t.ra, "a", "unreviewed\n");
    let c = commit(&t.a, "C, unreviewed", person()).unwrap();
    t.a.push(&t.h, "main", &person(), None, None).unwrap();
    t.a.switch("f", None, true, &person()).unwrap();
    write(&t.ra, "b", "feature\n");
    commit(&t.a, "F", person()).unwrap();
    t.a.switch("main", None, false, &person()).unwrap();
    write(&t.ra, "c", "on main\n");
    commit(&t.a, "G", person()).unwrap();
    t.a.merge("f", &person(), None).unwrap();
    t.a.push(&t.h, "main", &person(), None, None).unwrap();
    // `rel` at C, made by a client that skips its own check.
    let p = t.ra.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"]["rel"] = c.clone().into();
    fs::write(&p, serde_json::to_vec_pretty(&refs).unwrap()).unwrap();
    let r = t.a.push(&t.h, "rel", &person(), None, None);
    assert!(r.is_err(), "rel was created at an unjudged commit: {r:?}");
}
