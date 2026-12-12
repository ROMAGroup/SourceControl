//! Red team of the import-order change (`Repo::import_git` judges each
//! branch against the branches accepted before it, HEAD's branch first).
//! Each test asserts the secure behaviour: a failing test is a CONFIRMED
//! finding. Needs `git` on PATH.

use sc::repo::{By, ImportOpts, Repo, RepoError};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Ada Example")
        .env("GIT_AUTHOR_EMAIL", "ada@studio.example")
        .env("GIT_COMMITTER_NAME", "Bo Example")
        .env("GIT_COMMITTER_EMAIL", "bo@studio.example")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", dir.join("no-such-config"))
        .output()
        .expect("git runs");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn put(root: &Path, p: &str, s: &[u8]) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}

fn commit(dir: &Path, msg: &str) {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", msg]);
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}

struct Env {
    d: tempfile::TempDir,
    src: PathBuf,
    repo: Repo,
}

fn env() -> Env {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("git-src");
    fs::create_dir_all(&src).unwrap();
    git(&src, &["init", "-q"]);
    let root = d.path().join("sc");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
    Env { d, src, repo }
}

fn import(e: &Env, o: &ImportOpts, by: &By) -> Result<sc::repo::ImportResult, RepoError> {
    e.repo.import_git(&e.src, o, by, None)
}

/// RI-1: `rel` is protected by this repository's rules; `main` is not. One
/// import moves `main` to an unreviewed commit whose own rules protect
/// `main`, and creates `rel` at that same commit. `rel` is judged against
/// the moved `main` (its tip's rules are the incoming data), so it counts
/// as "created from a commit already on a protected branch". Before the
/// change `rel` was judged against the old `main` and refused.
#[test]
fn ri_1_protected_branch_created_from_a_commit_an_earlier_imported_branch_just_brought() {
    let e = env();
    put(&e.src, ".sc-governance", b"branch rel\n");
    put(&e.src, "a", b"1\n");
    commit(&e.src, "one");
    import(&e, &ImportOpts::default(), &person("ann")).unwrap();
    put(&e.src, ".sc-governance", b"branch rel\nbranch main\n");
    put(&e.src, "a", b"unreviewed\n");
    commit(&e.src, "two, unreviewed");
    git(&e.src, &["branch", "rel"]);
    let r = import(&e, &ImportOpts::default(), &person("ann"));
    let b = e.repo.branches().unwrap();
    assert!(
        !b.contains_key("rel"),
        "protected rel was created from commits no protected branch here had ({r:?})"
    );
}

/// RI-2: the same through a freeze. `x` is frozen by the rules already
/// here. A new unprotected branch `a` and `x` both point at new commits.
/// `a` is accepted first, and `x` then counts as made "from a commit the
/// remote already has" (`known` is computed over the earlier imported
/// branch). Before the change `x` was refused.
#[test]
fn ri_2_frozen_branch_created_from_commits_an_earlier_imported_branch_brought() {
    let e = env();
    put(
        &e.src,
        ".sc-governance",
        b"freeze x 2000-01-01 2999-12-31\n",
    );
    put(&e.src, "f", b"1\n");
    commit(&e.src, "one");
    import(&e, &ImportOpts::default(), &person("ann")).unwrap();
    git(&e.src, &["checkout", "-q", "-b", "a"]);
    put(&e.src, "f", b"unreviewed\n");
    commit(&e.src, "two");
    git(&e.src, &["branch", "x"]);
    git(&e.src, &["checkout", "-q", "main"]);
    let r = import(&e, &ImportOpts::default(), &person("ann"));
    let b = e.repo.branches().unwrap();
    assert!(
        !b.contains_key("x"),
        "frozen x was created from new commits ({r:?})"
    );
}

/// RI-3: Git's HEAD is `dev`; `main` and `dev` are both imported into an
/// empty repository. docs/git-bridge.md: "A repository with no commits
/// takes Git's current branch and checks it out". The code only does so
/// when `main` (the empty repository's default HEAD) is not imported, so
/// `main` is the exempt first branch, not Git's HEAD branch.
#[test]
fn ri_3_empty_repository_takes_gits_current_branch_when_main_is_also_imported() {
    let e = env();
    put(&e.src, "f", b"1\n");
    commit(&e.src, "one");
    git(&e.src, &["checkout", "-q", "-b", "dev"]);
    put(&e.src, "f", b"2\n");
    commit(&e.src, "two");
    import(&e, &ImportOpts::default(), &person("ann")).unwrap();
    assert_eq!(e.repo.current_branch().unwrap(), "dev");
}

/// RI-4: laundering by import into an empty repository: `main` (from
/// unreviewed commits) is the first branch and sets the rules; `rel`,
/// created from it, is accepted. A push of `main` then `rel` into an empty
/// bare repository is accepted the same way, so an import does what a push
/// does. Asserts the equivalence.
#[test]
fn ri_4_import_and_push_agree_on_laundering_through_the_first_branch() {
    let e = env();
    put(&e.src, ".sc-governance", b"branch main\nbranch rel\n");
    put(&e.src, "a", b"unreviewed\n");
    commit(&e.src, "one");
    git(&e.src, &["branch", "rel"]);
    import(&e, &ImportOpts::default(), &person("ann")).unwrap();
    let imported = e.repo.branches().unwrap().contains_key("rel");
    let hub = e.d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    e.repo
        .push(&hub, "main", &person("ann"), None, None)
        .unwrap();
    let pushed = e.repo.push(&hub, "rel", &person("ann"), None, None).is_ok();
    assert_eq!(imported, pushed, "import and push must agree");
}

/// RI-5: re-importing the same history, and retrying after a refused
/// import, leave the repository the same and do not error.
#[test]
fn ri_5_reimport_is_stable_and_a_refused_import_moves_nothing() {
    let e = env();
    put(&e.src, ".sc-governance", b"branch main\nbranch rel\n");
    put(&e.src, "a", b"1\n");
    commit(&e.src, "one");
    git(&e.src, &["checkout", "-q", "-b", "rel"]);
    put(&e.src, "a", b"unreviewed\n");
    commit(&e.src, "straight onto rel");
    git(&e.src, &["checkout", "-q", "main"]);
    let first = import(&e, &ImportOpts::default(), &person("ann"));
    let after = e.repo.branches().unwrap();
    let second = import(&e, &ImportOpts::default(), &person("ann"));
    assert_eq!(first.is_ok(), second.is_ok(), "{first:?} vs {second:?}");
    assert_eq!(after, e.repo.branches().unwrap());
    assert!(!after.contains_key("rel"));
    // A subset that leaves the unreviewed branch out still imports.
    let o = ImportOpts {
        branches: vec!["main".into()],
        ..Default::default()
    };
    let r = import(&e, &o, &person("ann"));
    assert!(r.is_ok(), "{r:?}");
    let again = import(&e, &o, &person("ann"));
    assert!(again.is_ok(), "{again:?}");
}

/// RI-6: Git's HEAD is detached, and `--branch` selects a subset in the
/// order `rel`, `main`: the first listed branch is the exempt one. A
/// protected `main` made from commits that no protected branch holds must
/// still not hide a second protected branch. Asserts: not both end up
/// created when the second one starts from unreviewed commits.
#[test]
fn ri_6_detached_head_and_branch_subset_still_judge_the_second_branch() {
    let e = env();
    put(&e.src, ".sc-governance", b"branch main\nbranch rel\n");
    put(&e.src, "a", b"1\n");
    commit(&e.src, "one");
    git(&e.src, &["checkout", "-q", "-b", "rel"]);
    put(&e.src, "a", b"unreviewed\n");
    commit(&e.src, "onto rel");
    git(&e.src, &["checkout", "-q", "--detach", "main"]);
    let o = ImportOpts {
        branches: vec!["main".into(), "rel".into()],
        ..Default::default()
    };
    let r = import(&e, &o, &person("ann"));
    let b = e.repo.branches().unwrap();
    assert!(
        !(b.contains_key("main") && b.contains_key("rel")) || r.is_err(),
        "both protected branches were created ({r:?}, {b:?})"
    );
    // Whatever happened, the repository has a valid current branch.
    if !b.is_empty() {
        assert!(b.contains_key(&e.repo.current_branch().unwrap()));
    }
}

/// RI-7: an agent's import of a second branch into an empty repository
/// may not bring `.sc-governance` (the first branch no longer hides it).
#[test]
fn ri_7_an_agent_cannot_bring_rules_on_a_later_branch_of_an_empty_import() {
    let e = env();
    put(&e.src, "a", b"1\n");
    commit(&e.src, "one");
    git(&e.src, &["checkout", "-q", "-b", "other"]);
    put(&e.src, ".sc-governance", b"branch other\n");
    commit(&e.src, "rules");
    git(&e.src, &["checkout", "-q", "main"]);
    let agent = By {
        person: Some("P".into()),
        agent: Some("agent-1".into()),
        model: Some("m".into()),
    };
    let r = import(&e, &ImportOpts::default(), &agent);
    assert!(
        matches!(r, Err(RepoError::Governance(_))),
        "an agent imported .sc-governance: {r:?}"
    );
    assert!(!e.repo.branches().unwrap().contains_key("other"));
}

/// RI-8: file locks. A file locked by someone else is changed on a commit
/// shared by two new branches; the second branch is not let through by the
/// first.
#[test]
fn ri_8_a_locked_file_changed_on_shared_commits_is_refused() {
    let e = env();
    put(&e.src, "a", b"1\n");
    commit(&e.src, "one");
    import(&e, &ImportOpts::default(), &person("ann")).unwrap();
    e.repo
        .lock_files(&["a".to_string()], "mine", &person("bob"))
        .unwrap();
    git(&e.src, &["checkout", "-q", "-b", "m1"]);
    put(&e.src, "a", b"changed under bob's lock\n");
    commit(&e.src, "touch a");
    git(&e.src, &["branch", "m2"]);
    git(&e.src, &["checkout", "-q", "main"]);
    let r = import(&e, &ImportOpts::default(), &person("ann"));
    assert!(r.is_err(), "locked file changed by import: {r:?}");
    let b = e.repo.branches().unwrap();
    assert!(!b.contains_key("m1") && !b.contains_key("m2"));
}

/// Review of #32: a refused import moves nothing, HEAD included. Into an
/// empty repository whose Git side is on `dev`, an import that is refused
/// (here: protected `rel` from unreviewed commits) must not leave the
/// repository's current branch renamed to `dev`; the next `sc commit`
/// would otherwise start `dev`, not `main`.
#[test]
fn rv_a_refused_import_into_an_empty_repository_keeps_its_head() {
    let e = env();
    put(&e.src, ".sc-governance", b"branch rel\n");
    put(&e.src, "f", b"1\n");
    commit(&e.src, "one");
    git(&e.src, &["checkout", "-q", "-b", "rel"]);
    put(&e.src, "f", b"unreviewed\n");
    commit(&e.src, "straight onto a protected branch");
    git(&e.src, &["checkout", "-q", "-b", "dev", "main"]);
    let before = e.repo.current_branch().unwrap();
    let r = import(&e, &ImportOpts::default(), &person("ann"));
    assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
    assert!(e.repo.branches().unwrap().is_empty());
    let reopened = Repo::open(e.repo.root()).unwrap();
    assert_eq!(
        reopened.current_branch().unwrap(),
        before,
        "a refused import changed the current branch"
    );
}
