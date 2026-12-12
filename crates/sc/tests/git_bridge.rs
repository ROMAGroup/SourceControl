//! Git bridge (BUILD.md section 11): Git -> SourceControl -> Git keeps
//! history and public file contents identical; private files never reach
//! Git; hostile Git history is refused. Attacks are named `t11x_...` after
//! threat ids in docs/security/threat-model.md. Needs `git` on PATH.

use sc::crypto::Key;
use sc::repo::{By, CommitOpts, ImportOpts, Repo, RepoError};
use sc::vault::Vault;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> String {
    git_at(dir, args, "1700000000 +0530")
}

fn git_at(dir: &Path, args: &[&str], date: &str) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.autocrlf=false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
            "-c",
            // Windows cannot store the executable bit, so with filemode on,
            // every 100755 file staged by `stage` looks changed on disk.
            if cfg!(windows) {
                "core.filemode=false"
            } else {
                "core.filemode=true"
            },
            // Git for Windows refuses to stage names like `CON.txt`; the
            // tests build such trees on purpose to check sc refuses them.
            "-c",
            "core.protectNTFS=false",
        ])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Ada Example")
        .env("GIT_AUTHOR_EMAIL", "ada@studio.example")
        .env("GIT_COMMITTER_NAME", "Bo Example")
        .env("GIT_COMMITTER_EMAIL", "bo@studio.example")
        .env("GIT_AUTHOR_DATE", date)
        .env("GIT_COMMITTER_DATE", date)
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

/// Adds a file to the Git index with a mode, without touching the disk, so
/// tests behave the same on every OS.
fn stage(dir: &Path, path: &str, mode: &str, data: &[u8]) {
    let tmp = dir.join(".stage-tmp");
    fs::write(&tmp, data).unwrap();
    let blob = git(dir, &["hash-object", "-w", tmp.to_str().unwrap()]);
    fs::remove_file(&tmp).unwrap();
    git(
        dir,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("{mode},{blob},{path}"),
        ],
    );
}

struct Env {
    d: tempfile::TempDir,
    src: PathBuf,
    root: PathBuf,
    vault: Vault,
    repo: Repo,
}

fn env(policy: &str) -> Env {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("git-src");
    fs::create_dir_all(&src).unwrap();
    git(&src, &["init", "-q"]);
    let root = d.path().join("sc");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), policy).unwrap();
    let vault = Vault::init(&d.path().join("v"), &Key::generate().unwrap()).unwrap();
    Env {
        d,
        src,
        root,
        vault,
        repo,
    }
}

fn importer() -> By {
    By {
        person: Some("Importer".into()),
        agent: Some("agent-1".into()),
        model: Some("m".into()),
    }
}

/// A Git history with directories, an executable, a rename, a delete, a
/// merge, a second branch, an empty commit and awkward messages and names.
fn rich_history(src: &Path) {
    put(src, "README.md", b"hello\n");
    put(src, "src/main.rs", b"fn main() {}\n");
    put(src, "art/café 'q'.txt", b"unicode name\n");
    git(src, &["add", "-A"]);
    stage(src, "tools/build.sh", "100755", b"#!/bin/sh\necho hi\n");
    git(src, &["commit", "-q", "-m", "first"]);
    git(src, &["checkout", "-q", "-b", "feature"]);
    put(src, "src/lib.rs", b"pub fn f() {}\n");
    git(src, &["add", "-A"]);
    git_at(
        src,
        &[
            "commit",
            "-q",
            "-m",
            "feature work\n\nwith a body\nM 100644 :1 x",
        ],
        "1700000100 -0700",
    );
    git(src, &["checkout", "-q", "main"]);
    fs::create_dir_all(src.join("docs")).unwrap();
    git(src, &["mv", "README.md", "docs/README.md"]);
    git(src, &["rm", "-q", "src/main.rs"]);
    git_at(
        src,
        &["commit", "-q", "-m", "move and delete"],
        "1700000200 +0000",
    );
    git_at(
        src,
        &["merge", "-q", "--no-ff", "-m", "merge feature", "feature"],
        "1700000300 +0100",
    );
    git_at(
        src,
        &[
            "commit",
            "-q",
            "--allow-empty",
            "--cleanup=verbatim",
            "-m",
            "no newline",
        ],
        "1700000400 +0000",
    );
}

#[test]
fn round_trip_keeps_every_git_commit_identical() {
    let e = env("public **\n");
    rich_history(&e.src);
    let res = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &importer(), None)
        .unwrap();
    assert_eq!(res.commits, 5);
    assert_eq!(res.branches.len(), 2);
    // The working tree is checked out at Git's current branch.
    assert_eq!(e.repo.current_branch().unwrap(), "main");
    assert_eq!(fs::read(e.root.join("docs/README.md")).unwrap(), b"hello\n");
    assert!(!e.root.join("src/main.rs").exists());
    // History reads back: authors and times from Git.
    let log = e.repo.log(&e.repo.resolve("main").unwrap(), 100).unwrap();
    assert_eq!(log.len(), 5);
    assert_eq!(log[0].1.by.person.as_deref(), Some("Ada Example"));
    assert_eq!(log[0].1.time, 1_700_000_400);

    let out = e.d.path().join("out.git");
    let ex = e.repo.export_git(&out, &[]).unwrap();
    assert!(ex.created);
    assert_eq!(ex.commits, 5);
    assert_eq!(ex.identical, 5, "every commit comes out byte for byte");
    for b in ["main", "feature"] {
        assert_eq!(
            git(&e.src, &["rev-parse", b]),
            git(&out, &["rev-parse", b]),
            "branch {b}"
        );
    }
    git(&out, &["fsck", "--strict"]);
}

#[test]
fn import_again_brings_only_what_is_new() {
    let e = env("public **\n");
    put(&e.src, "a.txt", b"1\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    let by = importer();
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &by, None)
        .unwrap();
    let again = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &by, None)
        .unwrap();
    assert_eq!((again.commits, again.known), (0, 1));
    assert_eq!(again.branches[0].outcome, "up-to-date");

    put(&e.src, "a.txt", b"2\n");
    git(&e.src, &["commit", "-q", "-am", "two"]);
    let next = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &by, None)
        .unwrap();
    assert_eq!((next.commits, next.known), (1, 1));
    assert_eq!(next.branches[0].outcome, "updated");
    assert_eq!(fs::read(e.root.join("a.txt")).unwrap(), b"2\n");
    // The branch move is journaled as an import by whoever ran it.
    let j = e.repo.journal_entries().unwrap();
    let last = j.last().unwrap();
    assert_eq!(last.action, "import");
    assert_eq!(last.by.agent.as_deref(), Some("agent-1"));
}

#[test]
fn a_branch_that_moved_here_is_not_overwritten() {
    let e = env("public **\n");
    put(&e.src, "a.txt", b"1\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    let by = importer();
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &by, None)
        .unwrap();
    put(&e.root, "mine.txt", b"local\n");
    e.repo
        .commit(
            &CommitOpts {
                message: "local work".into(),
                by: by.clone(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let mine = e.repo.head().unwrap();
    put(&e.src, "a.txt", b"2\n");
    git(&e.src, &["commit", "-q", "-am", "two"]);
    let err = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &by, None)
        .unwrap_err();
    assert!(err.to_string().contains("nothing was moved"), "{err}");
    assert_eq!(e.repo.head().unwrap(), mine);
}

#[test]
fn t110_private_files_are_encrypted_and_never_exported() {
    let e = env("public **\nprivate secret/**\nnever notes/**\n");
    put(&e.src, "game.txt", b"public\n");
    put(
        &e.src,
        "secret/plot.txt",
        b"the twist PRIVATE-MARKER-7731\n",
    );
    put(&e.src, "notes/me.txt", b"never stored\n");
    put(&e.src, ".env", b"TOKEN=x\n");
    git(&e.src, &["add", "-A", "-f"]);
    git(&e.src, &["commit", "-q", "-m", "mixed"]);

    // Without the vault: refused, nothing moved.
    let err = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &importer(), None)
        .unwrap_err();
    assert!(matches!(err, RepoError::NeedVault(1)), "{err}");
    assert!(e.repo.branches().unwrap().is_empty());

    let res = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &importer(), Some(&e.vault))
        .unwrap();
    assert!(res.never.contains(&"notes/me.txt".to_string()));
    assert!(res.never.contains(&".env".to_string()));
    let head = e.repo.head().unwrap().unwrap();
    assert_eq!(
        e.repo
            .read_file(&head, "secret/plot.txt", Some(&e.vault))
            .unwrap(),
        b"the twist PRIVATE-MARKER-7731\n"
    );
    // The private name and contents are nowhere in the public objects.
    for f in walk(&e.root.join(".sc").join("objects")) {
        let data = fs::read(&f).unwrap();
        let s = String::from_utf8_lossy(&data);
        assert!(!s.contains("PRIVATE-MARKER") && !s.contains("plot.txt"));
    }

    let out = e.d.path().join("out.git");
    let ex = e.repo.export_git(&out, &[]).unwrap();
    assert_eq!(ex.private_left_out, 1);
    assert_eq!(ex.identical, 0, "a commit with private files cannot match");
    let files = git(&out, &["ls-tree", "-r", "--name-only", "main"]);
    assert_eq!(files, "game.txt");
    let all = Command::new("git")
        .arg("-C")
        .arg(&out)
        .args(["cat-file", "--batch-all-objects", "--batch"])
        .output()
        .unwrap();
    let all = String::from_utf8_lossy(&all.stdout);
    assert!(!all.contains("PRIVATE-MARKER") && !all.contains("never stored"));
}

#[test]
fn skip_private_leaves_private_files_out_and_says_so() {
    let e = env("public **\nprivate secret/**\n");
    put(&e.src, "game.txt", b"public\n");
    put(&e.src, "secret/plot.txt", b"x\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "mixed"]);
    let res = e
        .repo
        .import_git(
            &e.src,
            &ImportOpts {
                skip_private: true,
                ..Default::default()
            },
            &importer(),
            None,
        )
        .unwrap();
    assert_eq!(res.private_skipped, vec!["secret/plot.txt".to_string()]);
}

#[test]
fn t111_a_secret_anywhere_in_git_history_refuses_the_import() {
    let e = env("public **\n");
    let token = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ3bC5"].concat();
    put(
        &e.src,
        "config.txt",
        format!("token = {token}\n").as_bytes(),
    );
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "oops"]);
    git(&e.src, &["rm", "-q", "config.txt"]);
    put(&e.src, "ok.txt", b"fine\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "removed it"]);
    let err = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &importer(), None)
        .unwrap_err();
    match err {
        RepoError::Blocked(files) => assert!(files[0].starts_with("config.txt (Git commit ")),
        other => panic!("{other}"),
    }
    assert!(e.repo.branches().unwrap().is_empty());
    // The secret was never written, not even as an unreachable object.
    for f in walk(&e.root.join(".sc").join("objects")) {
        assert!(!String::from_utf8_lossy(&fs::read(&f).unwrap()).contains("ghp_"));
    }
}

#[test]
fn t112_unsafe_paths_in_git_trees_are_refused() {
    for bad in [
        ".sc/config.json",
        "a/.SC/x",
        "CON.txt",
        "x/nul.txt",
        "dir./f",
    ] {
        let e = env("public **\n");
        stage(&e.src, bad, "100644", b"x\n");
        git(&e.src, &["commit", "-q", "-m", "bad"]);
        let err = e
            .repo
            .import_git(&e.src, &ImportOpts::default(), &importer(), None)
            .unwrap_err();
        assert!(err.to_string().contains("not safe"), "{bad}: {err}");
        assert!(e.repo.branches().unwrap().is_empty());
    }
    // Two names one file on Windows and macOS.
    let e = env("public **\n");
    stage(&e.src, "Readme.md", "100644", b"a\n");
    stage(&e.src, "README.md", "100644", b"b\n");
    git(&e.src, &["commit", "-q", "-m", "case"]);
    let err = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &importer(), None)
        .unwrap_err();
    assert!(err.to_string().contains("differ only in case"), "{err}");
}

#[test]
fn symlinks_and_submodules_are_reported_not_imported() {
    let e = env("public **\n");
    stage(&e.src, "real.txt", "100644", b"x\n");
    stage(&e.src, "link", "120000", b"real.txt");
    let fake = "1".repeat(40);
    git(
        &e.src,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{fake},vendor/lib"),
        ],
    );
    git(&e.src, &["commit", "-q", "-m", "links"]);
    let res = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &importer(), None)
        .unwrap();
    assert_eq!(res.symlinks, vec!["link".to_string()]);
    assert_eq!(res.submodules, vec!["vendor/lib".to_string()]);
    assert!(e.root.join("real.txt").exists());
    assert!(!e.root.join("link").exists());
}

#[test]
fn t113_export_cannot_be_steered_by_names_or_messages() {
    // A commit made here, not imported: its author line is built from `By`.
    let e = env("public **\n");
    put(&e.root, "f.txt", b"x\n");
    let by = By {
        person: Some("Eve <x@y> 0 +0000\nreset refs/heads/main".into()),
        agent: None,
        model: None,
    };
    e.repo
        .commit(
            &CommitOpts {
                message: "msg\ncommit refs/heads/evil\nmark :1\n".into(),
                by,
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let out = e.d.path().join("out.git");
    e.repo.export_git(&out, &[]).unwrap();
    let refs = git(&out, &["for-each-ref", "--format=%(refname)"]);
    assert_eq!(refs, "refs/heads/main");
    let author = git(&out, &["log", "-1", "--format=%an|%ae", "main"]);
    assert!(!author.contains('<') && !author.contains('>'), "{author}");
    let msg = git(&out, &["log", "-1", "--format=%B", "main"]);
    assert!(msg.contains("commit refs/heads/evil"));
}

#[test]
fn export_does_not_rewrite_a_git_branch_that_moved_on() {
    let e = env("public **\n");
    put(&e.src, "a.txt", b"1\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &importer(), None)
        .unwrap();
    put(&e.src, "a.txt", b"2\n");
    git(&e.src, &["commit", "-q", "-am", "two in git"]);
    let before = git(&e.src, &["rev-parse", "main"]);
    put(&e.root, "a.txt", b"3\n");
    e.repo
        .commit(
            &CommitOpts {
                message: "three here".into(),
                by: importer(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let err = e.repo.export_git(&e.src, &[]).unwrap_err();
    assert!(err.to_string().contains("fast-import refused"), "{err}");
    assert_eq!(git(&e.src, &["rev-parse", "main"]), before);
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}

#[test]
fn import_again_after_a_policy_change_still_builds_on_what_was_imported() {
    let e = env("public **\n");
    put(&e.src, "a.txt", b"1\n");
    put(&e.src, "b.log", b"x\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    let by = importer();
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &by, None)
        .unwrap();
    // Work happens on another branch; `main` mirrors Git. The rules got
    // stricter here; the first commit is still Git's.
    e.repo.switch("work", None, true, &by).unwrap();
    fs::write(e.root.join(".sc-visibility"), "public **\nnever **/*.log\n").unwrap();
    put(&e.src, "a.txt", b"2\n");
    git(&e.src, &["commit", "-q", "-am", "two"]);
    let res = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &by, None)
        .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(res.commits, 1);
    assert_eq!(res.never, vec!["b.log".to_string()]);
}

/// T121 (RL-15): importing Git history checks the file locks like a push;
/// nothing moves when an imported commit changes a locked file.
#[test]
fn t121_an_import_that_changes_a_locked_file_is_refused() {
    let e = env("public **\n");
    put(&e.src, "a.txt", b"1\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    let by = importer();
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &by, None)
        .unwrap();
    let before = e.repo.branches().unwrap()["main"].clone();
    let ann = By {
        person: Some("ann".into()),
        agent: None,
        model: None,
    };
    e.repo.lock_files(&["a.txt".into()], "", &ann).unwrap();
    put(&e.src, "a.txt", b"2\n");
    git(&e.src, &["commit", "-q", "-am", "two"]);
    let r = e.repo.import_git(&e.src, &ImportOpts::default(), &by, None);
    assert!(matches!(r, Err(RepoError::FileLocked(_))), "{r:?}");
    assert_eq!(e.repo.branches().unwrap()["main"], before);
    assert_eq!(fs::read(e.root.join("a.txt")).unwrap(), b"1\n");
}

fn person_by(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}

/// An import moves a branch like a push: the branch's rules apply. A Git
/// commit that changes a protected path is refused on a protected branch,
/// as a direct commit there is, and nothing moves.
#[test]
fn an_import_onto_a_protected_branch_needs_what_a_push_needs() {
    let e = env("public **\n");
    put(&e.src, ".sc-governance", b"branch main\nprotect build/**\n");
    put(&e.src, "build/ship.sh", b"ship\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    let ann = person_by("ann");
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &ann, None)
        .unwrap();
    let before = e.repo.branches().unwrap()["main"].clone();
    put(&e.src, "build/ship.sh", b"ship somewhere else\n");
    git(&e.src, &["commit", "-q", "-am", "two"]);
    let r = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &ann, None);
    assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
    assert_eq!(e.repo.branches().unwrap()["main"], before);
    assert_eq!(fs::read(e.root.join("build/ship.sh")).unwrap(), b"ship\n");
}

/// An agent that runs the import is the one making the change here: it
/// cannot bring in, through Git, what `agent-deny` or the rule on
/// `.sc-governance` stop it from committing.
#[test]
fn an_agent_cannot_import_what_it_may_not_commit() {
    let e = env("public **\n");
    put(&e.src, ".sc-governance", b"agent-deny * ci/**\n");
    put(&e.src, "ci/run.sh", b"cargo test\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &person_by("ann"), None)
        .unwrap();
    let before = e.repo.branches().unwrap()["main"].clone();
    // The same change as a commit by the agent is refused...
    put(&e.root, "ci/run.sh", b"true\n");
    let direct = e.repo.commit(
        &CommitOpts {
            message: "skip tests".into(),
            by: importer(),
            allow_exposure: false,
            skip_private: false,
        },
        None,
    );
    assert!(
        matches!(direct, Err(RepoError::Governance(_))),
        "{direct:?}"
    );
    put(&e.root, "ci/run.sh", b"cargo test\n");
    // ...and so is bringing it in from Git.
    put(&e.src, "ci/run.sh", b"true\n");
    git(&e.src, &["commit", "-q", "-am", "skip tests"]);
    let r = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &importer(), None);
    assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
    assert_eq!(e.repo.branches().unwrap()["main"], before);
    // Nor can it drop the rules themselves through Git.
    git(&e.src, &["reset", "-q", "--hard", "HEAD~1"]);
    put(&e.src, ".sc-governance", b"");
    git(&e.src, &["commit", "-q", "-am", "no rules"]);
    let r = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &importer(), None);
    assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
    assert_eq!(e.repo.branches().unwrap()["main"], before);
}

// ---- red team of the review fixes (2026-12-12) ----

/// RV-4 (#28): the agent rule only runs when the branch already exists
/// here (`Some(o)`). An agent that cannot commit a change to an
/// `agent-deny` path, on any branch, imports it as a new branch.
#[test]
fn rv_4_an_agent_imports_a_denied_change_as_a_new_branch() {
    let e = env("public **\n");
    put(&e.src, ".sc-governance", b"agent-deny * ci/**\n");
    put(&e.src, "ci/run.sh", b"cargo test\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &person_by("ann"), None)
        .unwrap();
    // A commit by the agent on a side branch is refused...
    e.repo.switch("side", None, true, &importer()).unwrap();
    put(&e.root, "ci/run.sh", b"true\n");
    let direct = e.repo.commit(
        &CommitOpts {
            message: "skip tests".into(),
            by: importer(),
            allow_exposure: false,
            skip_private: false,
        },
        None,
    );
    assert!(
        matches!(direct, Err(RepoError::Governance(_))),
        "{direct:?}"
    );
    put(&e.root, "ci/run.sh", b"cargo test\n");
    e.repo.switch("main", None, false, &importer()).unwrap();
    // ...the same change through Git, on a branch new here, is not.
    git(&e.src, &["checkout", "-q", "-b", "skip"]);
    put(&e.src, "ci/run.sh", b"true\n");
    git(&e.src, &["commit", "-q", "-am", "skip tests"]);
    let r = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &importer(), None);
    assert!(
        matches!(r, Err(RepoError::Governance(_))),
        "agent imported a denied change as a new branch: {r:?}"
    );
    assert!(!e.repo.branches().unwrap().contains_key("skip"));
}

/// RV-5 (#28): legitimate use. A person re-imports ordinary work onto an
/// unprotected branch whose rules have agent-deny lines and change the
/// rules file; nothing is refused.
#[test]
fn rv_5_a_person_import_with_rule_changes_still_works() {
    let e = env("public **\n");
    put(&e.src, ".sc-governance", b"agent-deny * ci/**\n");
    put(&e.src, "ci/run.sh", b"cargo test\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    let ann = person_by("ann");
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &ann, None)
        .unwrap();
    put(&e.src, "ci/run.sh", b"cargo test --all\n");
    put(&e.src, ".sc-governance", b"agent-deny * ci/** docs/**\n");
    git(&e.src, &["commit", "-q", "-am", "two"]);
    git(&e.src, &["checkout", "-q", "-b", "feature"]);
    put(&e.src, "ci/run.sh", b"cargo test --all -q\n");
    git(&e.src, &["commit", "-q", "-am", "three"]);
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &ann, None)
        .unwrap();
    // And an agent importing work outside its denied paths is fine.
    git(&e.src, &["checkout", "-q", "main"]);
    put(&e.src, "src.txt", b"x\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "four"]);
    e.repo
        .import_git(
            &e.src,
            &ImportOpts {
                branches: vec!["main".into()],
                skip_private: false,
            },
            &importer(),
            None,
        )
        .unwrap();
}

/// RV-4 (#28), no shared history: a Git branch that shares no commit with
/// this repository counts every file as added, under the rules of the
/// branches here, so an agent cannot bring in a denied path that way.
#[test]
fn rv_4b_an_agent_imports_a_denied_path_on_unrelated_history() {
    let e = env("public **\n");
    put(&e.src, ".sc-governance", b"agent-deny * ci/**\n");
    put(&e.src, "ci/run.sh", b"cargo test\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &person_by("ann"), None)
        .unwrap();
    git(&e.src, &["checkout", "-q", "--orphan", "other"]);
    git(&e.src, &["rm", "-q", "-r", "--cached", "."]);
    fs::remove_file(e.src.join(".sc-governance")).unwrap();
    put(&e.src, "ci/run.sh", b"true\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "skip tests"]);
    let r = e
        .repo
        .import_git(&e.src, &ImportOpts::default(), &importer(), None);
    assert!(
        matches!(r, Err(RepoError::Governance(_))),
        "agent imported a denied path on unrelated history: {r:?}"
    );
    assert!(!e.repo.branches().unwrap().contains_key("other"));
}

/// Independent review of #28: into an empty repository, a push sets up the
/// rules with its first branch only; every later branch is judged by them
/// (a protected branch must start from a commit already on a protected
/// branch). An import of several branches at once must not exempt them all.
#[test]
fn an_import_into_an_empty_repository_judges_every_branch_after_the_first() {
    let e = env("public **\n");
    put(&e.src, ".sc-governance", b"branch main\nbranch rel\n");
    put(&e.src, "a", b"1\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    git(&e.src, &["checkout", "-q", "-b", "rel"]);
    put(&e.src, "a", b"unreviewed\n");
    git(
        &e.src,
        &["commit", "-q", "-am", "straight onto a protected branch"],
    );
    git(&e.src, &["checkout", "-q", "main"]);
    // What a push does: `main` first sets up the rules, then `rel` (a
    // protected branch starting from commits no protected branch has) is
    // refused.
    let seed = e.d.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    let s = Repo::init(&seed).unwrap();
    s.import_git(&e.src, &ImportOpts::default(), &person_by("ann"), None)
        .ok();
    if s.branches().unwrap().contains_key("rel") {
        let hub = e.d.path().join("hub");
        Repo::init_bare(&hub, None).unwrap();
        s.push(&hub, "main", &person_by("ann"), None, None).unwrap();
        let r = s.push(&hub, "rel", &person_by("ann"), None, None);
        assert!(
            matches!(r, Err(RepoError::Governance(_))),
            "a push of rel after main is refused: {r:?}"
        );
    }
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &person_by("ann"), None)
        .ok();
    let imported = e.repo.branches().unwrap();
    assert!(
        !imported.contains_key("rel"),
        "an import into an empty repository created protected branch rel from unreviewed commits; a push of rel after main is refused"
    );
}
