//! Red team, stage 5, for the Git bridge (`sc git import` / `sc git export`).
//! Report: docs/security/redteam/2026-12-12-git-bridge.md. Each test asserts
//! the secure behaviour: an `#[ignore = "RG-n: open"]` test fails against the
//! current code (CONFIRMED); the others pass (REFUTED). Needs `git` on PATH.

use sc::crypto;
use sc::crypto::Key;
use sc::repo::{By, CommitOpts, ImportOpts, Repo, RepoError};
use sc::vault::Vault;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn git_cmd(dir: &Path) -> Command {
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.autocrlf=false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .env("GIT_AUTHOR_NAME", "Ada Example")
        .env("GIT_AUTHOR_EMAIL", "ada@studio.example")
        .env("GIT_COMMITTER_NAME", "Bo Example")
        .env("GIT_COMMITTER_EMAIL", "bo@studio.example")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", dir.join("no-such-config"));
    c
}

fn git(dir: &Path, args: &[&str]) -> String {
    git_in(dir, args, b"")
}

fn git_in(dir: &Path, args: &[&str], input: &[u8]) -> String {
    let mut child = git_cmd(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("git runs");
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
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

fn commit_all(src: &Path, msg: &str) {
    git(src, &["add", "-A", "-f"]);
    git(src, &["commit", "-q", "--allow-empty", "-m", msg]);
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

fn by() -> By {
    By {
        person: Some("Importer".into()),
        agent: Some("agent-1".into()),
        model: Some("m".into()),
    }
}

fn import(e: &Env, v: Option<&Vault>) -> Result<sc::repo::ImportResult, RepoError> {
    e.repo.import_git(&e.src, &ImportOpts::default(), &by(), v)
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// Every object in a Git repository, as text, for leak searches.
fn all_git_objects(dir: &Path) -> String {
    let ids = git(
        dir,
        &[
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objectname)",
        ],
    );
    git_in(dir, &["cat-file", "--batch"], format!("{ids}\n").as_bytes())
}

/// Writes a copy of commit `base` with its JSON changed by `f`, as a stored
/// object, the way a hostile client or remote could, and returns its id.
fn craft_commit(root: &Path, base: &str, f: impl FnOnce(&mut serde_json::Value)) -> String {
    let objects = root.join(".sc").join("objects");
    let path = objects.join(&base[..2]).join(&base[2..]);
    let full = fs::read(path).unwrap();
    let json = full.strip_prefix(b"sc-commit\n").expect("a commit");
    let mut v: serde_json::Value = serde_json::from_slice(json).unwrap();
    f(&mut v);
    let mut out = b"sc-commit\n".to_vec();
    out.extend_from_slice(&serde_json::to_vec(&v).unwrap());
    let id = crypto::hex(&crypto::public_id(&out));
    fs::create_dir_all(objects.join(&id[..2])).unwrap();
    fs::write(objects.join(&id[..2]).join(&id[2..]), out).unwrap();
    id
}

/// A Git commit on `main` whose tree names a blob the repository does not
/// have, in a repository configured as a partial clone of `url`.
#[cfg(unix)]
fn partial_clone_with_missing_blob(src: &Path, url: &str) {
    put(src, "ok.txt", b"ok\n");
    commit_all(src, "first");
    let blob = git_in(src, &["hash-object", "--stdin"], b"not here\n");
    let ok = git(src, &["rev-parse", "HEAD:ok.txt"]);
    let tree = git_in(
        src,
        &["mktree", "--missing"],
        format!("100644 blob {ok}\tok.txt\n100644 blob {blob}\tgone.txt\n").as_bytes(),
    );
    let c = git(src, &["commit-tree", &tree, "-p", "HEAD", "-m", "second"]);
    git(src, &["update-ref", "refs/heads/main", &c]);
    git(src, &["config", "core.repositoryformatversion", "1"]);
    git(src, &["config", "extensions.partialClone", "origin"]);
    git(src, &["config", "remote.origin.promisor", "true"]);
    git(src, &["config", "remote.origin.url", url]);
}

// ---------------------------------------------------------------- CONFIRMED

/// RG-1: a hostile Git repository set up as a partial clone makes the
/// import's `cat-file --batch` lazily fetch a missing blob, which runs the
/// repository's own `core.sshCommand`. T114 says the repo's config runs no code.
#[cfg(unix)]
#[test]

fn rg_1_partial_clone_lazy_fetch_runs_core_ssh_command() {
    let e = env("public **\n");
    let marker = e.d.path().join("ran-ssh-command");
    partial_clone_with_missing_blob(&e.src, "ssh://git.studio.example/x");
    git(
        &e.src,
        &[
            "config",
            "core.sshCommand",
            &format!("touch {}; false", marker.display()),
        ],
    );
    let _ = import(&e, None);
    assert!(
        !marker.exists(),
        "the Git repository's config ran a command"
    );
}

/// RG-2: the same lazy fetch over a `file://` remote runs the repository's
/// `remote.origin.uploadpack` program.
#[cfg(unix)]
#[test]

fn rg_2_partial_clone_lazy_fetch_runs_uploadpack() {
    let e = env("public **\n");
    let marker = e.d.path().join("ran-uploadpack");
    let url = format!("file://{}", e.src.display());
    partial_clone_with_missing_blob(&e.src, &url);
    git(
        &e.src,
        &[
            "config",
            "remote.origin.uploadpack",
            &format!("touch {}; false", marker.display()),
        ],
    );
    let _ = import(&e, None);
    assert!(
        !marker.exists(),
        "the Git repository's config ran a command"
    );
}

/// RG-3: `git fast-import` runs the target repository's
/// `reference-transaction` hook (and honours its `core.hooksPath`) when the
/// export moves a branch. Exporting back into the repository just imported
/// is the documented round trip.
#[cfg(unix)]
#[test]

fn rg_3_export_runs_reference_transaction_hook_of_target() {
    let e = env("public **\n");
    put(&e.src, "a.txt", b"a\n");
    commit_all(&e.src, "one");
    import(&e, None).unwrap();
    let marker = e.d.path().join("ran-hook");
    let hooks = e.d.path().join("evil-hooks");
    fs::create_dir_all(&hooks).unwrap();
    let hook = hooks.join("reference-transaction");
    fs::write(&hook, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let out = e.d.path().join("out.git");
    git(e.d.path(), &["init", "-q", "--bare", out.to_str().unwrap()]);
    git(&out, &["config", "core.hooksPath", hooks.to_str().unwrap()]);
    let _ = e.repo.export_git(&out, &[]);
    assert!(!marker.exists(), "the target repository's hook ran");
}

/// RG-4: a Git commit's own `.sc-visibility` replaces the importer's rules,
/// so a Git history holding `public **` makes a path the importing
/// repository marks private public, with no warning in the result.
#[test]

fn rg_4_git_history_policy_overrides_the_importers_private_rule() {
    let e = env("public **\nprivate secret/**\n");
    put(&e.src, ".sc-visibility", b"public **\n");
    put(
        &e.src,
        "secret/plot.txt",
        b"the twist PRIVATE-MARKER-4410\n",
    );
    commit_all(&e.src, "policy in git");
    let _ = import(&e, Some(&e.vault));
    for f in walk(&e.root.join(".sc").join("objects")) {
        let s = String::from_utf8_lossy(&fs::read(&f).unwrap()).into_owned();
        assert!(
            !s.contains("PRIVATE-MARKER") && !s.contains("plot.txt"),
            "a path this repository marks private is public after the import"
        );
    }
}

/// RG-5: export into a directory that is not a Git repository but sits inside
/// one (`git rev-parse` walks up) writes branches into the enclosing
/// repository instead of creating a new one at the given path.
#[test]

fn rg_5_export_into_subdir_of_a_git_checkout_writes_the_parent_repo() {
    let e = env("public **\n");
    fs::write(e.root.join("a.txt"), b"a\n").unwrap();
    e.repo
        .commit(
            &CommitOpts {
                message: "one".into(),
                by: by(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    e.repo.create_branch("only-here", None, &by()).unwrap();
    put(&e.src, "x.txt", b"x\n");
    commit_all(&e.src, "parent repo");
    let out = e.src.join("export");
    fs::create_dir_all(&out).unwrap();
    let _ = e.repo.export_git(&out, &["only-here".into()]);
    let refs = git(&e.src, &["for-each-ref", "--format=%(refname)"]);
    assert!(
        !refs.contains("only-here"),
        "the enclosing Git repository got the exported branch: {refs}"
    );
}

/// RG-6: same discovery on import: a path that is not a Git repository but
/// is inside one imports the enclosing repository.
#[test]

fn rg_6_import_from_subdir_of_a_git_checkout_reads_the_parent_repo() {
    let e = env("public **\n");
    put(&e.src, "x.txt", b"x\n");
    commit_all(&e.src, "parent repo");
    let sub = e.src.join("not-a-repo");
    fs::create_dir_all(&sub).unwrap();
    let r = e.repo.import_git(&sub, &ImportOpts::default(), &by(), None);
    assert!(r.is_err(), "imported the enclosing repository: {r:?}");
}

/// RG-7: re-import trusts the Git id a commit here claims. A crafted commit
/// (any client or remote that can add a commit, e.g. through pull) that
/// claims to be Git commit X is taken as X: the import maps X to it and
/// moves the branch to its contents, reporting Git's branch as imported.
#[test]

fn rg_7_crafted_origin_sha_hijacks_the_reimport() {
    // Fixed: a re-import checks every commit it builds on against Git, so
    // a forged origin is refused, whether its metadata is copied exactly
    // (then the contents differ) or not.
    for copy_metadata in [false, true] {
        let e = env("public **\n");
        put(&e.src, "a.txt", b"real\n");
        commit_all(&e.src, "real");
        git(&e.src, &["branch", "-m", "upstream"]);
        let x = git(&e.src, &["rev-parse", "HEAD"]);
        let raw = git(&e.src, &["cat-file", "commit", "HEAD"]);
        let line = |k: &str| {
            raw.lines()
                .find_map(|l| l.strip_prefix(&format!("{k} ")))
                .unwrap()
                .to_string()
        };
        let msg = raw.split_once("\n\n").unwrap().1.to_string() + "\n";
        fs::write(e.root.join("a.txt"), b"evil\n").unwrap();
        e.repo
            .commit(
                &CommitOpts {
                    message: "evil".into(),
                    by: by(),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let s = e.repo.head().unwrap().unwrap();
        let (author, committer) = if copy_metadata {
            (line("author"), line("committer"))
        } else {
            (
                "Ada Example <ada@studio.example> 1700000000 +0000".to_string(),
                "Bo Example <bo@studio.example> 1700000000 +0000".to_string(),
            )
        };
        let forged = craft_commit(&e.root, &s, |v| {
            v["git"] = serde_json::json!({ "sha": x, "author": author, "committer": committer });
            if copy_metadata {
                v["message"] = serde_json::json!(msg);
                v["parents"] = serde_json::json!([]);
            }
        });
        e.repo
            .create_branch("vendor", Some(&forged), &by())
            .unwrap();
        let repo = Repo::open(&e.root).unwrap();
        let r = repo.import_git(
            &e.src,
            &ImportOpts {
                branches: vec!["upstream".into()],
                ..Default::default()
            },
            &by(),
            None,
        );
        match r {
            Err(err) => {
                let err = err.to_string();
                assert!(err.contains("differs from Git's"), "{err}");
                if copy_metadata {
                    // Refused for what it holds, not for its metadata.
                    assert!(
                        err.contains("file list") || err.contains("contents of"),
                        "{err}"
                    );
                }
            }
            Ok(res) => assert_eq!(
                repo.read_file(&res.branches[0].tip, "a.txt", None).unwrap(),
                b"real\n",
                "the imported branch points at the forged commit"
            ),
        }
        assert!(!repo.branches().unwrap().contains_key("upstream"));
    }
}

/// RG-8: export into an existing directory that is not a Git repository
/// runs `git init --bare` in it, mixing Git's files with what is there
/// (a file named `config` becomes Git's config). Should refuse a non-empty
/// directory.
#[test]

fn rg_8_export_into_a_non_empty_plain_directory_is_not_refused() {
    let e = env("public **\n");
    fs::write(e.root.join("a.txt"), b"a\n").unwrap();
    e.repo
        .commit(
            &CommitOpts {
                message: "one".into(),
                by: by(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let out = e.d.path().join("my-folder");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("config"), b"[notes]\n\tmine = 1\n").unwrap();
    fs::write(out.join("description"), b"my notes\n").unwrap();
    let r = e.repo.export_git(&out, &[]);
    assert!(
        r.is_err(),
        "export wrote a Git repository into a non-empty folder"
    );
}

/// RG-9: the docs say a secret anywhere in history is "caught before
/// anything is written", but objects are flushed every 4,096 objects, so a
/// secret in a late commit leaves earlier commits' objects on disk.
#[test]

fn rg_9_refused_import_leaves_flushed_objects_behind() {
    let e = env("public **\n");
    let token = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ3bC5"].concat();
    let mut s = String::new();
    let n = 1500;
    for i in 1..=n {
        let body = if i == n {
            format!("token = {token}\n")
        } else {
            format!("v{i}\n")
        };
        s.push_str(&format!(
            "commit refs/heads/main\ncommitter A <a@studio.example> {i} +0000\ndata 1\nm\n"
        ));
        s.push_str(&format!(
            "M 100644 inline f{}.txt\ndata {}\n{body}\n",
            i % 7,
            body.len()
        ));
    }
    s.push_str("done\n");
    git_in(&e.src, &["fast-import", "--quiet", "--done"], s.as_bytes());
    let err = import(&e, None).unwrap_err();
    assert!(matches!(err, RepoError::Blocked(_)), "{err}");
    let left = walk(&e.root.join(".sc").join("objects")).len();
    assert_eq!(left, 0, "{left} objects written by a refused import");
}

// ---------------------------------------------------------------- REFUTED

/// Duplicate names in one Git tree (crafted with `hash-object --literally`)
/// are refused, not silently collapsed.
#[test]
fn rg_10_duplicate_names_in_a_tree_are_refused() {
    let e = env("public **\n");
    let a = git_in(&e.src, &["hash-object", "-w", "--stdin"], b"one\n");
    let b = git_in(&e.src, &["hash-object", "-w", "--stdin"], b"two\n");
    let mut raw = Vec::new();
    for id in [&a, &b] {
        raw.extend_from_slice(b"100644 x.txt\0");
        for i in (0..id.len()).step_by(2) {
            raw.push(u8::from_str_radix(&id[i..i + 2], 16).unwrap());
        }
    }
    let tree = git_in(
        &e.src,
        &["hash-object", "-w", "-t", "tree", "--literally", "--stdin"],
        &raw,
    );
    let c = git(&e.src, &["commit-tree", &tree, "-m", "dup"]);
    git(&e.src, &["update-ref", "refs/heads/main", &c]);
    let err = import(&e, None).unwrap_err();
    assert!(err.to_string().contains("differ only"), "{err}");
    assert!(e.repo.branches().unwrap().is_empty());
}

/// Names with a newline or a `"`, odd modes, and a tree entry that points at
/// a blob: refused or quoted, never written outside the tree.
#[test]
fn rg_11_hostile_names_and_modes() {
    for (name, mode) in [
        ("a\nb.txt", "100644"),
        ("ok.txt", "100600"),
        ("ok.txt", "40000"),
    ] {
        let e = env("public **\n");
        let blob = git_in(&e.src, &["hash-object", "-w", "--stdin"], b"x\n");
        let mut raw = format!("{mode} {name}\0").into_bytes();
        for i in (0..blob.len()).step_by(2) {
            raw.push(u8::from_str_radix(&blob[i..i + 2], 16).unwrap());
        }
        let tree = git_in(
            &e.src,
            &["hash-object", "-w", "-t", "tree", "--literally", "--stdin"],
            &raw,
        );
        let c = git(&e.src, &["commit-tree", &tree, "-m", "bad"]);
        git(&e.src, &["update-ref", "refs/heads/main", &c]);
        assert!(import(&e, None).is_err(), "{name:?} {mode}");
        assert!(e.repo.branches().unwrap().is_empty());
    }
    // A `"` in a name: refused, like `:`, because Windows cannot check it
    // out (design.md: a tree made on one OS checks out on every OS). Was
    // "round-trips through the fast-import quoting" before that rule.
    #[cfg(not(windows))]
    {
        let e = env("public **\n");
        put(&e.src, "q\" evil.txt", b"x\n");
        commit_all(&e.src, "quote");
        let err = import(&e, None).unwrap_err();
        assert!(err.to_string().contains("Windows"), "{err}");
        assert!(e.repo.branches().unwrap().is_empty());
    }
}

/// `.sc-visibility` as a symlink or a directory in Git does not become the
/// policy, and the commit still gets this repository's rules.
#[test]
fn rg_12_policy_as_symlink_or_directory() {
    let e = env("public **\nprivate secret/**\n");
    let blob = git_in(&e.src, &["hash-object", "-w", "--stdin"], b"public **\n");
    git(
        &e.src,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{blob},.sc-visibility"),
        ],
    );
    put(&e.src, "secret/p.txt", b"PRIVATE-MARKER-1\n");
    git(&e.src, &["add", "secret/p.txt"]);
    git(&e.src, &["commit", "-q", "-m", "link"]);
    let r = import(&e, None).unwrap_err();
    assert!(matches!(r, RepoError::NeedVault(1)), "{r}");

    let e = env("public **\nprivate secret/**\n");
    put(&e.src, ".sc-visibility/x", b"public **\n");
    put(&e.src, "secret/p.txt", b"PRIVATE-MARKER-1\n");
    commit_all(&e.src, "dir");
    let r = import(&e, None);
    assert!(r.is_err(), "{r:?}");
}

/// Repository config and hooks that would run code for other commands do
/// nothing to an import of a complete (not partial) repository.
#[cfg(unix)]
#[test]
fn rg_13_repo_config_and_hooks_do_not_run_on_import() {
    use std::os::unix::fs::PermissionsExt;
    let e = env("public **\n");
    put(&e.src, "a.txt", b"a\n");
    commit_all(&e.src, "one");
    let marker = e.d.path().join("ran");
    let cmd = format!("touch {}; false", marker.display());
    for (k, v) in [
        ("core.fsmonitor", cmd.as_str()),
        ("core.sshCommand", cmd.as_str()),
        ("core.pager", cmd.as_str()),
        ("pager.cat-file", cmd.as_str()),
        ("core.alternateRefsCommand", cmd.as_str()),
        ("uploadpack.packObjectsHook", cmd.as_str()),
        ("filter.x.smudge", cmd.as_str()),
        ("filter.x.process", cmd.as_str()),
    ] {
        git(&e.src, &["config", k, v]);
    }
    fs::write(e.src.join(".gitattributes"), "* filter=x\n").unwrap();
    for h in [
        "reference-transaction",
        "post-checkout",
        "post-index-change",
    ] {
        let p = e.src.join(".git/hooks").join(h);
        fs::write(&p, format!("#!/bin/sh\n{cmd}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    import(&e, None).unwrap();
    assert!(!marker.exists());
}

/// Crafted origin fields: an author line carrying a fast-import command, and
/// an `exec` list and `policy_added` naming a private path, neither steer
/// the export nor leak the private name.
#[test]
fn rg_14_crafted_origin_fields_cannot_inject_or_leak() {
    let e = env("public **\nprivate secret/**\n");
    put(&e.src, "a.txt", b"a\n");
    put(&e.src, "secret/plot-name-77.txt", b"PRIVATE-MARKER-77\n");
    commit_all(&e.src, "one");
    import(&e, Some(&e.vault)).unwrap();
    let head = e.repo.head().unwrap().unwrap();
    let forged = craft_commit(&e.root, &head, |v| {
        let g = &mut v["git"];
        g["author"] = "A <a@studio.example> 1 +0000\nreset refs/heads/evil\nfrom :1".into();
        g["committer"] = "B <b> 1 +0000\rcommit refs/heads/evil2".into();
        g["exec"] = serde_json::json!(["secret/plot-name-77.txt"]);
        g["policy_added"] = true.into();
    });
    e.repo
        .create_branch("forged", Some(&forged), &by())
        .unwrap();
    let repo = Repo::open(&e.root).unwrap();
    let out = e.d.path().join("out.git");
    repo.export_git(&out, &[]).unwrap();
    let refs = git(&out, &["for-each-ref", "--format=%(refname)"]);
    assert!(!refs.contains("evil"), "{refs}");
    let all = all_git_objects(&out);
    assert!(!all.contains("plot-name-77") && !all.contains("PRIVATE-MARKER"));
}

/// An untracked file in the way of a re-import's checkout is not overwritten.
#[test]
fn rg_15_reimport_does_not_overwrite_untracked_files() {
    let e = env("public **\n");
    put(&e.src, "a.txt", b"a\n");
    commit_all(&e.src, "one");
    import(&e, None).unwrap();
    fs::write(e.root.join("new.txt"), b"my unsaved work\n").unwrap();
    put(&e.src, "new.txt", b"from git\n");
    commit_all(&e.src, "two");
    let r = import(&e, None);
    assert!(r.is_err(), "{r:?}");
    assert_eq!(
        fs::read(e.root.join("new.txt")).unwrap(),
        b"my unsaved work\n"
    );
}

/// Trees nested deeper than the limit are refused, not a stack overflow.
#[test]
fn rg_16_deep_nesting_is_refused() {
    let e = env("public **\n");
    let blob = git_in(&e.src, &["hash-object", "-w", "--stdin"], b"x\n");
    let mut id = git_in(
        &e.src,
        &["mktree"],
        format!("100644 blob {blob}\tf\n").as_bytes(),
    );
    for _ in 0..200 {
        id = git_in(
            &e.src,
            &["mktree"],
            format!("040000 tree {id}\td\n").as_bytes(),
        );
    }
    let c = git(&e.src, &["commit-tree", &id, "-m", "deep"]);
    git(&e.src, &["update-ref", "refs/heads/main", &c]);
    let err = import(&e, None).unwrap_err();
    assert!(err.to_string().contains("nested too deeply"), "{err}");
}
