//! Guards of history, commits and branches (T24, T41 to T43, T45, T62) that
//! no other test noticed when they were taken out. Hostile data is written
//! into the object store by hand, as a client that skips its own checks
//! would send it.

use sc::crypto::{self, Key};
use sc::repo::{By, CommitOpts, Repo, RepoError, check_branch_name};
use sc::vault::Vault;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

struct Env {
    _d: tempfile::TempDir,
    root: PathBuf,
    vault: Vault,
    repo: Repo,
}

fn env(policy: &str) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let vault = Vault::init(&d.path().join("v"), &Key::generate().unwrap()).unwrap();
    let repo = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), policy).unwrap();
    Env {
        _d: d,
        root,
        vault,
        repo,
    }
}

fn put(root: &Path, p: &str, s: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}

fn commit(e: &Env, msg: &str) -> Result<String, RepoError> {
    let opts = CommitOpts {
        message: msg.into(),
        by: person("p"),
        ..Default::default()
    };
    e.repo.commit(&opts, Some(&e.vault)).map(|r| r.id)
}

/// Writes an object as it is, under its true id.
fn object(root: &Path, kind: &str, data: &[u8]) -> String {
    let mut full = format!("sc-{kind}\n").into_bytes();
    full.extend_from_slice(data);
    let id = crypto::hex(&crypto::public_id(&full));
    let dir = root.join(".sc/objects").join(&id[..2]);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(&id[2..]), full).unwrap();
    id
}

fn tree(root: &Path, files: Value, dirs: Value) -> String {
    let t = json!({ "files": files, "dirs": dirs });
    object(root, "tree", t.to_string().as_bytes())
}

/// A commit of `tree` with `extra` fields added or replaced.
fn commit_of(root: &Path, tree: &str, extra: Value) -> String {
    let mut c = json!({
        "format": 3, "parents": [], "tree": tree, "message": "m", "by": {}, "time": 9,
    });
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    object(root, "commit", c.to_string().as_bytes())
}

fn corrupt<T>(r: Result<T, RepoError>) -> bool {
    matches!(r, Err(RepoError::Corrupt(_)))
}

/// T41, T42: a commit or tree that names something other than an object is
/// damaged, wherever its name would lead.
#[test]
fn t41_what_is_not_an_object_id_is_refused() {
    let e = env("public **\n");
    let blob = object(&e.root, "blob", b"data");
    let good = tree(&e.root, json!({ "a": blob }), json!({}));
    let read = |id: &str| e.repo.snapshot(id, None).map(|s| s.len());
    assert_eq!(read(&commit_of(&e.root, &good, json!({}))).unwrap(), 1);
    let up = format!("../../{}", &blob[6..]);
    assert_eq!(up.len(), blob.len());
    for bad in [up, blob.to_uppercase(), "abc".into(), String::new()] {
        let c = commit_of(&e.root, &good, json!({ "parents": [bad] }));
        assert!(corrupt(e.repo.read_commit(&c)), "parent {bad:?}");
        let c = commit_of(&e.root, &bad, json!({}));
        assert!(corrupt(e.repo.read_commit(&c)), "tree {bad:?}");
        let c = commit_of(&e.root, &good, json!({ "private": bad }));
        assert!(corrupt(e.repo.read_commit(&c)), "private {bad:?}");
        let t = tree(&e.root, json!({ "a": bad }), json!({}));
        assert!(corrupt(read(&commit_of(&e.root, &t, json!({})))));
    }
}

/// T42: trees no checkout could hold are refused when they are read, so
/// every command that uses them is safe.
#[test]
fn t42_a_tree_that_hides_its_paths_is_refused_when_read() {
    let e = env("public **\n");
    let r = &e.root;
    let blob = object(r, "blob", b"data");
    let read = |t: &str| e.repo.snapshot(&commit_of(r, t, json!({})), None);
    let sub = tree(r, json!({ "y": blob }), json!({}));
    assert!(read(&tree(r, json!({}), json!({ "x": sub }))).is_ok());
    // A `/` inside a name: the path is not where the tree says it is.
    let slash = tree(r, json!({ "a/y": blob }), json!({}));
    assert!(corrupt(read(&tree(r, json!({}), json!({ "x": slash })))));
    let beside = tree(r, json!({ "a/y": blob }), json!({ "x": sub }));
    assert!(corrupt(read(&beside)));
    // One file on Windows and macOS, and a file that is also a folder.
    let twice = tree(r, json!({ "Readme": blob, "README": blob }), json!({}));
    assert!(corrupt(read(&twice)));
    let both = tree(r, json!({ "x": blob }), json!({ "x": sub }));
    assert!(corrupt(read(&both)));
    // Nested without end.
    let mut deep = sub;
    for _ in 0..200 {
        deep = tree(r, json!({}), json!({ "d": deep }));
    }
    assert!(corrupt(read(&deep)));
    // Longer than any path a system takes.
    let long = tree(r, json!({ "a".repeat(5000): blob }), json!({}));
    assert!(corrupt(read(&long)));
}

/// T42: the list of private files comes from the vault, which other key
/// holders write too. Its names and hashes pass the same checks.
#[test]
fn t42_a_private_list_with_bad_names_or_hashes_is_refused() {
    let e = env("public **\n");
    let t = tree(&e.root, json!({}), json!({}));
    let hash = "ab".repeat(32);
    let mut n = 0;
    let mut read = |files: Value| {
        n += 1;
        let token = format!("{n:032x}");
        let name = format!("sc-repo/{}/snap/{token}", e.repo.id());
        let list = json!({ "files": files }).to_string();
        e.vault.put(&name, list.as_bytes()).unwrap();
        let c = commit_of(&e.root, &t, json!({ "private": token }));
        e.repo.snapshot(&c, Some(&e.vault)).map(|s| s.len())
    };
    assert_eq!(read(json!({ "plan.md": hash })).unwrap(), 1);
    for bad in ["../plan.md", "/etc/plan.md", ".git/config", "a\\b"] {
        assert!(corrupt(read(json!({ bad: hash }))), "{bad}");
    }
    assert!(corrupt(read(json!({ "plan.md": "../../x" }))));
}

/// T41: private contents swapped inside the vault by another key holder are
/// caught, as public ones are.
#[test]
fn t41_a_private_file_that_is_not_its_hash_is_refused() {
    let e = env("public **\nprivate plans/**\n");
    put(&e.root, "plans/a.md", "the plan\n");
    let c = commit(&e, "1").unwrap();
    let blob = format!("sc-repo/{}/blob/", e.repo.id());
    let all = e.vault.list().unwrap();
    let name = &all.iter().find(|x| x.name.starts_with(&blob)).unwrap().name;
    let read = || e.repo.read_file(&c, "plans/a.md", Some(&e.vault));
    assert_eq!(read().unwrap(), b"the plan\n");
    e.vault.put(name, &b"not the plan\n"[..]).unwrap();
    assert!(corrupt(read()));
}

/// T24, T45: a private file that is edited in the same commit as the rule
/// that makes it public no longer matches its old contents. The change of
/// rule alone must ask a person.
#[test]
fn t45_an_edited_private_file_made_public_by_a_rule_is_refused() {
    let e = env("public **\nprivate plans/**\n");
    put(&e.root, "plans/a.md", "the plan\n");
    commit(&e, "1").unwrap();
    put(&e.root, ".sc-visibility", "public **\n");
    put(&e.root, "plans/a.md", "the plan, edited\n");
    // A new file under the old private rule is one too.
    put(&e.root, "plans/b.md", "another plan\n");
    match commit(&e, "2") {
        Err(RepoError::Exposure(p)) => assert_eq!(p, ["plans/a.md", "plans/b.md"]),
        r => panic!("{r:?}"),
    }
}

/// T62: a person who weakens a test straight on a protected branch needs
/// the approval that a merge would.
#[test]
fn t62_a_test_weakened_directly_on_a_protected_branch_is_refused() {
    let e = env("public **\n");
    let test = "def test_total():\n    assert total([1, 2]) == 3\n";
    put(&e.root, ".sc-governance", "branch main\n");
    put(&e.root, "tests/test_total.py", test);
    commit(&e, "1").unwrap();
    let gutted = test.replace("def test", "@pytest.mark.skip\ndef test");
    put(&e.root, "tests/test_total.py", &gutted);
    let r = commit(&e, "2");
    assert!(
        matches!(&r, Err(RepoError::Governance(m)) if m.contains("tests/test_total.py")),
        "{r:?}"
    );
    put(&e.root, "tests/test_total.py", test);
    put(&e.root, "notes.md", "n\n");
    commit(&e, "3").unwrap();
}

/// A branch name is safe as a command's argument, in a path and on a line.
#[test]
fn branch_names_are_plain() {
    for good in ["main", "feat/a-b_c.1", &"a".repeat(100)] {
        assert!(check_branch_name(good).is_ok(), "{good}");
    }
    let long = "a".repeat(101);
    for bad in [
        "", "-f", "--force", ".", "..", "a/../b", "a/./b", "/a", "a/", "a//b", "a b", "a\nb",
        "a\\b", "a:b", "a*", "é", &long,
    ] {
        assert!(check_branch_name(bad).is_err(), "{bad:?}");
    }
    let e = env("public **\n");
    commit(&e, "1").unwrap();
    assert!(e.repo.create_branch("-f", None, &person("p")).is_err());
}

/// A repository from a newer `sc`, or whose id is not one, is not opened:
/// the id becomes part of names in the vault.
#[test]
fn a_repository_that_cannot_be_understood_is_not_opened() {
    let e = env("public **\n");
    let path = e.root.join(".sc/config.json");
    let whole: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for (key, bad) in [
        ("format", json!(sc::repo::FORMAT + 1)),
        ("id", json!("../../other")),
        ("id", json!("z".repeat(32))),
    ] {
        let mut c = whole.clone();
        c[key] = bad;
        fs::write(&path, c.to_string()).unwrap();
        assert!(Repo::open(&e.root).is_err(), "{key}");
    }
    fs::write(&path, whole.to_string()).unwrap();
    assert!(Repo::open(&e.root).is_ok());
}

/// Leaving a merge half done would commit it on the wrong branch.
#[test]
fn a_merge_in_progress_stays_on_its_branch() {
    let e = env("public **\n");
    put(&e.root, "a.txt", "base\n");
    commit(&e, "1").unwrap();
    e.repo.switch("b", None, true, &person("p")).unwrap();
    put(&e.root, "a.txt", "theirs\n");
    commit(&e, "2").unwrap();
    e.repo.switch("main", None, false, &person("p")).unwrap();
    e.repo.create_branch("c", None, &person("p")).unwrap();
    put(&e.root, "a.txt", "ours\n");
    commit(&e, "3").unwrap();
    e.repo.create_branch("same", None, &person("p")).unwrap();
    let m = e.repo.merge("b", &person("p"), None).unwrap();
    assert_eq!(m.outcome, "conflicts");
    // `same` is the very commit `main` is at: no file would change.
    for b in ["same", "c"] {
        assert!(e.repo.switch(b, None, false, &person("p")).is_err());
        assert_eq!(e.repo.current_branch().unwrap(), "main");
    }
    assert!(e.repo.merge("b", &person("p"), None).is_err());
}
