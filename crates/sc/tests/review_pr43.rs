//! Review of PR #43 (receive-side names, hub pull). Each test asserts the
//! non-regressing behaviour; a failing test is a confirmed defect.
//! Helpers copied from `redteam_receive_names.rs`.

use sc::repo::{By, CommitOpts, Repo};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

struct Lab {
    _d: tempfile::TempDir,
    root: PathBuf,
    hub: PathBuf,
    repo: Repo,
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}

fn write_obj(root: &Path, kind: &str, data: &[u8]) -> String {
    let mut full = format!("sc-{kind}\n").into_bytes();
    full.extend_from_slice(data);
    let id = sc::crypto::hex(blake3::hash(&full).as_bytes());
    let p = root.join(".sc/objects").join(&id[..2]);
    fs::create_dir_all(&p).unwrap();
    fs::write(p.join(&id[2..]), full).unwrap();
    id
}

/// A nested tree object for `paths` (all with the same blob), written into
/// `root`'s object store. `policy` is the `.sc-visibility` content.
fn mk_tree(root: &Path, paths: &[&str], policy: &str) -> String {
    let blob = write_obj(root, "blob", b"data");
    let pol = write_obj(root, "blob", policy.as_bytes());
    let mut all: Vec<(String, String)> = paths
        .iter()
        .map(|p| (p.to_string(), blob.clone()))
        .collect();
    all.push((".sc-visibility".into(), pol));
    tree_of(root, &all)
}

fn tree_of(root: &Path, all: &[(String, String)]) -> String {
    let mut files = serde_json::Map::new();
    let mut subs: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (p, b) in all {
        match p.split_once('/') {
            None => {
                files.insert(p.clone(), b.clone().into());
            }
            Some((d, rest)) => subs
                .entry(d.to_string())
                .or_default()
                .push((rest.to_string(), b.clone())),
        }
    }
    let mut dirs = serde_json::Map::new();
    for (d, v) in subs {
        dirs.insert(d, tree_of(root, &v).into());
    }
    let t = serde_json::json!({ "files": files, "dirs": dirs }).to_string();
    write_obj(root, "tree", t.as_bytes())
}

fn mk_commit(root: &Path, parents: &[&str], tree: &str) -> String {
    let c = serde_json::json!({ "format": 2, "parents": parents, "tree": tree, "message": "m", "by": {"person": "p"}, "time": 9 }).to_string();
    write_obj(root, "commit", c.as_bytes())
}

fn set_ref(root: &Path, branch: &str, id: &str) {
    let p = root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"][branch] = id.into();
    fs::write(&p, refs.to_string()).unwrap();
}

const POLICY: &str = "public **\n";

impl Lab {
    /// A client with one clean commit `main` (paths `a`, `b`, `old/x`,
    /// `.sc-visibility`) pushed to a bare hub.
    fn new() -> Lab {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("w");
        fs::create_dir_all(&root).unwrap();
        let repo = Repo::init(&root).unwrap();
        fs::write(root.join(".sc-visibility"), POLICY).unwrap();
        fs::write(root.join("a"), "1").unwrap();
        repo.commit(
            &CommitOpts {
                message: "1".into(),
                by: person("p"),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let hub = d.path().join("hub");
        fs::create_dir_all(&hub).unwrap();
        Repo::init_bare(&hub, None).unwrap();
        repo.push(&hub, "main", &person("p"), None, None).unwrap();
        Lab {
            _d: d,
            root,
            hub,
            repo,
        }
    }

    fn head(&self) -> String {
        self.repo.head().unwrap().unwrap()
    }

    /// Forge a commit (parents given) holding exactly `paths`.
    fn forge(&self, parents: &[&str], paths: &[&str]) -> String {
        let t = mk_tree(&self.root, paths, POLICY);
        mk_commit(&self.root, parents, &t)
    }

    /// Install `id` as the hub's `main` without the receive check, as a
    /// build from before the check accepted it ("legacy history").
    fn legacy_main(&self, id: &str) {
        set_ref(&self.root, "main", id);
        let _ = self.repo.push(&self.hub, "main", &person("p"), None, None); // copies objects
        set_ref(&self.hub, "main", id);
    }

    fn push(&self, branch: &str, id: &str) -> Result<(), String> {
        set_ref(&self.root, branch, id);
        self.repo
            .push(&self.hub, branch, &person("p"), None, None)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

fn legacy_paths() -> Vec<&'static str> {
    vec!["a", "COM\u{b9}.txt", "old/x", "dir/f"]
}

fn with<'a>(mut v: Vec<&'a str>, extra: &[&'a str]) -> Vec<&'a str> {
    v.extend_from_slice(extra);
    v
}

/// A new branch made from an OLDER commit of a legacy `main` (main moved on
/// since, the common case when several people work): no branch tip is an
/// ancestor of it, so `check_received_names` finds no base and checks the
/// whole tree, refusing it for the legacy `COM¹.txt` it did not add. Before
/// this PR the push was accepted. RN2-8 was fixed only for a branch made
/// from main's current tip.
#[test]
fn pr43_new_branch_from_an_older_legacy_main_is_not_refused_for_old_names() {
    let l = Lab::new();
    let old = l.forge(&[&l.head()], &legacy_paths());
    l.legacy_main(&old);
    // main moves on (adds a clean path), judged by the fallback: accepted.
    let m2 = l.forge(&[&old], &with(legacy_paths(), &["m.txt"]));
    l.push("main", &m2).unwrap();
    // A feature branch made from `old`, before main moved.
    let feat = l.forge(&[&old], &with(legacy_paths(), &["new.txt"]));
    let r = l.push("feature", &feat);
    assert!(
        r.is_ok(),
        "new branch off an older legacy main refused: {r:?}"
    );
}

/// Same, through `sc land` (merge commit): `land` first sends the branch as
/// a new one, which is refused as above, so on a legacy hub no branch that
/// is behind `main` can land: the many-agents case `land` exists for.
#[test]
fn pr43_land_of_a_branch_behind_a_legacy_main_is_not_refused_for_old_names() {
    let l = Lab::new();
    let old = l.forge(&[&l.head()], &legacy_paths());
    l.legacy_main(&old);
    let m2 = l.forge(&[&old], &with(legacy_paths(), &["m.txt"]));
    l.push("main", &m2).unwrap();
    let feat = l.forge(&[&old], &with(legacy_paths(), &["new.txt"]));
    set_ref(&l.root, "w", &feat);
    let r = l
        .repo
        .land(&l.hub, "w", "main", &person("p"), None, None)
        .map(|r| r.outcome);
    assert!(
        r.is_ok(),
        "land of a branch behind a legacy main refused: {r:?}"
    );
}

/// Build stage, after the review: with two branches, the base is the newer
/// merge base. `old` sits on the commit before the legacy name arrived; a
/// branch from main's legacy tip is judged against main, not against
/// `old`, which would count `COM¹.txt` as added.
#[test]
fn pr43_the_newest_merge_base_is_the_base() {
    let l = Lab::new();
    let clean = l.head();
    // `aaa` (listed before `main`) sits on the clean first commit.
    l.push("aaa", &clean).unwrap();
    let old = l.forge(&[&clean], &legacy_paths());
    l.legacy_main(&old);
    let feat = l.forge(&[&old], &with(legacy_paths(), &["new.txt"]));
    let r = l.push("feature", &feat);
    assert!(
        r.is_ok(),
        "judged against aaa's older base, the legacy name counted as added: {r:?}"
    );
}
