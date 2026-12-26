//! The one rule for private files that somebody cannot read: they are never
//! taken for deleted (`repo/unseen.rs`). Each command that writes a commit or
//! the folder is held against it, by itself and in random order.

use sc::crypto::Key;
use sc::merge::Take;
use sc::repo::{By, CommitOpts, ImportOpts, Repo, RepoError, SEALED};
use sc::vault::Vault;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const PRIVATE: [&str; 3] = ["x.bin", "y.bin", "z.bin"];
const RULES: &str = "public **\nprivate *.bin\n";

/// ada has everything; bob has a clone of it, and maybe a vault that opens
/// nothing of hers.
struct Two {
    _d: tempfile::TempDir,
    ada: PathBuf,
    bob: PathBuf,
    full: Vault,
    own: Vault,
    /// ada's own, and the lists in it that `full` never gets.
    hers: Vault,
    lost: RefCell<BTreeSet<String>>,
}

fn by(agent: bool) -> By {
    By {
        person: Some("p".into()),
        agent: agent.then(|| "bot".into()),
        ..Default::default()
    }
}

fn put(root: &Path, name: &str, text: &str) {
    let at = root.join(name);
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    fs::write(at, text).unwrap();
}

fn commit(root: &Path, v: Option<&Vault>, skip_private: bool) -> Result<String, RepoError> {
    let opts = CommitOpts {
        message: "m".into(),
        by: by(false),
        skip_private,
        ..Default::default()
    };
    Ok(Repo::open(root).unwrap().commit(&opts, v)?.id)
}

impl Two {
    /// ada's first commit has a.txt and the private files `private`.
    fn new(private: &[&str]) -> Two {
        let d = tempfile::tempdir().unwrap();
        let vault = |name| Vault::init(&d.path().join(name), &Key::generate().unwrap()).unwrap();
        let (full, own, hers) = (vault("full"), vault("own"), vault("hers"));
        let (ada, bob) = (d.path().join("ada"), d.path().join("bob"));
        fs::create_dir(&ada).unwrap();
        Repo::init(&ada).unwrap();
        put(&ada, ".sc-visibility", RULES);
        put(&ada, "a.txt", "one\n");
        for p in private {
            put(&ada, p, &format!("\0{p}\n"));
        }
        let t = Two {
            _d: d,
            ada,
            bob,
            full,
            own,
            hers,
            lost: Default::default(),
        };
        t.ada_commits(&[]);
        t
    }

    fn ada(&self) -> Repo {
        Repo::open(&self.ada).unwrap()
    }

    fn bob(&self) -> Repo {
        Repo::open(&self.bob).unwrap()
    }

    /// bob clones, and has the private files if `v` opens them. They are
    /// shared by key.
    fn clone(&self, v: Option<&Vault>) {
        Repo::clone_from(&self.ada, &self.bob, &by(false), v, v).unwrap();
        self.seal();
    }

    /// The branch that they travel in is there.
    fn seal(&self) {
        let at = self.bob.join(".sc/refs.json");
        let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&at).unwrap()).unwrap();
        let main = refs["branches"]["main"].clone();
        refs["branches"][SEALED] = main;
        fs::write(&at, serde_json::to_vec(&refs).unwrap()).unwrap();
    }

    fn ada_on(&self, branch: &str) {
        self.ada()
            .switch(branch, Some(&self.hers), false, &by(false))
            .unwrap();
    }

    fn ada_commits(&self, files: &[(&str, &str)]) -> String {
        for (name, text) in files {
            put(&self.ada, name, text);
        }
        let id = commit(&self.ada, Some(&self.hers), false).unwrap();
        self.hand_over(true);
        id
    }

    /// `full` gets what `hers` has: not the lists that came since the last
    /// time, if they are to be lost.
    fn hand_over(&self, lists: bool) {
        let names = self.hers.list().unwrap().into_iter().map(|e| e.name);
        for name in self.full.missing(names.collect()).unwrap() {
            if name.contains("/snap/") && !lists {
                self.lost.borrow_mut().insert(name.clone());
            }
            if !self.lost.borrow().contains(&name) {
                let mut text = vec![];
                self.hers.get(&name, &mut text).unwrap();
                self.full.put(&name, &text[..]).unwrap();
            }
        }
    }

    /// As an `sc` from before the note left it: without the vault nothing said
    /// that private files did not come.
    fn forget_the_note(&self) {
        let _ = fs::remove_file(self.bob.join(".sc/local/private-missing"));
    }

    /// The private files that a commit has, by the truth: as whoever can read
    /// them sees it, without what bob's folder knows. `None`: nobody can.
    fn truth(&self, id: &str) -> Option<BTreeSet<&'static str>> {
        let r = self.bob();
        if r.log(id, 1).unwrap()[0].1.private.is_none() {
            return Some(BTreeSet::new());
        }
        self.read_by(id, &self.full)
            .or_else(|| self.read_by(id, &self.own))
            .or_else(|| self.read_by(id, &self.hers))
    }

    /// The same with this vault alone. `None`: it cannot tell.
    fn read_by(&self, id: &str, v: &Vault) -> Option<BTreeSet<&'static str>> {
        let r = self.bob();
        let known = self.bob.join(".sc/local/private");
        let aside = self.bob.join(".sc/aside");
        let had = known.exists();
        if had {
            fs::rename(&known, &aside).unwrap();
        }
        let there = PRIVATE.map(|p| (p, r.read_file(id, p, Some(v))));
        let _ = fs::remove_dir_all(&known);
        if had {
            fs::rename(&aside, &known).unwrap();
        }
        let named = |r: &Result<Vec<u8>, RepoError>| match r {
            // Named, and its contents are in the other vault.
            Ok(_) | Err(RepoError::OnlyInVault) => Some(true),
            // There is no such file.
            Err(RepoError::Usage(_)) => Some(false),
            _ => None,
        };
        let named: Option<Vec<_>> = there.iter().map(|(p, r)| Some((*p, named(r)?))).collect();
        Some(named?.into_iter().filter(|p| p.1).map(|p| p.0).collect())
    }

    fn head(&self) -> String {
        self.bob().head().unwrap().unwrap()
    }

    fn in_folder(&self) -> BTreeMap<&'static str, Vec<u8>> {
        let all = PRIVATE.map(|p| (p, fs::read(self.bob.join(p))));
        let there = all.into_iter().filter_map(|(p, r)| Some((p, r.ok()?)));
        there.collect()
    }
}

fn set(of: &[&'static str]) -> BTreeSet<&'static str> {
    of.iter().copied().collect()
}

/// A commit that is not told to leave private files alone, in a folder that
/// they never came to, also once somebody else looked at them there.
#[test]
fn u1_a_commit_does_not_delete_what_never_came() {
    let t = Two::new(&["x.bin"]);
    t.clone(None);
    for looked in [false, true] {
        if looked {
            t.bob()
                .read_file(&t.head(), "x.bin", Some(&t.full))
                .unwrap();
        }
        for v in [None, Some(&t.own)] {
            put(&t.bob, "a.txt", &format!("{looked} {}\n", v.is_some()));
            let no = commit(&t.bob, v, false).unwrap_err();
            assert!(
                matches!(no, RepoError::NeedVault(_) | RepoError::CommitLocked(..)),
                "{no}"
            );
            assert!(no.to_string().contains("--skip-private"), "{no}");
            let id = commit(&t.bob, v, true).unwrap();
            assert_eq!(t.truth(&id), Some(set(&["x.bin"])));
        }
    }
    // Whoever can read them gets them, and may delete them.
    put(&t.bob, "a.txt", "last\n");
    let id = commit(&t.bob, Some(&t.full), false).unwrap();
    assert_eq!(t.truth(&id), Some(set(&["x.bin"])));
    fs::remove_file(t.bob.join("x.bin")).unwrap();
    let id = commit(&t.bob, Some(&t.full), false).unwrap();
    assert_eq!(t.truth(&id), Some(set(&[])));
}

/// The branch goes back by an undo to a commit whose private files never
/// came, from one that has none.
#[test]
fn u2_an_undo_does_not_forget_what_never_came() {
    let t = Two::new(&["x.bin"]);
    t.clone(None);
    fs::remove_file(t.ada.join("x.bin")).unwrap();
    t.ada_commits(&[("a.txt", "two\n")]);
    let r = t.bob();
    r.pull(&t.ada, "main", false, &by(false), None, None)
        .unwrap();
    assert_eq!(t.truth(&t.head()), Some(set(&[])));
    r.undo(&by(false), None).unwrap();
    r.read_file(&t.head(), "x.bin", Some(&t.full)).unwrap();
    commit(&t.bob, None, false).unwrap_err();
    let id = commit(&t.bob, None, true).unwrap();
    assert_eq!(t.truth(&id), Some(set(&["x.bin"])));
}

/// A merge of private files that nobody here can read, into a branch that has
/// none or others, waits; `--skip-private` keeps them, and they are known not
/// to have come, whoever looks.
#[test]
fn u3_a_merge_keeps_theirs_that_cannot_be_read() {
    for private in [&[][..], &["x.bin"]] {
        for with in [false, true] {
            let t = Two::new(private);
            t.ada().create_branch("side", None, &by(false)).unwrap();
            t.ada_on("side");
            t.ada_commits(&[("y.bin", "\0hers\n")]);
            t.ada_on("main");
            t.clone(None);
            let v = with.then_some(&t.own);
            put(&t.bob, "b.txt", "bob\n");
            commit(&t.bob, v, true).unwrap();
            let r = t.bob();
            let no = r.merge("side", &by(false), v).unwrap_err();
            assert!(matches!(no, RepoError::MergeNeedsVault), "{no}");
            commit(&t.bob, v, false).unwrap_err();
            // Which there are is known now, and they still did not come.
            r.read_file(&r.resolve("side").unwrap(), "y.bin", Some(&t.full))
                .unwrap();
            commit(&t.bob, v, false).unwrap_err();
            let id = commit(&t.bob, v, true).unwrap();
            let mut all = set(private);
            all.insert("y.bin");
            assert_eq!(t.truth(&id), Some(all.clone()));
            for p in &all {
                t.bob().read_file(&id, p, Some(&t.full)).unwrap();
            }
            put(&t.bob, "b.txt", "more\n");
            commit(&t.bob, v, false).unwrap_err();
            let id = commit(&t.bob, v, true).unwrap();
            assert_eq!(t.truth(&id), Some(all.clone()));
            assert_eq!(t.bob().fill_private(&t.full).unwrap(), all.len());
        }
    }
}

/// With a vault that opens nothing, no command takes private files out of the
/// folder because it cannot see whether they are still there: they may be the
/// last ones that somebody can read. One that has them takes them as ever.
#[test]
fn u4_no_move_takes_the_last_readable_copy() {
    for how in ["switch", "merge", "pull", "pull --take-remote"] {
        for with in [None, Some(false), Some(true)] {
            let t = Two::new(&["x.bin"]);
            t.ada().create_branch("side", None, &by(false)).unwrap();
            t.clone(Some(&t.full));
            let pulls = how.starts_with("pull");
            t.ada_on(if pulls { "main" } else { "side" });
            t.ada_commits(&[("x.bin", "\0changed\n")]);
            let r = t.bob();
            let v = with.map(|full| if full { &t.full } else { &t.own });
            if !pulls {
                r.pull(&t.ada, "side", false, &by(false), None, None)
                    .unwrap();
            }
            if how == "pull --take-remote" {
                put(&t.bob, "b.txt", "bob\n");
                commit(&t.bob, Some(&t.full), false).unwrap();
            }
            t.seal();
            // What only a look at the vault told is not known here.
            let theirs = t.ada().head().unwrap().unwrap();
            let r = t.bob();
            let (from, take) = (&t.ada, how == "pull --take-remote");
            let did = match how {
                "switch" => r.switch("side", v, false, &by(false)),
                "merge" => r.merge("side", &by(false), v).map(drop),
                _ => r.pull(from, "main", take, &by(false), v, None).map(drop),
            };
            let there = fs::read(t.bob.join("x.bin"));
            if with == Some(true) {
                did.unwrap();
                assert_eq!(t.head(), theirs, "{how}");
                continue;
            }
            let no = did.unwrap_err();
            assert!(matches!(no, RepoError::PrivateDiffer(_, 1)), "{how}: {no}");
            assert!(no.to_string().contains("Nothing was changed"), "{no}");
            assert_eq!(there.unwrap(), b"\0x.bin\n", "{how}");
        }
    }
}

/// Somebody with private files of their own, which their vault can bring back:
/// a merge of others that it cannot open waits for whoever can read both. One
/// commit has one list, so it could name only the ones or the others.
#[test]
fn u6_a_merge_does_not_choose_between_two_lists() {
    let t = Two::new(&[]);
    t.ada().create_branch("side", None, &by(false)).unwrap();
    t.ada_on("side");
    t.ada_commits(&[("y.bin", "\0hers\n")]);
    t.ada_on("main");
    t.clone(None);
    put(&t.bob, "z.bin", "\0his\n");
    commit(&t.bob, Some(&t.own), false).unwrap();
    let r = t.bob();
    let said = r.overlap_of(Some("side"), Some(&t.own)).unwrap();
    assert_eq!(said[0].outcome, "needs-vault");
    let no = r.merge("side", &by(false), Some(&t.own)).unwrap_err();
    assert!(
        matches!(no, RepoError::MergesLocked(_, None, false)),
        "{no}"
    );
    assert!(r.merging().is_none());
    assert_eq!(fs::read(t.bob.join("z.bin")).unwrap(), b"\0his\n");
}

/// Theirs can be read and ours never came: theirs does not say which ours are.
#[test]
fn u7_a_merge_of_ones_own_does_not_delete_what_never_came() {
    let t = Two::new(&[]);
    t.ada().create_branch("side", None, &by(false)).unwrap();
    t.ada_commits(&[("x.bin", "\0hers\n")]);
    t.clone(None);
    let r = t.bob();
    let v = Some(&t.own);
    r.switch("side", v, false, &by(false)).unwrap();
    put(&t.bob, "z.bin", "\0his\n");
    commit(&t.bob, v, false).unwrap();
    r.switch("main", v, false, &by(false)).unwrap();
    let no = r.merge("side", &by(false), v).unwrap_err();
    assert!(matches!(no, RepoError::MergeNeedsVault), "{no}");
    commit(&t.bob, v, false).unwrap_err();
    // Also where which ones they are is known by now.
    r.read_file(&t.head(), "x.bin", Some(&t.full)).unwrap();
    commit(&t.bob, v, false).unwrap_err();
    // One commit has one list, and nobody here can write one with both.
    commit(&t.bob, v, true).unwrap_err();
    t.bob().merge_abort(v).unwrap();
    commit(&t.bob, v, false).unwrap_err();
    assert_eq!(t.truth(&t.head()), Some(set(&["x.bin"])));
}

/// A branch that only has the private files that were there before, and this
/// one has none any more: they are not needed to see that none come out.
#[test]
fn u8_a_merge_asks_for_no_private_files_that_nobody_changed() {
    for with in [false, true] {
        let t = Two::new(&["x.bin"]);
        t.ada().create_branch("side", None, &by(false)).unwrap();
        fs::remove_file(t.ada.join("x.bin")).unwrap();
        t.ada_commits(&[]);
        t.ada_on("side");
        t.ada_commits(&[("b.txt", "side\n")]);
        t.ada_on("main");
        let v = with.then_some(&t.own);
        t.clone(None);
        let did = t.bob().merge("side", &by(false), v).unwrap();
        assert_eq!(did.outcome, "merged");
        assert_eq!(t.truth(&t.head()), Some(set(&[])));
    }
}

/// The note that `sc` made of this before was an empty file, about the commit
/// that is checked out: it holds there, and ends with the next one.
#[test]
fn u9_a_note_of_before_ends_where_there_are_no_private_files() {
    let t = Two::new(&["x.bin"]);
    t.ada().create_branch("side", None, &by(false)).unwrap();
    t.ada_on("side");
    fs::remove_file(t.ada.join("x.bin")).unwrap();
    t.ada_commits(&[]);
    t.ada_on("main");
    t.clone(None);
    let note = t.bob.join(".sc/local/private-missing");
    fs::write(&note, "").unwrap();
    let r = t.bob();
    r.read_file(&t.head(), "x.bin", Some(&t.full)).unwrap();
    put(&t.bob, "b.txt", "one\n");
    commit(&t.bob, None, false).unwrap_err();
    let id = commit(&t.bob, None, true).unwrap();
    assert_eq!(t.truth(&id), Some(set(&["x.bin"])));
    r.switch("side", None, false, &by(false)).unwrap();
    put(&t.bob, "b.txt", "two\n");
    commit(&t.bob, None, false).unwrap();
}

/// The private files came, and what they are is not known here any more: a
/// commit that is to leave them alone does, whatever the vault can say.
#[test]
fn u10_skip_private_needs_no_list() {
    for v in [false, true] {
        let t = Two::new(&["x.bin"]);
        t.clone(Some(&t.full));
        fs::remove_dir_all(t.bob.join(".sc/local/private")).unwrap();
        let v = v.then_some(&t.own);
        put(&t.bob, "b.txt", "one\n");
        commit(&t.bob, v, false).unwrap_err();
        let id = commit(&t.bob, v, true).unwrap();
        assert_eq!(t.truth(&id), Some(set(&["x.bin"])));
        assert!(t.bob.join("x.bin").exists());
    }
}

/// A merge with the vault brings the private files that never came, and they
/// are deleted like any other from then on, also after an undo of it.
#[test]
fn u11_what_a_merge_brought_can_be_deleted() {
    let t = Two::new(&["x.bin"]);
    t.ada().create_branch("side", None, &by(false)).unwrap();
    t.ada_on("side");
    t.ada_commits(&[("y.bin", "\0hers\n")]);
    t.ada_on("main");
    t.ada_commits(&[("b.txt", "ada\n")]);
    t.clone(None);
    let v = Some(&t.full);
    let did = t.bob().merge("side", &by(false), v).unwrap();
    assert_eq!(did.outcome, "merged");
    assert!(t.bob.join("x.bin").exists());
    t.bob().undo(&by(false), v).unwrap();
    fs::remove_file(t.bob.join("x.bin")).unwrap();
    let id = commit(&t.bob, v, false).unwrap();
    assert_eq!(t.truth(&id), Some(set(&["y.bin"])));
}

/// The same before the merge is done: what is deleted while it waits for a
/// conflict does not come back with the commit.
#[test]
fn u14_what_a_merge_brought_can_be_deleted_before_its_commit() {
    let t = Two::new(&["x.bin"]);
    t.ada().create_branch("side", None, &by(false)).unwrap();
    t.ada_on("side");
    t.ada_commits(&[("a.txt", "side\n")]);
    t.ada_on("main");
    t.ada_commits(&[("a.txt", "main\n")]);
    t.clone(None);
    let v = Some(&t.full);
    let did = t.bob().merge("side", &by(false), v).unwrap();
    assert_eq!(did.outcome, "conflicts");
    fs::remove_file(t.bob.join("x.bin")).unwrap();
    t.bob().resolve_conflict("a.txt", Take::Ours, v).unwrap();
    let id = commit(&t.bob, v, false).unwrap();
    assert_eq!(t.truth(&id), Some(set(&[])));
}

/// Which files there are is known here, and the vault has none of them: the
/// forecast says so before a merge finds out, also for one that goes forward.
#[test]
fn u12_a_forecast_asks_the_vault_for_what_the_merge_writes() {
    for forward in [true, false] {
        let t = Two::new(&["x.bin"]);
        t.ada().create_branch("side", None, &by(false)).unwrap();
        t.ada_on("side");
        t.ada_commits(&[("y.bin", "\0hers\n")]);
        t.ada_on("main");
        if !forward {
            t.ada_commits(&[("b.txt", "ada\n")]);
        }
        t.clone(None);
        let r = t.bob();
        for of in ["main", "side"] {
            let id = r.resolve(of).unwrap();
            r.read_file(&id, "x.bin", Some(&t.full)).unwrap();
        }
        let foretold = |v| r.overlap_of(Some("side"), v).unwrap()[0].outcome;
        for v in [None, Some(&t.own)] {
            assert_eq!(foretold(v), "needs-vault");
            let before = t.head();
            let no = r.merge("side", &by(false), v).unwrap_err();
            assert!(!matches!(no, RepoError::Vault(_)), "{no}");
            assert_eq!(t.head(), before);
            assert!(r.merging().is_none());
        }
        let would = if forward {
            "would-fast-forward"
        } else {
            "would-merge"
        };
        assert_eq!(foretold(Some(&t.full)), would);
    }
}

/// The private files came with a pull, which is taken back: the folder has them
/// as they were there, and that is what the next commit has.
#[test]
fn u13_what_a_pull_brought_stays_after_an_undo() {
    let t = Two::new(&["x.bin", "y.bin"]);
    t.clone(None);
    fs::remove_file(t.ada.join("y.bin")).unwrap();
    t.ada_commits(&[("x.bin", "\0changed\n")]);
    let (r, v) = (t.bob(), Some(&t.full));
    r.pull(&t.ada, "main", false, &by(false), v, None).unwrap();
    r.undo(&by(false), v).unwrap();
    assert_eq!(t.truth(&t.head()), Some(set(&["x.bin", "y.bin"])));
    let id = commit(&t.bob, v, false).unwrap();
    assert_eq!(t.truth(&id), Some(set(&["x.bin"])));
    let there = t.bob().read_file(&id, "x.bin", v).unwrap();
    assert_eq!(there, b"\0changed\n");
}

/// Which private files are deleted is for whoever reads the list with their own
/// vault, one or all of them, also where it is known here because somebody else
/// looked.
#[test]
fn u15_without_the_list_no_commit_deletes_private_files() {
    for all in [false, true] {
        let t = Two::new(&["x.bin", "y.bin"]);
        t.clone(Some(&t.full));
        fs::remove_file(t.bob.join("x.bin")).unwrap();
        if all {
            fs::remove_file(t.bob.join("y.bin")).unwrap();
        }
        let head = t.head();
        let no = commit(&t.bob, None, false).unwrap_err();
        assert!(matches!(no, RepoError::NeedVault(_)), "{no}");
        let no = commit(&t.bob, Some(&t.own), false).unwrap_err();
        assert!(matches!(no, RepoError::CommitLocked(..)), "{no}");
        assert_eq!(t.head(), head);
        // The way out that both name.
        for v in [None, Some(&t.own)] {
            put(
                &t.bob,
                "b.txt",
                if v.is_some() { "own\n" } else { "none\n" },
            );
            let id = commit(&t.bob, v, true).unwrap();
            assert_eq!(t.truth(&id), Some(set(&["x.bin", "y.bin"])));
        }
        let id = commit(&t.bob, Some(&t.full), false).unwrap();
        let left: &[_] = if all { &[] } else { &["y.bin"] };
        assert_eq!(t.truth(&id), Some(set(left)));
    }
}

/// The same for the commit that ends a merge. What theirs deleted was deleted
/// by somebody who could.
#[test]
fn u16_a_merge_deletes_what_theirs_did_and_no_more() {
    for theirs in [false, true] {
        for with in [false, true] {
            let t = Two::new(&["x.bin"]);
            t.ada().create_branch("side", None, &by(false)).unwrap();
            t.ada_commits(&[("a.txt", "main\n")]);
            t.ada_on("side");
            if theirs {
                fs::remove_file(t.ada.join("x.bin")).unwrap();
            }
            t.ada_commits(&[("a.txt", "side\n")]);
            t.ada_on("main");
            t.clone(Some(&t.full));
            let r = t.bob();
            // (So that both lists are known here.)
            let side = r.resolve("side").unwrap();
            let _ = r.read_file(&side, "x.bin", Some(&t.full));
            let v = with.then_some(&t.own);
            let did = r.merge("side", &by(false), v).unwrap();
            assert_eq!(did.outcome, "conflicts");
            assert_eq!(t.bob.join("x.bin").exists(), !theirs);
            r.resolve_conflict("a.txt", Take::Ours, v).unwrap();
            let _ = fs::remove_file(t.bob.join("x.bin"));
            let did = commit(&t.bob, v, false);
            assert_eq!(did.is_ok(), theirs, "{did:?}");
            if let Ok(id) = did {
                assert_eq!(t.truth(&id), Some(set(&[])));
            }
        }
    }
}

/// A copy that an `sc` from before the note made without the vault. The key
/// comes later: whatever looks first, the files come and none is deleted. From
/// then on they are like any other.
#[test]
fn u17_a_copy_from_before_the_note_gets_its_files_with_the_key() {
    for look in ["nothing", "a file", "a forecast"] {
        let t = Two::new(&["x.bin", "y.bin"]);
        t.ada().create_branch("side", None, &by(false)).unwrap();
        t.clone(None);
        t.forget_the_note();
        let (r, v) = (t.bob(), Some(&t.full));
        match look {
            "a file" => drop(r.read_file(&t.head(), "x.bin", v).unwrap()),
            "a forecast" => drop(r.overlap_of(Some("side"), v).unwrap()),
            _ => {}
        }
        assert!(r.status().unwrap().is_empty(), "{look}");
        put(&t.bob, "b.txt", "one\n");
        commit(&t.bob, None, false).unwrap_err();
        commit(&t.bob, Some(&t.own), false).unwrap_err();
        let id = commit(&t.bob, v, false).unwrap();
        assert_eq!(t.truth(&id), Some(set(&["x.bin", "y.bin"])), "{look}");
        assert_eq!(t.in_folder().len(), 2);
        for p in ["x.bin", "y.bin"] {
            fs::remove_file(t.bob.join(p)).unwrap();
        }
        let id = commit(&t.bob, v, false).unwrap();
        assert_eq!(t.truth(&id), Some(set(&[])), "{look}");
    }
}

/// The same when the key only fills the folder, and all are deleted before
/// there is another commit.
#[test]
fn u18_what_came_late_can_be_deleted_at_once() {
    let t = Two::new(&["x.bin"]);
    t.clone(None);
    t.forget_the_note();
    assert_eq!(t.bob().fill_private(&t.full).unwrap(), 1);
    fs::remove_file(t.bob.join("x.bin")).unwrap();
    let id = commit(&t.bob, Some(&t.full), false).unwrap();
    assert_eq!(t.truth(&id), Some(set(&[])));
}

/// Such a copy goes on, and back by an undo, to where the files never came:
/// from a commit without private files, and from before its first commit.
/// Somebody with the key looks at all of it in between.
#[test]
fn u20_nor_does_an_undo_in_such_a_copy_lose_any() {
    for first in [false, true] {
        let t = Two::new(&["x.bin"]);
        t.clone(None);
        t.forget_the_note();
        let (r, was) = (t.bob(), t.head());
        if !first {
            fs::remove_file(t.ada.join("x.bin")).unwrap();
            t.ada_commits(&[]);
            r.pull(&t.ada, "main", false, &by(false), None, None)
                .unwrap();
            r.read_file(&was, "x.bin", Some(&t.full)).unwrap();
        }
        r.undo(&by(false), None).unwrap();
        if first {
            r.undo(&by(false), Some(&t.full)).unwrap();
        }
        assert_eq!(t.head(), was);
        put(&t.bob, "b.txt", "one\n");
        let id = commit(&t.bob, Some(&t.full), false).unwrap();
        assert_eq!(t.truth(&id), Some(set(&["x.bin"])));
    }
}

/// The files never came, the folder goes elsewhere, and comes back with the
/// key: from then on they are here, and can be deleted like any other.
#[test]
fn u21_the_note_ends_where_the_files_come() {
    for how in ["switch", "merge", "restore"] {
        let t = Two::new(&["x.bin"]);
        t.ada().create_branch("side", None, &by(false)).unwrap();
        if how == "merge" {
            // One commit further, with the same private files.
            t.ada_commits(&[("b.txt", "ada\n")]);
        }
        t.ada_on("side");
        fs::remove_file(t.ada.join("x.bin")).unwrap();
        t.ada_commits(&[("c.txt", "side\n")]);
        t.ada_on("main");
        t.clone(None);
        let (r, v) = (t.bob(), Some(&t.full));
        r.switch("side", None, false, &by(false)).unwrap();
        match how {
            "switch" => r.switch("main", v, false, &by(false)).unwrap(),
            "merge" => {
                // (From where main was, so that it only goes forward.)
                let main = r.resolve("main").unwrap();
                let from = r.log(&main, 2).unwrap()[1].0.clone();
                r.create_branch("old", Some(&from), &by(false)).unwrap();
                r.switch("old", None, false, &by(false)).unwrap();
                let did = r.merge("main", &by(false), v).unwrap();
                assert_eq!(did.outcome, "fast-forward");
            }
            _ => {
                let was = r.resolve("main").unwrap();
                r.restore_private(Some(&was), &by(false), &t.full).unwrap();
            }
        }
        assert!(t.bob.join("x.bin").exists(), "{how}");
        fs::remove_file(t.bob.join("x.bin")).unwrap();
        let id = commit(&t.bob, v, false).unwrap();
        assert_eq!(t.truth(&id), Some(set(&[])), "{how}");
    }
}

/// In a copy from before the note, the first thing that somebody does with the
/// key is a merge, a pull or a restore: it ends, and what it brought is here
/// like any other.
#[test]
fn u22_the_key_comes_to_an_old_copy_with_a_merge() {
    for conflict in [false, true] {
        for changed in [false, true] {
            let t = Two::new(&["x.bin", "y.bin"]);
            t.ada().create_branch("side", None, &by(false)).unwrap();
            t.ada_commits(&[(if conflict { "a.txt" } else { "b.txt" }, "main\n")]);
            t.ada_on("side");
            if changed {
                put(&t.ada, "x.bin", "\0changed\n");
            }
            t.ada_commits(&[("a.txt", "side\n")]);
            t.ada_on("main");
            t.clone(None);
            t.forget_the_note();
            let (r, v) = (t.bob(), Some(&t.full));
            let did = r.merge("side", &by(false), v).unwrap();
            assert_eq!(did.outcome == "conflicts", conflict, "{}", did.outcome);
            if conflict {
                r.resolve_conflict("a.txt", Take::Ours, v).unwrap();
                fs::remove_file(t.bob.join("y.bin")).unwrap();
                let id = commit(&t.bob, v, false).unwrap();
                assert_eq!(t.truth(&id), Some(set(&["x.bin"])));
            }
            let text = if changed {
                b"\0changed\n" as &[u8]
            } else {
                b"\0x.bin\n"
            };
            assert_eq!(fs::read(t.bob.join("x.bin")).unwrap(), text);
        }
    }
}

/// A note that cannot be read says nothing. So nothing is taken for deleted.
#[test]
fn u19_a_note_that_cannot_be_read_deletes_nothing() {
    let t = Two::new(&["x.bin"]);
    t.clone(None);
    let (r, v) = (t.bob(), Some(&t.full));
    // Which there are is known here now.
    r.read_file(&t.head(), "x.bin", v).unwrap();
    let note = t.bob.join(".sc/local/private-missing");
    fs::remove_file(&note).unwrap();
    fs::create_dir(&note).unwrap();
    put(&t.bob, "b.txt", "one\n");
    let _ = commit(&t.bob, v, false);
    assert_eq!(t.truth(&t.head()), Some(set(&["x.bin"])));
    fs::remove_dir(&note).unwrap();
}

/// Whatever somebody does who cannot read the private files, or not always, in
/// whatever order: no commit of theirs drops a private file that they did not
/// delete, and none leaves the folder that they cannot have back, unless
/// somebody deleted it.
#[test]
fn u5_random_work_loses_no_private_file() {
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    for case in 1..=40u64 {
        let mut s = case.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut r = |n: u64| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 8) % n
        };
        let some: Vec<_> = PRIVATE.into_iter().filter(|_| r(3) > 0).collect();
        let t = Two::new(&some);
        let mut n = 0;
        let mut ada_works = |r: &mut dyn FnMut(u64) -> u64, branch: &str| {
            t.ada_on(branch);
            n += 1;
            let p = PRIVATE[r(3) as usize];
            match r(3) {
                0 => put(&t.ada, "a.txt", &format!("ada {n}\n")),
                1 => put(&t.ada, p, &format!("\0ada {n}\n")),
                _ => {
                    let _ = fs::remove_file(t.ada.join(p));
                    put(&t.ada, "b.txt", &format!("ada {n}\n"));
                }
            }
            commit(&t.ada, Some(&t.hers), false).unwrap();
            // Now and then with a list that nobody else can ever open.
            t.hand_over(r(4) > 0);
        };
        t.ada().create_branch("side", None, &by(false)).unwrap();
        for branch in ["side", "side", "main"] {
            if r(3) > 0 {
                ada_works(&mut r, branch);
            }
        }
        let mut had_all = r(2) == 0;
        t.clone(had_all.then_some(&t.hers));
        if !had_all && r(2) == 0 {
            t.forget_the_note();
        }
        let mut judged: BTreeSet<String> = BTreeSet::new();
        let mut by_hand: BTreeSet<&str> = BTreeSet::new();
        let mut log = vec![];
        for step in 0..10 {
            let v = [None, Some(&t.own), Some(&t.full)][[0, 0, 1, 1, 2][r(5) as usize]];
            let (skip, who) = (r(2) == 0, by(r(4) == 0));
            let other = ["main", "side"][r(2) as usize];
            let before = t.in_folder();
            let bob = t.bob();
            let op = r(11);
            let did = match op {
                0..=2 => {
                    put(&t.bob, "c.txt", &format!("bob {step}\n"));
                    commit(&t.bob, v, skip).map(|_| "commit")
                }
                3 | 4 => bob.merge(other, &who, v).map(|_| "merge"),
                5 => bob.switch(other, v, false, &who).map(|()| "switch"),
                6 => {
                    let undone = t.truth(&t.head()).unwrap();
                    let did = bob.undo(&who, v);
                    if bob.head().unwrap().is_none() {
                        // (That was the clone.)
                        bob.undo(&by(false), Some(&t.full)).unwrap();
                    }
                    // An undo leaves the folder as it is. So what the undone
                    // commit had deleted, by somebody who could read it all,
                    // is deleted there by hand now.
                    if did.is_ok() && had_all && before.keys().copied().eq(undone.iter().copied()) {
                        by_hand.extend(t.truth(&t.head()).unwrap().difference(&undone));
                    }
                    did.map(|_| "undo")
                }
                7 => bob.merge_abort(v).map(|()| "abort"),
                8 => {
                    ada_works(&mut r, other);
                    let on = bob.current_branch().unwrap();
                    let take = r(3) == 0;
                    let did = bob.pull(&t.ada, &on, take, &who, v, None);
                    did.map(|_| "pull")
                }
                9 => {
                    for c in bob.conflicts() {
                        let take = [Take::Ours, Take::Theirs][r(2) as usize];
                        let _ = bob.resolve_conflict(&c.path, take, v);
                    }
                    commit(&t.bob, v, skip).map(|_| "settle")
                }
                _ => match r(4) {
                    // A private file of bob's own, where there is none.
                    3 => {
                        let p = PRIVATE[r(3) as usize];
                        if !before.contains_key(p) {
                            put(&t.bob, p, &format!("\0bob {step}\n"));
                        }
                        Ok("own")
                    }
                    // Somebody with the vault looks, in the same folder.
                    0 => {
                        let look = bob.read_file(&t.head(), "a.txt", Some(&t.full));
                        look.map(|_| "look")
                    }
                    1 => bob.restore_private(None, &who, &t.own).map(|_| "restore"),
                    _ if before.is_empty() => bob.fill_private(&t.own).map(|_| "fill"),
                    _ => {
                        // One, or all of them.
                        let some = if r(2) == 0 { 1 } else { before.len() };
                        for p in before.keys().take(some) {
                            fs::remove_file(t.bob.join(p)).unwrap();
                            by_hand.insert(p);
                        }
                        Ok("delete")
                    }
                },
            };
            let vault = v.map_or("no vault", |v| {
                if std::ptr::eq(v, &t.own) {
                    "own"
                } else {
                    "full"
                }
            });
            log.push(format!("{vault}, op {op}, skip {skip}, {other}: {did:?}"));
            let said = match &did {
                Ok(what) => what.to_string(),
                Err(e) => format!("{e:?}")
                    .chars()
                    .take_while(|c| c.is_alphanumeric())
                    .collect(),
            };
            *seen.entry(said).or_default() += 1;
            had_all |= vault == "full" && matches!(did, Ok("commit" | "merge" | "switch" | "pull"));
            let log = || format!("case {case}\n{}", log.join("\n"));

            // The folder. (What its new commit openly lacks was deleted.)
            let after = t.in_folder();
            // A dropped merge takes away again what it brought with the key.
            let v = match did {
                Ok("abort") => v.or(Some(&t.full)),
                _ => v,
            };
            if did.is_ok() && !matches!(did, Ok("delete")) {
                let bob = t.bob();
                let blob = |text: &[u8]| {
                    let all = bob.log(&t.head(), usize::MAX).unwrap();
                    let ids = all.iter().map(|c| c.0.clone());
                    let ids = ids.chain(bob.branches().unwrap().into_values());
                    ids.into_iter().any(|id| {
                        PRIVATE.iter().any(|p| {
                            v.is_some_and(|v| {
                                bob.read_file(&id, p, Some(v)).is_ok_and(|t| t == text)
                            })
                        })
                    })
                };
                let open = bob.merging().is_some()
                    || !matches!(
                        bob.read_file(&t.head(), "a.txt", v),
                        Err(RepoError::OnlyInVault | RepoError::NotShared(..))
                    );
                for (p, text) in &before {
                    if after.get(p) != Some(text) && !open {
                        assert!(blob(text), "{p} left the folder: {}", log());
                    }
                }
            }
            // Each new commit.
            let bob = t.bob();
            for tip in bob
                .branches()
                .unwrap()
                .into_iter()
                .filter(|b| b.0 != SEALED)
            {
                for (id, c) in bob.log(&tip.1, usize::MAX).unwrap() {
                    if !judged.insert(id.clone()) || t.ada().log(&id, 1).is_ok() {
                        continue;
                    }
                    let has = t
                        .truth(&id)
                        .unwrap_or_else(|| panic!("unreadable: {}", log()));
                    let of = |id: &String| t.truth(id).expect("judged before");
                    let sides: Vec<_> = c.parents.iter().map(of).collect();
                    let must: BTreeSet<_> = match &sides[..] {
                        [one] => one.clone(),
                        [a, b] => {
                            let line = |id: &str| -> BTreeSet<String> {
                                let all = bob.log(id, usize::MAX).unwrap();
                                all.into_iter().map(|c| c.0).collect()
                            };
                            let (x, y) = (line(&c.parents[0]), line(&c.parents[1]));
                            let before: BTreeSet<_> = x.intersection(&y).flat_map(of).collect();
                            let new = |p: &&&str| !before.contains(**p);
                            let both = a.intersection(b);
                            both.chain(a.union(b).filter(new)).copied().collect()
                        }
                        _ => continue,
                    };
                    // Deleted by hand, and by somebody who reads the list.
                    let reads = v.is_some_and(|v| t.read_by(&c.parents[0], v).is_some());
                    let lost: Vec<_> = must
                        .difference(&has)
                        .filter(|p| !reads || !by_hand.contains(**p))
                        .collect();
                    assert!(lost.is_empty(), "{lost:?} is gone from {id}: {}", log());
                }
            }
            by_hand.retain(|p| !after.contains_key(p));
        }
    }
    eprintln!("{seen:?}");
    for what in [
        "commit", "merge", "switch", "undo", "abort", "pull", "settle", "look", "delete",
    ] {
        assert!(seen.contains_key(what), "{what}: {seen:?}");
    }
    for no in [
        "NeedVault",
        "CommitLocked",
        "PrivateDiffer",
        "MergeNeedsVault",
    ] {
        assert!(seen.contains_key(no), "{no}: {seen:?}");
    }
}

/// A merge that began without the key, where theirs changed private files, and
/// then the key comes. What theirs did is never undone without a word: the
/// commit asks to merge again, that works, and so does leaving them out.
#[test]
fn u23_the_key_comes_while_a_merge_waits() {
    let mut waited = 0;
    for (look, change) in [
        (0, 0),
        (1, 0),
        (2, 0),
        (0, 1),
        (1, 1),
        (0, 2),
        (1, 2),
        (2, 2),
    ] {
        for then in ["again", "skip", "skip, no key"] {
            let how = format!("looked {look}, change {change}, {then}");
            let t = Two::new(&["x.bin", "y.bin"]);
            t.ada().create_branch("side", None, &by(false)).unwrap();
            t.ada_commits(&[("b.txt", "main\n")]);
            t.ada_on("side");
            let want = match change {
                0 => {
                    fs::remove_file(t.ada.join("x.bin")).unwrap();
                    set(&["y.bin"])
                }
                1 => {
                    put(&t.ada, "x.bin", "\0changed\n");
                    set(&["x.bin", "y.bin"])
                }
                _ => {
                    fs::remove_file(t.ada.join("x.bin")).unwrap();
                    fs::remove_file(t.ada.join("y.bin")).unwrap();
                    set(&[])
                }
            };
            t.ada_commits(&[("a.txt", "side\n")]);
            t.ada_on("main");
            t.clone(None);
            let (r, v) = (t.bob(), Some(&t.full));
            // As `sc show side` does with the key: at theirs, and maybe at what
            // it goes on from.
            let side = r.resolve("side").unwrap();
            for (id, _) in r.log(&side, 2).unwrap().into_iter().take(look) {
                let _ = r.read_file(&id, "x.bin", v);
            }
            match r.merge("side", &by(false), None).unwrap_err() {
                RepoError::MergeNeedsVault => waited += 1,
                // Which file is new there is known, and what is in it is not.
                RepoError::OnlyInVault if look > 0 && change < 2 => continue,
                e => panic!("{how}: {e}"),
            }
            if then == "again" {
                let e = commit(&t.bob, v, false).unwrap_err();
                assert!(matches!(e, RepoError::MergeAgain), "{how}: {e}");
                assert!(!t.bob.join("x.bin").exists(), "{how}");
                r.merge_abort(v).unwrap();
                let did = r.merge("side", &by(false), v).unwrap();
                assert_eq!(did.outcome, "merged", "{how}");
            } else {
                commit(&t.bob, v.filter(|_| then == "skip"), true).unwrap();
            }
            assert_eq!(t.truth(&t.head()), Some(want.clone()), "{how}");
            // And it stays so: the next commit with the key has them too.
            put(&t.bob, "b.txt", "next\n");
            let id = commit(&t.bob, v, false).unwrap();
            assert_eq!(t.truth(&id), Some(want.clone()), "{how}");
            let x = fs::read(t.bob.join("x.bin")).ok();
            let changed = (change == 1).then(|| b"\0changed\n".to_vec());
            assert_eq!(x, changed, "{how}");
        }
    }
    assert!(waited >= 15, "{waited}");
}

/// Both sides are known here and what they come from is not. Which one deleted
/// a private file, or whether the other added it, cannot be told: a person is
/// asked. Without the key nothing is merged.
#[test]
fn u24_a_merge_that_cannot_see_the_base_asks() {
    for key in [false, true] {
        for deletes in ["theirs", "ours"] {
            for keep in [false, true] {
                let how = format!("key {key}, {deletes}, keep {keep}");
                let t = Two::new(&["x.bin", "y.bin", "z.bin"]);
                // Nobody but ada has the list of this one.
                put(&t.ada, "y.bin", "\0two\n");
                commit(&t.ada, Some(&t.hers), false).unwrap();
                t.hand_over(false);
                t.ada().create_branch("side", None, &by(false)).unwrap();
                let other = |on| match on == deletes {
                    true => fs::remove_file(t.ada.join("x.bin")).unwrap(),
                    false => fs::remove_file(t.ada.join("y.bin")).unwrap(),
                };
                other("ours");
                t.ada_commits(&[("b.txt", "main\n")]);
                t.ada_on("side");
                other("theirs");
                t.ada_commits(&[("a.txt", "side\n")]);
                t.ada_on("main");
                t.clone(None);
                let (r, v) = (t.bob(), Some(&t.full));
                r.fill_private(&t.full).unwrap();
                let side = r.resolve("side").unwrap();
                r.read_file(&side, "z.bin", v).unwrap();
                let with = v.filter(|_| key);
                let told = r.merge_preview("side", with).unwrap().outcome;
                let was = t.truth(&t.head());
                match r.merge("side", &by(false), with) {
                    Err(RepoError::OnlyInVault) if !key => {
                        assert_eq!(told, "needs-vault", "{how}");
                        assert!(r.merging().is_none(), "{how}");
                        assert_eq!(t.truth(&t.head()), was, "{how}");
                        continue;
                    }
                    did => assert_eq!(did.unwrap().outcome, "conflicts", "{how}"),
                }
                assert_eq!(told, "would-conflict", "{how}");
                let asked: Vec<String> = r.conflicts().into_iter().map(|c| c.path).collect();
                assert_eq!(asked, ["x.bin", "y.bin"], "{how}");
                for p in ["x.bin", "y.bin"] {
                    assert!(t.bob.join(p).exists(), "{how}");
                    if !keep {
                        fs::remove_file(t.bob.join(p)).unwrap();
                    }
                }
                let id = commit(&t.bob, v, false).unwrap();
                let left: &[_] = if keep {
                    &["x.bin", "y.bin", "z.bin"]
                } else {
                    &["z.bin"]
                };
                assert_eq!(t.truth(&id), Some(set(left)), "{how}");
            }
        }
    }
}

/// The base has the same private files as one side, so it is known through
/// that one: what the other deleted stays deleted, and nobody is asked.
#[test]
fn u25_a_base_is_known_through_a_side_with_the_same_files() {
    for deletes in ["theirs", "ours"] {
        let t = Two::new(&["x.bin", "y.bin"]);
        put(&t.ada, "y.bin", "\0two\n");
        commit(&t.ada, Some(&t.hers), false).unwrap();
        t.ada().create_branch("side", None, &by(false)).unwrap();
        let own = |on| {
            if on == deletes {
                fs::remove_file(t.ada.join("x.bin")).unwrap();
            }
        };
        own("ours");
        t.ada_commits(&[("b.txt", "main\n")]);
        t.ada_on("side");
        own("theirs");
        t.ada_commits(&[("a.txt", "side\n")]);
        t.ada_on("main");
        t.clone(None);
        let (r, v) = (t.bob(), Some(&t.full));
        r.fill_private(&t.full).unwrap();
        r.read_file(&r.resolve("side").unwrap(), "y.bin", v)
            .unwrap();
        let _ = r.merge("side", &by(false), None);
        if r.merging().is_some() {
            commit(&t.bob, v, false).unwrap();
        }
        assert_eq!(r.log(&t.head(), 1).unwrap()[0].1.parents.len(), 2);
        assert_eq!(t.truth(&t.head()), Some(set(&["y.bin"])), "{deletes}");
        assert!(!t.bob.join("x.bin").exists(), "{deletes}");
    }
}

/// Whatever was known when a merge began, and whenever the key came: what is
/// committed has the private files that a merge by somebody who can read
/// everything has, or a person was asked.
#[test]
fn u26_a_merge_comes_out_as_with_everything_known_or_asks() {
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    for case in 1..=40u64 {
        let mut s = case.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut r = |n: u64| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 8) % n
        };
        let t = Two::new(&PRIVATE[..r(4) as usize]);
        let mut how = format!("case {case}:");
        // On neither side, on one, on both.
        let sides = r(4);
        let mut change = |who: &str, much: u64| {
            for p in PRIVATE {
                let at = t.ada.join(p);
                match (r(much), at.exists()) {
                    (0, true) => fs::remove_file(at).unwrap(),
                    (1, _) => fs::write(at, format!("\0{who} {p}\n")).unwrap(),
                    _ => continue,
                }
                how += &format!(" {who} {p} {}", t.ada.join(p).exists());
            }
        };
        change("base", 3);
        t.ada_commits(&[("c.txt", "base\n")]);
        t.ada().create_branch("side", None, &by(false)).unwrap();
        if sides & 1 != 0 {
            change("ours", 5);
        }
        t.ada_commits(&[("b.txt", "main\n")]);
        t.ada_on("side");
        if sides & 2 != 0 {
            change("theirs", 5);
        }
        t.ada_commits(&[("a.txt", "side\n")]);
        t.ada_on("main");
        t.clone(None);
        let (b, v) = (t.bob(), Some(&t.full));
        if r(2) == 0 {
            how += " filled";
            b.fill_private(&t.full).unwrap();
        }
        let side = b.resolve("side").unwrap();
        for (id, c) in b.log(&side, 2).unwrap() {
            if r(2) == 0 {
                how += &format!(" looked at {}", c.message);
                let _ = b.read_file(&id, "x.bin", v);
            }
        }
        // What comes out where everything is known.
        let truth = t.ada();
        let all = truth.merge("side", &by(false), Some(&t.hers)).unwrap();
        t.hand_over(true);
        let files = |root: &Path| PRIVATE.map(|p| fs::read(root.join(p)).ok());
        let want = files(&t.ada);

        let mut did = b.merge("side", &by(false), (r(3) == 0).then_some(&t.own));
        if let Err(RepoError::MergeNeedsVault) = &did {
            how += ", waits";
            match commit(&t.bob, v, false) {
                Ok(_) => {}
                Err(RepoError::MergeAgain) => {
                    how += ", again";
                    b.merge_abort(v.filter(|_| r(2) == 0)).unwrap();
                    did = b.merge("side", &by(false), v);
                }
                Err(e) => panic!("{how}: {e}"),
            }
        } else if did.is_err() {
            how += ", refused";
            assert!(b.merging().is_none(), "{how}");
            did = b.merge("side", &by(false), v);
        }
        let asks = |d: &Result<sc::repo::MergeResult, _>| match d {
            Ok(d) => d.outcome == "conflicts",
            Err(RepoError::MergeNeedsVault) => false,
            Err(e) => panic!("{how}: {e}"),
        };
        let kind = how.split(", ").skip(1).collect::<Vec<_>>().join(", ");
        *seen.entry(kind).or_default() += 1;
        if asks(&did) {
            assert_eq!(all.outcome, "conflicts", "{how}");
            continue;
        }
        assert_eq!(all.outcome, "merged", "{how}");
        b.fill_private(&t.full).unwrap();
        assert_eq!(files(&t.bob), want, "{how}");
        let names = PRIVATE.iter().zip(&want).filter(|(_, f)| f.is_some());
        let names: BTreeSet<_> = names.map(|(p, _)| *p).collect();
        assert_eq!(t.truth(&t.head()), Some(names), "{how}");
    }
    println!("{seen:?}");
    // Each way was taken.
    assert!(seen.len() >= 4, "{seen:?}");
}

/// A merge by somebody who has everything, ended without the key: what it
/// brought is here all the same, and can be deleted.
#[test]
fn u27_leaving_private_files_out_does_not_say_that_they_never_came() {
    let t = Two::new(&["x.bin", "y.bin"]);
    t.ada().create_branch("side", None, &by(false)).unwrap();
    t.ada_commits(&[("a.txt", "main\n")]);
    t.ada_on("side");
    t.ada_commits(&[("a.txt", "side\n"), ("x.bin", "\0changed\n")]);
    t.ada_on("main");
    t.clone(None);
    let (r, v) = (t.bob(), Some(&t.full));
    r.fill_private(&t.full).unwrap();
    let did = r.merge("side", &by(false), v).unwrap();
    assert_eq!(did.outcome, "conflicts");
    r.resolve_conflict("a.txt", Take::Ours, v).unwrap();
    let id = commit(&t.bob, None, true).unwrap();
    assert_eq!(t.truth(&id), Some(set(&["x.bin", "y.bin"])));
    fs::remove_file(t.bob.join("x.bin")).unwrap();
    let id = commit(&t.bob, v, false).unwrap();
    assert_eq!(t.truth(&id), Some(set(&["y.bin"])));
}

/// The same, but each side has a commit after it that can be read, and got its
/// new file later: that one is new, and nobody is asked.
#[test]
fn u28_a_file_that_came_later_is_new_whatever_the_base_had() {
    let t = Two::new(&["z.bin"]);
    put(&t.ada, "z.bin", "\0two\n");
    commit(&t.ada, Some(&t.hers), false).unwrap();
    t.hand_over(false);
    t.ada().create_branch("side", None, &by(false)).unwrap();
    for (branch, new) in [("side", "y.bin"), ("main", "x.bin")] {
        t.ada_on(branch);
        t.ada_commits(&[("z.bin", "\0three\n")]);
        t.ada_commits(&[(new, "\0new\n")]);
    }
    t.clone(None);
    let (r, v) = (t.bob(), Some(&t.full));
    r.fill_private(&t.full).unwrap();
    let told = r.merge_preview("side", v).unwrap().outcome;
    assert_eq!(told, "would-merge");
    let did = r.merge("side", &by(false), v).unwrap();
    assert_eq!(did.outcome, "merged");
    assert_eq!(t.truth(&t.head()), Some(set(&PRIVATE)));
}

/// Nobody here can read the private files, and somebody who can had looked at
/// some of these commits. Theirs has the same as before the two parted, which
/// tells what it has: a merge takes none of ours for deleted there.
#[test]
fn u29_a_side_whose_list_is_not_here_deleted_nothing() {
    for own in [false, true] {
        for looks in 0..8 {
            let t = Two::new(&PRIVATE);
            let base = t.ada_commits(&[("z.bin", "\0two\n"), ("c.txt", "base\n")]);
            t.ada().create_branch("side", None, &by(false)).unwrap();
            fs::remove_file(t.ada.join("z.bin")).unwrap();
            let ours = t.ada_commits(&[("b.txt", "main\n")]);
            t.ada_on("side");
            let theirs = t.ada_commits(&[("a.txt", "side\n")]);
            t.ada_on("main");
            t.clone(None);
            let (r, v) = (t.bob(), own.then_some(&t.own));
            for (i, id) in [&base, &ours, &theirs].into_iter().enumerate() {
                if looks & (1 << i) != 0 {
                    r.read_file(id, "x.bin", Some(&t.full)).unwrap();
                }
            }
            let how = format!("own vault: {own}, looked: {looks:03b}");
            let _ = r.merge("side", &by(false), v);
            assert_eq!(t.truth(&t.head()), Some(set(&["x.bin", "y.bin"])), "{how}");
        }
    }
}

/// An `sc` of before pulled private files without the key and undid it, and
/// its note stayed. A private file made there afterwards is like any other.
#[test]
fn u30_a_note_of_before_does_not_take_what_is_made_here_for_missing() {
    let t = Two::new(&[]);
    t.clone(None);
    t.ada_commits(&[("x.bin", "\0hers\n")]);
    let (r, v) = (t.bob(), Some(&t.full));
    r.pull(&t.ada, "main", false, &by(false), None, None)
        .unwrap();
    r.undo(&by(false), None).unwrap();
    fs::write(t.bob.join(".sc/local/private-missing"), "").unwrap();
    for text in ["one", "two", "three"] {
        put(&t.bob, "y.bin", text);
        let id = commit(&t.bob, v, false).unwrap();
        assert_eq!(r.read_file(&id, "y.bin", v).unwrap(), text.as_bytes());
    }
    // Those that did not come still are not deleted.
    r.merge(&t.ada().head().unwrap().unwrap(), &by(false), v)
        .unwrap();
    assert_eq!(t.truth(&t.head()), Some(set(&["x.bin", "y.bin"])));
}

/// Where nobody changed a private file, somebody without the key can merge
/// public work, also in a clone where somebody with the key once looked: with
/// `--skip-private` at the latest, as before they looked. That does not say
/// that the files came: the next commit with the key deletes none.
#[test]
fn u31_a_look_with_the_key_does_not_stop_public_merges_for_good() {
    for looks in 0..8u32 {
        for (old_copy, key) in [(false, false), (true, false), (false, true), (true, true)] {
            let how = format!("looked {looks:03b} (ours, base, theirs), {old_copy}, {key}");
            let t = Two::new(&["x.bin", "y.bin"]);
            t.ada().create_branch("side", None, &by(false)).unwrap();
            t.ada_commits(&[("b.txt", "main\n")]);
            t.ada_on("side");
            t.ada_commits(&[("a.txt", "side\n")]);
            t.ada_on("main");
            t.clone(None);
            if old_copy {
                t.forget_the_note();
            }
            let r = t.bob();
            let side = r.log(&r.resolve("side").unwrap(), 2).unwrap();
            for (i, id) in [&side[0].0, &side[1].0, &t.head()].iter().enumerate() {
                if looks & (1 << i) != 0 {
                    r.read_file(id, "x.bin", Some(&t.full)).unwrap();
                }
            }
            let did = r.merge("side", &by(true), None).map(|m| m.outcome);
            assert!(matches!(did, Err(RepoError::MergeNeedsVault)), "{how}");
            // Left out, or somebody with the key goes on from there.
            let v = key.then_some(&t.full);
            let id = commit(&t.bob, v, !key).unwrap();
            assert_eq!(r.log(&id, 1).unwrap()[0].1.parents.len(), 2, "{how}");
            put(&t.bob, "a.txt", "next\n");
            let id = commit(&t.bob, Some(&t.full), false).unwrap();
            assert_eq!(t.truth(&id), Some(set(&["x.bin", "y.bin"])), "{how}");
        }
    }
}

/// A note that is damaged (all zeros, or half of it) says nothing either, as
/// one that is empty or cannot be read: what never came is not deleted by the
/// commit of somebody with the key, after a look at the current commit.
#[test]
fn u32_a_damaged_note_deletes_nothing() {
    let mut lost = vec![];
    for how in ["zeros", "half", "empty"] {
        let t = Two::new(&["x.bin", "y.bin"]);
        t.clone(None);
        t.bob()
            .read_file(&t.head(), "x.bin", Some(&t.full))
            .unwrap();
        let note = t.bob.join(".sc/local/private-missing");
        let text = fs::read(&note).unwrap();
        let new = match how {
            "zeros" => vec![0; text.len()],
            "half" => text[..text.len() / 2].to_vec(),
            _ => vec![],
        };
        fs::write(&note, new).unwrap();
        put(&t.bob, "a.txt", "bob\n");
        let id = commit(&t.bob, Some(&t.full), false).unwrap();
        if t.truth(&id) != Some(set(&["x.bin", "y.bin"])) {
            lost.push(how);
        }
    }
    assert!(lost.is_empty(), "{lost:?}");
}

/// A note that is gone, or cut off between two lines so that it looks whole,
/// deletes nothing either, whoever looked at the commit before, and however the
/// folder came to it. Files that did come can be deleted as ever.
#[test]
fn u39_a_note_that_is_gone_deletes_nothing() {
    for case in 0..64u32 {
        let on = |i: u32| case & (1 << i) != 0;
        let (cut, late, public, undone) = (on(0), on(1), on(2), on(3));
        let (came, blind) = (on(4), on(5));
        if late && !came || undone && !public || blind && !(came && public) {
            continue; // Refused by the switch, or the same as another.
        }
        let how = format!(
            "cut {cut} looked before it was current {late} public commit {public} undone {undone} came {came} blind {blind}"
        );
        let t = Two::new(&["x.bin", "y.bin"]);
        t.ada().create_branch("side", None, &by(false)).unwrap();
        t.ada_on("side");
        let side = t.ada_commits(&[("x.bin", "\0side\n")]);
        t.ada_on("main");
        let key = Some(&t.full);
        let v = came.then_some(&t.full);
        t.clone(v);
        let r = t.bob();
        if late {
            r.read_file(&side, "x.bin", key).unwrap();
        }
        r.switch("side", v, false, &by(false)).unwrap();
        r.read_file(&side, "x.bin", key).unwrap();
        if public {
            put(&t.bob, "a.txt", "bob\n");
            commit(&t.bob, v.filter(|_| !blind), blind || !came).unwrap();
            if undone {
                r.undo(&by(false), v).unwrap();
            }
        }
        r.read_file(&t.head(), "x.bin", key).unwrap();
        let note = t.bob.join(".sc/local/private-missing");
        if let Ok(text) = fs::read(&note) {
            // The line about this commit is the one that is lost.
            let token = r.log(&t.head(), 1).unwrap()[0].1.private.clone().unwrap();
            let text = String::from_utf8(text).unwrap();
            let left = text.replace(&format!("{token}\n"), "");
            match cut {
                true => fs::write(&note, left).unwrap(),
                false => fs::remove_file(&note).unwrap(),
            }
        } else {
            assert!(came, "{how}");
        }
        assert_eq!(r.lacks_private().unwrap(), !came, "{how}");
        if came {
            fs::remove_file(t.bob.join("y.bin")).unwrap();
        } else {
            put(&t.bob, "b.txt", "next\n");
            commit(&t.bob, None, false).unwrap_err();
            commit(&t.bob, Some(&t.own), false).unwrap_err();
        }
        put(&t.bob, "b.txt", "next\n");
        let id = commit(&t.bob, key, false).unwrap();
        let all: &[_] = if came {
            &["x.bin"]
        } else {
            &["x.bin", "y.bin"]
        };
        assert_eq!(t.truth(&id), Some(set(all)), "{how}");
    }
}

/// Where they parted cannot be read, and is not on ours' own way there: it came
/// in with a merge. So nothing tells whether theirs deleted a file or ours
/// added it, and a person is asked.
#[test]
fn u33_a_base_that_came_in_with_a_merge_is_asked_about() {
    let t = Two::new(&["x.bin", "y.bin", "z.bin"]);
    t.ada().create_branch("mid", None, &by(false)).unwrap();
    t.ada_commits(&[("z.bin", "\0main\n")]);
    t.ada_on("mid");
    put(&t.ada, "y.bin", "\0mid\n");
    commit(&t.ada, Some(&t.hers), false).unwrap();
    t.hand_over(false);
    t.ada().create_branch("side", None, &by(false)).unwrap();
    t.ada_on("main");
    let did = t.ada().merge("mid", &by(false), Some(&t.hers)).unwrap();
    assert_eq!(did.outcome, "merged");
    t.ada_on("side");
    fs::remove_file(t.ada.join("x.bin")).unwrap();
    t.ada_commits(&[("a.txt", "side\n")]);
    t.ada_on("main");
    t.clone(None);
    let (r, v) = (t.bob(), Some(&t.full));
    r.fill_private(&t.full).unwrap();
    let did = r.merge("side", &by(false), v).unwrap();
    let asked: Vec<String> = r.conflicts().into_iter().map(|c| c.path).collect();
    // (Both changed z.bin, as far as can be seen.)
    let both = ["x.bin", "z.bin"].map(String::from).to_vec();
    assert_eq!((did.outcome, asked), ("conflicts", both));
}

/// One side moved a file, the other made it private where it was: what comes
/// out has it, and not as private. Somebody with the key is told that much,
/// and not that they need one, and can go on or back.
#[test]
fn u34_a_merge_says_what_would_be_private_no_more() {
    for on in [false, true] {
        let t = Two::new(&["x.bin"]);
        let long = "a line of this file, for all to read\n".repeat(4);
        t.ada_commits(&[("a.txt", &long)]);
        t.ada().create_branch("side", None, &by(false)).unwrap();
        fs::rename(t.ada.join("a.txt"), t.ada.join("moved.txt")).unwrap();
        t.ada_commits(&[]);
        t.ada_on("side");
        let was = t.ada_commits(&[(".sc-visibility", &format!("{RULES}private /a.txt\n"))]);
        let (r, v) = (t.ada(), Some(&t.hers));
        let no = r.merge("main", &by(true), v).unwrap_err();
        assert!(matches!(&no, RepoError::MergeDrops(c) if *c == was), "{no}");
        let said = no.to_string();
        assert!(said.contains("sc status") && !said.contains("SC_VAULT_DIR"));
        if on {
            commit(&t.ada, v, false).unwrap();
            assert!(t.ada.join("moved.txt").exists());
        } else {
            r.merge_abort(v).unwrap();
            assert_eq!(r.head().unwrap(), Some(was));
            assert_eq!(fs::read_to_string(t.ada.join("a.txt")).unwrap(), long);
        }
        assert!(r.merging().is_none());
    }
}

/// Git deleted a private file, and it is imported without the key: refused, in
/// words that help there.
#[test]
fn u35_an_import_without_the_key_deletes_no_private_file() {
    let t = Two::new(&[]);
    let (from, to) = (t._d.path().join("git"), t._d.path().join("to"));
    let git = |args: &[&str]| {
        let mut c = std::process::Command::new("git");
        c.current_dir(&from)
            .args(["-c", "user.name=ann", "-c", "user.email=ann@studio.example"]);
        let did = c.args(args).output().unwrap();
        assert!(did.status.success(), "{args:?}: {did:?}");
        String::from_utf8(did.stdout).unwrap().trim().to_string()
    };
    fs::create_dir(&from).unwrap();
    git(&["init", "-q", "-b", "side"]);
    for (name, text) in [
        (".sc-visibility", RULES),
        ("a.txt", "one\n"),
        ("x.bin", "x\n"),
    ] {
        put(&from, name, text);
    }
    git(&["add", "-A"]);
    git(&["commit", "-qm", "one"]);
    fs::create_dir(&to).unwrap();
    let mut r = Repo::init(&to).unwrap();
    r.confirm_exposure();
    // (A branch of its own is open here, not the one that comes.)
    put(&to, "b.txt", "own\n");
    put(&to, ".sc-visibility", RULES);
    commit(&to, None, false).unwrap();
    let import = |v| r.import_git(&from, &ImportOpts::default(), &by(false), v);
    import(Some(&t.full)).unwrap();
    let was = r.resolve("side").unwrap();
    fs::remove_file(from.join("x.bin")).unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-qm", "two"]);
    let no = import(None).unwrap_err();
    let sha = git(&["rev-parse", "HEAD"]);
    assert!(
        matches!(&no, RepoError::ImportWouldLose(c) if *c == sha),
        "{no}"
    );
    assert!(!no.to_string().contains("--skip-private"), "{no}");
    assert_eq!(r.resolve("side").unwrap(), was);
    import(Some(&t.full)).unwrap();
    assert_ne!(r.resolve("side").unwrap(), was);
}

/// Both sides changed a line of a public file. Somebody without the key can
/// begin that merge, settle the line and end it, or go back, also where nobody
/// with the key ever looked: the private files are those of the side that
/// changed any. Where both did, only the key ends it, so it does not begin.
#[test]
fn u36_a_public_clash_is_settled_without_the_key() {
    for case in 0..32u32 {
        let on = |i: u32| case & (1 << i) != 0;
        let (looked, changes, own) = (on(0), [on(1), on(2)], on(3));
        let how = format!("looked {looked}, ours and theirs changed {changes:?}, own vault {own}");
        let t = Two::new(&["x.bin", "y.bin"]);
        t.ada().create_branch("side", None, &by(false)).unwrap();
        for (side, (branch, gone)) in [("main", "x.bin"), ("side", "y.bin")].iter().enumerate() {
            t.ada_on(branch);
            if changes[side] {
                fs::remove_file(t.ada.join(gone)).unwrap();
            }
            t.ada_commits(&[("a.txt", &format!("{branch}\n"))]);
        }
        t.ada_on("main");
        t.clone(None);
        let r = t.bob();
        if looked {
            for b in ["main", "side"] {
                let id = r.resolve(b).unwrap();
                for id in r.log(&id, 2).unwrap().into_iter().map(|c| c.0) {
                    let _ = r.read_file(&id, "x.bin", Some(&t.full));
                }
            }
        }
        let (head, v) = (t.head(), own.then_some(&t.own));
        let told = r.merge_preview("side", v).unwrap().outcome;
        let did = r.merge("side", &by(on(4)), v);
        let blocked = changes == [true, true] || (looked && changes != [false, false]);
        match did {
            Ok(m) => {
                assert_eq!((m.outcome, told), ("conflicts", "would-conflict"), "{how}");
                if changes == [true, true] {
                    // (All lists are here, so nothing is out of sight.)
                    assert!(looked, "{how}");
                    r.merge_abort(v).unwrap();
                    assert_eq!(t.head(), head, "{how}");
                    continue;
                }
                let c = &m.details[0];
                assert_eq!(
                    (&*c.path, c.ours_by.len(), c.theirs_by.len()),
                    ("a.txt", 1, 1)
                );
            }
            Err(e) => {
                assert!(blocked, "{how}: {e}");
                assert!(r.merging().is_none(), "{how}");
                assert_eq!(t.head(), head, "{how}");
                continue;
            }
        }
        r.merge_abort(v).unwrap();
        assert!(r.status().unwrap().is_empty(), "{how}");
        r.merge("side", &by(on(4)), v).unwrap();
        r.resolve_conflict("a.txt", Take::Theirs, v).unwrap();
        let id = commit(&t.bob, v, true).unwrap();
        let mut left = set(&["x.bin", "y.bin"]);
        for (side, gone) in ["x.bin", "y.bin"].iter().enumerate() {
            if changes[side] {
                left.remove(gone);
            }
        }
        assert_eq!(t.truth(&id), Some(left.clone()), "{how}");
        // Nor does the next commit with the key delete any.
        put(&t.bob, "b.txt", "next\n");
        let id = commit(&t.bob, Some(&t.full), false).unwrap();
        assert_eq!(t.truth(&id), Some(left), "{how}");
    }
}

/// Both sides have the same new private files: theirs took those of a commit of
/// ours over. Then no one's are lost, so a public clash is settled without the
/// key here too.
#[test]
fn u40_the_same_private_files_on_both_sides_are_no_clash() {
    let t = Two::new(&["x.bin", "y.bin"]);
    t.ada().create_branch("side", None, &by(false)).unwrap();
    fs::remove_file(t.ada.join("x.bin")).unwrap();
    let ours = t.ada_commits(&[("a.txt", "main\n")]);
    t.ada_on("side");
    t.ada_commits(&[("a.txt", "side\n")]);
    t.ada()
        .restore_private(Some(&ours), &by(false), &t.hers)
        .unwrap();
    t.hand_over(true);
    t.ada_on("main");
    t.clone(None);
    let r = t.bob();
    let token = |b: &str| {
        r.log(&r.resolve(b).unwrap(), 1).unwrap()[0]
            .1
            .private
            .clone()
    };
    assert_eq!(token("main"), token("side"));
    let m = r.merge("side", &by(false), None).unwrap();
    assert_eq!(m.outcome, "conflicts");
    r.resolve_conflict("a.txt", Take::Theirs, None).unwrap();
    let id = commit(&t.bob, None, true).unwrap();
    assert_eq!(t.truth(&id), Some(set(&["y.bin"])));
}

/// One side made a file private that the other changed or deleted. Without the
/// key that looks like deleted there, so nothing is said about it, and no merge
/// begins. Nor does one where that is known, but not who did it.
#[test]
fn u37_made_private_there_is_not_called_deleted() {
    for case in 0..16u32 {
        let on = |i: u32| case & (1 << i) != 0;
        let (private, looked, theirs, gone) = (on(0), on(1), on(2), on(3));
        if gone && !(private && looked) {
            continue; // Deleted on both sides, as far as is known here.
        }
        let how = format!("private {private} looked {looked} theirs {theirs} gone {gone}");
        let (its, others) = if theirs {
            ("side", "main")
        } else {
            ("main", "side")
        };
        let t = Two::new(&["x.bin"]);
        t.ada().create_branch("side", None, &by(false)).unwrap();
        t.ada_on(others);
        if gone {
            fs::remove_file(t.ada.join("a.txt")).unwrap();
            t.ada_commits(&[]);
        } else {
            t.ada_commits(&[("a.txt", "others\n")]);
        }
        t.ada_on(its);
        if private {
            t.ada_commits(&[(".sc-visibility", &format!("{RULES}private /a.txt\n"))]);
            t.ada_commits(&[("a.txt", "its\n")]);
        } else {
            fs::remove_file(t.ada.join("a.txt")).unwrap();
            t.ada_commits(&[]);
        }
        t.ada_on("main");
        t.clone(None);
        let r = t.bob();
        if looked {
            for b in ["main", "side"] {
                let id = r.resolve(b).unwrap();
                r.read_file(&id, "x.bin", Some(&t.full)).unwrap();
            }
        }
        let told = r.merge_preview("side", None).unwrap().outcome;
        let did = r.merge("side", &by(false), None);
        if private {
            assert_eq!(told, "needs-vault", "{how}: {did:?}");
            assert!(matches!(did, Err(RepoError::OnlyInVault)), "{how}: {did:?}");
            assert!(r.merging().is_none(), "{how}");
        } else {
            let did = did.unwrap().outcome;
            assert_eq!((told, did), ("would-conflict", "conflicts"), "{how}");
        }
    }
}

/// Two files clash. That one of them is public on both sides says nothing about
/// the other, which one side made private: each is asked about, whichever comes
/// first. With both public the merge begins, and both are there to settle.
#[test]
fn u38_every_clash_is_asked_about_not_one_of_them() {
    for case in 0..8u32 {
        let on = |i: u32| case & (1 << i) != 0;
        let (private, theirs, last) = (on(0), on(1), on(2));
        // The other one comes before or after it by name.
        let other = if last { "0.txt" } else { "z.txt" };
        let how = format!("private {private} theirs {theirs}, beside {other}");
        let (its, others) = if theirs {
            ("side", "main")
        } else {
            ("main", "side")
        };
        let t = Two::new(&["x.bin"]);
        t.ada_commits(&[(other, "base\n")]);
        t.ada().create_branch("side", None, &by(false)).unwrap();
        for branch in [others, its] {
            t.ada_on(branch);
            if private && branch == its {
                t.ada_commits(&[(".sc-visibility", &format!("{RULES}private /a.txt\n"))]);
            }
            let said = format!("{branch}\n");
            t.ada_commits(&[("a.txt", &said), (other, &said)]);
        }
        t.ada_on("main");
        t.clone(None);
        let (r, head) = (t.bob(), t.head());
        let told = r.merge_preview("side", None).unwrap();
        let did = r.merge("side", &by(false), None);
        assert_eq!(t.head(), head, "{how}");
        if private {
            assert_eq!(told.outcome, "needs-vault", "{how}");
            assert!(matches!(did, Err(RepoError::OnlyInVault)), "{how}: {did:?}");
            assert!(r.merging().is_none(), "{how}");
            assert!(r.status().unwrap().is_empty(), "{how}");
        } else {
            let did = did.unwrap();
            assert_eq!((told.outcome, did.outcome), ("would-conflict", "conflicts"));
            let clash: BTreeSet<_> = did.details.iter().map(|c| &*c.path).collect();
            assert_eq!(clash, set(&["a.txt", other]), "{how}");
        }
    }
}

/// What somebody with the key only looked at says no more than that under
/// another commit with the same private files.
#[test]
fn u41_a_list_that_another_commit_takes_over_says_as_much() {
    let t = Two::new(&["x.bin", "y.bin"]);
    t.clone(None);
    let (r, first) = (t.bob(), t.head());
    put(&t.bob, "a.txt", "bob\n");
    let second = commit(&t.bob, None, true).unwrap();
    r.read_file(&second, "x.bin", Some(&t.full)).unwrap();
    // The first has the same, and is asked for without the key.
    r.read_file(&first, "x.bin", None).unwrap_err();
    r.undo(&by(false), None).unwrap();
    t.forget_the_note();
    put(&t.bob, "b.txt", "next\n");
    let id = commit(&t.bob, Some(&t.full), false).unwrap();
    assert_eq!(t.truth(&id), Some(set(&["x.bin", "y.bin"])));
}

/// The same for theirs, looked at while a merge waits that was worked out
/// without them.
#[test]
fn u42_a_merge_without_the_private_files_does_not_say_that_they_came() {
    let t = Two::new(&["x.bin", "y.bin"]);
    t.ada().create_branch("side", None, &by(false)).unwrap();
    t.ada_commits(&[("a.txt", "main\n")]);
    t.ada_on("side");
    let theirs = t.ada_commits(&[("a.txt", "side\n"), ("x.bin", "\0changed\n")]);
    t.ada_on("main");
    t.clone(None);
    let r = t.bob();
    assert_eq!(
        r.merge("side", &by(false), None).unwrap().outcome,
        "conflicts"
    );
    r.read_file(&theirs, "x.bin", Some(&t.full)).unwrap();
    r.resolve_conflict("a.txt", Take::Theirs, None).unwrap();
    commit(&t.bob, None, true).unwrap();
    t.forget_the_note();
    put(&t.bob, "b.txt", "next\n");
    let id = commit(&t.bob, Some(&t.full), false).unwrap();
    assert_eq!(t.truth(&id), Some(set(&["x.bin", "y.bin"])));
}
