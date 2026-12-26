//! Removing a branch and bringing it back (docs/design.md, "Removing a
//! branch"): what stays, who may, and what never goes.

use sc::repo::{By, CommitOpts, Removed, Repo, RepoError, SEALED};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

struct Env {
    _d: tempfile::TempDir,
    top: PathBuf,
    /// The shared repository.
    hub: Repo,
    /// ann's copy, on `main`.
    ann: Repo,
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        ..By::default()
    }
}

fn agent(a: &str, p: &str) -> By {
    By {
        agent: Some(a.into()),
        model: Some("m".into()),
        ..person(p)
    }
}

fn put(r: &Repo, p: &str, s: &str) {
    let f = r.root().join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}

fn commit(r: &Repo, by: &By) -> String {
    let o = CommitOpts {
        message: "m".into(),
        by: by.clone(),
        ..Default::default()
    };
    r.commit(&o, None).unwrap().id
}

impl Env {
    /// With `rules` on `main`.
    fn new(rules: &str) -> Env {
        let d = tempfile::tempdir().unwrap();
        let top = fs::canonicalize(d.path()).unwrap();
        for n in ["hub", "ann"] {
            fs::create_dir(top.join(n)).unwrap();
        }
        let hub = Repo::init_bare(&top.join("hub"), None).unwrap();
        let ann = Repo::init(&top.join("ann")).unwrap();
        put(&ann, ".sc-visibility", "public **\n");
        put(&ann, "a.txt", "a\n");
        if !rules.is_empty() {
            put(&ann, ".sc-governance", rules);
        }
        commit(&ann, &person("ann"));
        ann.push(hub.root(), "main", &person("ann"), None, None)
            .unwrap();
        ann.set_remote(hub.root()).unwrap();
        let hub = Repo::open(hub.root()).unwrap();
        Env {
            _d: d,
            top,
            hub,
            ann,
        }
    }

    /// Pushes a branch with one commit by `by` that writes `file`.
    fn branch(&self, name: &str, file: &str, by: &By) -> String {
        let r = &self.ann;
        r.switch("main", None, false, by).unwrap();
        r.switch(name, None, true, by).unwrap();
        put(r, file, &format!("{name}\n"));
        let tip = commit(r, by);
        r.push(self.hub.root(), name, by, None, None).unwrap();
        r.switch("main", None, false, by).unwrap();
        tip
    }

    /// Why the shared repository keeps `name`; nothing of it may change.
    fn kept(&self, name: &str, others: bool, by: &By) -> String {
        let was = files(self.hub.root());
        let r = self.hub.remove_branch(name, None, others, by, None);
        assert!(files(self.hub.root()) == was, "{name}: something changed");
        r.unwrap_err().to_string()
    }
}

/// What lasts of a repository: every file in `.sc` but caches and locks.
fn files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let at = root.join(".sc");
    let mut dirs = vec![at.clone()];
    let mut all = Vec::new();
    while let Some(d) = dirs.pop() {
        for e in fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else if !p.starts_with(at.join("local")) && !p.ends_with("lock") {
                all.push((p.clone(), fs::read(p).unwrap()));
            }
        }
    }
    all.sort();
    all
}

fn has(r: &Repo, branch: &str) -> bool {
    r.branches().unwrap().contains_key(branch)
}

/// Only the name goes: the journal says where the branch was, whoever has the
/// repository can name that commit, and the branch comes back whole.
#[test]
fn t420_what_a_removed_branch_had_is_named_and_comes_back() {
    let e = Env::new("");
    let ann = person("ann");
    let tip = e.branch("work", "b.txt", &ann);
    for r in [&e.ann, &e.hub] {
        let one = Removed {
            branch: "work".into(),
            tip: tip.clone(),
            only_there: 1,
        };
        assert_eq!(
            r.remove_branch("work", None, true, &ann, None).unwrap(),
            one
        );
        assert!(!has(r, "work"));
        let last = r.journal_entries().unwrap().pop().unwrap();
        assert_eq!((&*last.action, &*last.branch), ("remove", "work"));
        assert_eq!(
            (last.old.as_ref(), last.new, last.by),
            (Some(&tip), None, ann.clone())
        );
        assert!(r.audit().unwrap().ok);
        // It has a name still, and all that belongs to it.
        assert_eq!(r.resolve(&tip[..12]).unwrap(), tip);
        assert_eq!(r.read_file(&tip, "b.txt", None).unwrap(), b"work\n");
        assert!(r.fsck().unwrap().is_empty());
        // Nobody can take it for one that never was: it is said once more to
        // who asked and got no answer, and to nobody else.
        let again = r.remove_branch("work", Some(&tip), true, &ann, None);
        assert_eq!(again.unwrap(), one);
        for (by, tip) in [(person("bob"), Some(&*tip)), (ann.clone(), None)] {
            let r = r.remove_branch("work", tip, true, &by, None);
            assert!(r.unwrap_err().to_string().contains("no branch named"));
        }
        // Back, also when that is asked twice.
        for _ in 0..2 {
            assert_eq!(r.restore_branch("work", &ann, None).unwrap(), one);
            assert_eq!(r.branches().unwrap()["work"], tip);
        }
        assert!(r.audit().unwrap().ok && r.fsck().unwrap().is_empty());
        let r = r.restore_branch("never", &ann, None);
        assert!(r.unwrap_err().to_string().contains("was removed here"));
    }
    // One whose commits are elsewhere takes nothing along.
    e.ann.create_branch("same", None, &ann).unwrap();
    let r = e.ann.remove_branch("same", None, true, &ann, None).unwrap();
    assert_eq!(r.only_there, 0);
    // A new branch of the name is not overwritten.
    e.ann.remove_branch("work", None, true, &ann, None).unwrap();
    e.ann.create_branch("work", None, &ann).unwrap();
    let r = e.ann.restore_branch("work", &ann, None);
    assert!(r.unwrap_err().to_string().contains("there is a branch"));
}

/// A name that was removed twice, each time somewhere else: the last end comes
/// back, unless the other one is asked for.
#[test]
fn t420_each_end_of_a_name_comes_back_by_its_commit() {
    let e = Env::new("");
    let (ann, bob, hub) = (person("ann"), person("bob"), &e.hub);
    let back = |at: Option<&str>| hub.restore_branch_at("work", at, &ann, None);
    let one = e.branch("work", "b.txt", &ann);
    let no = back(Some(&one)).unwrap_err().to_string();
    assert!(no.contains("there is a branch"), "{no}");
    hub.remove_branch("work", None, true, &bob, None).unwrap();
    assert!(hub.other_ends("work", &one).unwrap().is_empty());
    e.ann.remove_branch("work", None, true, &ann, None).unwrap();
    let two = e.branch("work", "c.txt", &ann);
    hub.remove_branch("work", None, true, &ann, None).unwrap();
    // As before, and with a word about the other one.
    assert_eq!(hub.restore_branch("work", &ann, None).unwrap().tip, two);
    let ends = hub.other_ends("work", &two).unwrap();
    assert_eq!(ends.len(), 1);
    assert_eq!((&*ends[0].tip, &*ends[0].by), (&*one, "bob"));
    // One that is there stays as it is.
    let no = back(Some(&one[..12])).unwrap_err().to_string();
    assert!(no.contains("there is a branch"), "{no}");
    assert_eq!(back(Some(&two[..12])).unwrap().tip, two);
    hub.remove_branch("work", None, true, &ann, None).unwrap();
    for (at, why) in [
        (&one[..11], "too short"),
        ("", "too short"),
        ("000000000000", "names no end"),
        (&hub.branches().unwrap()["main"].clone(), "names no end"),
    ] {
        let no = back(Some(at)).unwrap_err().to_string();
        assert!(no.contains(why) && !has(hub, "work"), "{at}: {no}");
    }
    assert_eq!(back(Some(&one.to_uppercase()[..12])).unwrap().tip, one);
    assert_eq!(hub.branches().unwrap()["work"], one);
    // Twice at the same commit is one end.
    for _ in 0..2 {
        hub.remove_branch("work", None, true, &ann, None).unwrap();
        back(Some(&one)).unwrap();
    }
    assert_eq!(hub.other_ends("work", &one).unwrap().len(), 1);
    assert!(hub.audit().unwrap().ok && hub.fsck().unwrap().is_empty());
}

/// It moved since whoever asks looked: what came is not taken along.
#[test]
fn t420_a_branch_that_moved_is_not_removed_by_who_knows_it_as_it_was() {
    let e = Env::new("");
    let (ann, hub) = (person("ann"), &e.hub);
    let old = e.branch("work", "b.txt", &ann);
    e.ann.switch("work", None, false, &ann).unwrap();
    put(&e.ann, "c.txt", "c");
    let new = commit(&e.ann, &ann);
    e.ann.push(hub.root(), "work", &ann, None, None).unwrap();
    for tip in [&*old, &"0".repeat(64), "x"] {
        let r = hub.remove_branch("work", Some(tip), true, &ann, None);
        assert!(matches!(r, Err(RepoError::Behind(_))), "{r:?}");
    }
    assert_eq!(hub.branches().unwrap()["work"], new);
    // And who never saw its commits has to say which one they mean.
    let bob = e.top.join("bob");
    fs::create_dir(&bob).unwrap();
    let bob = Repo::init(&bob).unwrap();
    assert!(bob.knows_tip("work", &new, None).is_err());
    assert!(bob.knows_tip("work", &new, Some(&old[..12])).is_err());
    assert!(bob.knows_tip("work", &new, Some(&new[..6])).is_err());
    bob.knows_tip("work", &new, Some(&new[..12])).unwrap();
    e.ann.knows_tip("work", &new, None).unwrap();
}

/// What nobody may take away, and what a rule keeps.
#[test]
fn t420_what_moving_a_branch_would_need_removing_it_needs() {
    let key = sc::gov::public_key_hex(&sc::crypto::Key::generate().unwrap()).unwrap();
    let rules = format!(
        "branch release\nprotect a.txt\napprover carol {key}\nfreeze ice 2020-01-01 2099-01-01\n"
    );
    let e = Env::new("");
    let ann = person("ann");
    e.branch("release", "b.txt", &ann);
    e.branch("ice", "c.txt", &ann);
    // One whose own rules keep a name from being used.
    e.ann.switch("cold", None, true, &ann).unwrap();
    put(
        &e.ann,
        ".sc-governance",
        "freeze other 2020-01-01 2099-01-01\n",
    );
    commit(&e.ann, &ann);
    e.ann.push(e.hub.root(), "cold", &ann, None, None).unwrap();
    e.ann.switch("main", None, false, &ann).unwrap();
    assert!(e.kept("cold", true, &ann).contains("freeze other"));
    // The rules come to `main` when the branches are there already.
    put(&e.ann, ".sc-governance", &rules);
    commit(&e.ann, &ann);
    e.ann.push(e.hub.root(), "main", &ann, None, None).unwrap();
    assert!(
        e.kept("release", true, &ann)
            .contains("release is protected")
    );
    assert!(e.kept("ice", true, &ann).contains("ice is frozen"));
    assert!(e.kept("main", true, &ann).contains("main stays"));
    assert!(e.kept("nope", true, &ann).contains("no branch named"));
    assert!(e.kept("../x", true, &ann).contains("invalid branch name"));
    // A hold on `main` holds them all.
    let e = Env::new("hold\n");
    e.branch("work", "b.txt", &ann);
    assert!(e.kept("work", true, &ann).contains("legal hold"));

    // The current branch, the only one, and the one that is `sc`'s own.
    let e = Env::new("");
    let r = e.ann.remove_branch("main", None, true, &ann, None);
    assert!(r.unwrap_err().to_string().contains("main stays"));
    e.ann.switch("work", None, true, &ann).unwrap();
    let r = e.ann.remove_branch("work", None, true, &ann, None);
    assert!(r.unwrap_err().to_string().contains("you are on work"));
    let mut names = e.ann.branches().unwrap();
    names.insert(SEALED.into(), names["main"].clone());
    let refs = serde_json::json!({ "head": "gone", "branches": names });
    fs::write(e.ann.root().join(".sc/refs.json"), refs.to_string()).unwrap();
    let r = e.ann.remove_branch(SEALED, None, true, &ann, None);
    assert!(r.unwrap_err().to_string().contains("sc` alone"));
    let refs = serde_json::json!({ "head": "gone", "branches": {
        "work": names["main"], SEALED: names["main"] } });
    fs::write(e.ann.root().join(".sc/refs.json"), refs.to_string()).unwrap();
    let r = e.ann.remove_branch("work", None, true, &ann, None);
    assert!(r.unwrap_err().to_string().contains("the only branch"));
}

/// Whose work goes out of sight decides who may do it.
#[test]
fn t420_work_of_others_is_not_an_agents_to_remove_nor_everybodys() {
    let e = Env::new("");
    let (ann, bot, bob) = (person("ann"), agent("bot", "ann"), person("bob"));
    let hub = &e.hub;
    e.branch("hers", "b.txt", &ann);
    e.branch("its", "c.txt", &bot);
    // Neither its own person's, nor another agent's, whatever it is told it may.
    for by in [&bot, &agent("other", "ann"), &agent("bot", "bob")] {
        assert!(e.kept("hers", true, by).contains("on no other branch"));
    }
    assert!(
        e.kept("its", true, &agent("other", "ann"))
            .contains("by bot")
    );
    assert!(e.kept("hers", false, &bob).contains("admin rights"));
    hub.remove_branch("its", None, false, &bot, None).unwrap();
    hub.restore_branch("its", &bot, None).unwrap();
    // A person's agents are theirs.
    hub.remove_branch("its", None, false, &ann, None).unwrap();
    // Nothing of a branch that is part of another one goes out of sight.
    e.ann.create_branch("junk", None, &bob).unwrap();
    e.ann.push(hub.root(), "junk", &bob, None, None).unwrap();
    hub.remove_branch("junk", None, false, &bot, None).unwrap();
    // With admin rights a person removes what others left.
    hub.remove_branch("hers", None, true, &bob, None).unwrap();
    // What people keep to themselves an agent does not take away either.
    e.branch("ships", "deploy/x", &bot);
    put(&e.ann, ".sc-governance", "agent-deny * deploy/**\n");
    commit(&e.ann, &ann);
    e.ann.push(hub.root(), "main", &ann, None, None).unwrap();
    assert!(e.kept("ships", false, &bot).contains("reserve for people"));
    hub.remove_branch("ships", None, false, &ann, None).unwrap();
}

/// The file somebody holds a lock on may be on that branch.
#[test]
fn t420_a_lock_keeps_the_branch_that_changed_the_file() {
    let e = Env::new("");
    let (ann, bob) = (person("ann"), person("bob"));
    e.branch("work", "art/hero.txt", &ann);
    let file = ["art/hero.txt".to_string()];
    e.hub.take_locks(&file, "", &ann).unwrap();
    assert!(e.kept("work", true, &bob).contains("ann has locked"));
    // Her own she may, and so does he once it is free.
    e.hub.remove_branch("work", None, true, &ann, None).unwrap();
    e.hub.restore_branch("work", &ann, None).unwrap();
    e.hub.unlock_files(&file, &ann, None).unwrap();
    e.hub.remove_branch("work", None, true, &bob, None).unwrap();
}

/// A branch that waits to land stays until it is out of the line.
#[test]
fn t420_what_waits_to_land_stays() {
    let e = Env::new("branch main\ncheck ok true\n");
    let ann = person("ann");
    e.branch("work", "b.txt", &ann);
    let q = e
        .ann
        .queue_add("work", "main", "", &ann, None, None)
        .unwrap();
    assert!(e.kept("work", true, &ann).contains("landing queue"));
    e.hub.queue_remove(q.id, &ann).unwrap();
    e.hub.remove_branch("work", None, true, &ann, None).unwrap();
    let r = e.hub.queue_put("work", &q.commit, "main", "", &ann, None);
    assert!(r.unwrap_err().to_string().contains("push it first"));
}

/// Killed between its two writes: the journal has it, the list of branches
/// not. The branch is there and works, and it can be asked again.
#[test]
fn t420_a_removal_that_was_killed_halfway_is_asked_again() {
    let e = Env::new("");
    let (ann, hub) = (person("ann"), &e.hub);
    let tip = e.branch("work", "b.txt", &ann);
    let refs = hub.root().join(".sc/refs.json");
    let was = fs::read(&refs).unwrap();
    hub.remove_branch("work", None, true, &ann, None).unwrap();
    fs::write(&refs, was).unwrap();
    assert!(hub.audit().unwrap().ok && hub.fsck().unwrap().is_empty());
    // Bringing it back has nothing to do; and it goes on, or goes.
    assert_eq!(hub.restore_branch("work", &ann, None).unwrap().tip, tip);
    e.ann.switch("work", None, false, &ann).unwrap();
    put(&e.ann, "c.txt", "c");
    let new = commit(&e.ann, &ann);
    e.ann.push(hub.root(), "work", &ann, None, None).unwrap();
    let r = hub.restore_branch("work", &ann, None);
    assert!(r.is_err(), "not back to before the push");
    hub.remove_branch("work", Some(&new), true, &ann, None)
        .unwrap();
    assert_eq!(hub.restore_branch("work", &ann, None).unwrap().tip, new);
    assert!(hub.audit().unwrap().ok);
}

/// Somebody pushes to a branch while it is removed again and again: every
/// commit that was taken is on it, or in the journal as what was removed.
#[test]
fn t420_a_push_and_a_removal_at_once_lose_nothing() {
    let e = Env::new("");
    let (ann, hub) = (person("ann"), &e.hub);
    e.branch("work", "b.txt", &ann);
    e.ann.switch("work", None, false, &ann).unwrap();
    let (over, removed) = (AtomicBool::new(false), AtomicBool::new(false));
    let pushed: Vec<String> = std::thread::scope(|s| {
        s.spawn(|| {
            let hub = Repo::open(hub.root()).unwrap();
            while !over.load(SeqCst) {
                let tip = hub.branches().unwrap().remove("work");
                let Some(tip) = tip else { continue };
                match hub.remove_branch("work", Some(&tip), true, &person("bob"), None) {
                    Ok(_) => removed.store(true, SeqCst),
                    Err(RepoError::Behind(_)) => {}
                    Err(e) => panic!("{e}"),
                }
            }
        });
        let mut all = Vec::new();
        while all.len() < 10 || !removed.load(SeqCst) {
            put(&e.ann, "b.txt", &format!("{}\n", all.len()));
            all.push(commit(&e.ann, &ann));
            e.ann.push(hub.root(), "work", &ann, None, None).unwrap();
        }
        over.store(true, SeqCst);
        all
    });
    let last = pushed.last().unwrap();
    if !has(hub, "work") {
        assert_eq!(hub.restore_branch("work", &ann, None).unwrap().tip, *last);
    }
    let log = hub.log(&hub.branches().unwrap()["work"], 1000).unwrap();
    assert!(pushed.iter().all(|c| log.iter().any(|(id, _)| id == c)));
    assert!(hub.audit().unwrap().ok && hub.fsck().unwrap().is_empty());
}

/// Branches come and go without end: what is kept of them is the journal,
/// not a list that everybody reads each time.
#[test]
fn t420_removed_branches_take_no_room_in_the_list() {
    let e = Env::new("");
    let ann = person("ann");
    let size = || {
        fs::metadata(e.hub.root().join(".sc/refs.json"))
            .unwrap()
            .len()
    };
    let was = size();
    for n in 0..5 {
        let name = format!("work-{n}");
        e.branch(&name, "b.txt", &ann);
        e.hub.remove_branch(&name, None, true, &ann, None).unwrap();
        assert_eq!(size(), was);
    }
    // One that changed what is public is remembered, for what comes later.
    e.ann.switch("shut", None, true, &ann).unwrap();
    put(&e.ann, ".sc-visibility", "public **\nprivate plans/**\n");
    commit(&e.ann, &ann);
    e.ann.push(e.hub.root(), "shut", &ann, None, None).unwrap();
    e.hub.remove_branch("shut", None, true, &ann, None).unwrap();
    assert!(size() > was);
}
