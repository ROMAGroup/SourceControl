//! Guards of approvals, branches, sharing and file locks (T46, T52, T63,
//! T67, T68, T70, T117, T118, T120, T124, T127) that no other test noticed
//! when they were taken out. Hostile history is written by hand, as a client
//! that skips its own checks would send it.

use sc::crypto::{self, Key};
use sc::gov;
use sc::merge::Take;
use sc::repo::{By, CommitOpts, Repo, RepoError, SyncResult};
use sc::vault::Vault;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

struct Env {
    d: tempfile::TempDir,
    root: PathBuf,
    repo: Repo,
}

/// A repository with `rules` as its `.sc-governance` and one commit on
/// `main`.
fn env(rules: &str) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    put(&root, ".sc-visibility", "public **\n");
    if !rules.is_empty() {
        put(&root, ".sc-governance", rules);
    }
    put(&root, "a.txt", "1\n");
    commit(&repo, "init", person("root"));
    Env { d, root, repo }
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

fn agent(a: &str, p: &str) -> By {
    By {
        agent: Some(a.into()),
        ..person(p)
    }
}

fn try_commit(r: &Repo, msg: &str, by: By) -> Result<String, RepoError> {
    let opts = CommitOpts {
        message: msg.into(),
        by,
        ..Default::default()
    };
    r.commit(&opts, None).map(|c| c.id)
}

fn commit(r: &Repo, msg: &str, by: By) -> String {
    try_commit(r, msg, by).unwrap()
}

/// Commits `file` on `branch`, made from here if it is new, and comes back.
fn on(e: &Env, branch: &str, file: &str, body: &str, by: By) -> String {
    let back = e.repo.current_branch().unwrap();
    let new = !e.repo.branches().unwrap().contains_key(branch);
    e.repo.switch(branch, None, new, &person("p")).unwrap();
    put(&e.root, file, body);
    let id = commit(&e.repo, file, by);
    e.repo.switch(&back, None, false, &person("p")).unwrap();
    id
}

fn hub(e: &Env) -> PathBuf {
    let h = e.d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    push(e, &h, "main").unwrap();
    h
}

fn push(e: &Env, to: &Path, b: &str) -> Result<SyncResult, RepoError> {
    e.repo.push(to, b, &person("p"), None, None)
}

fn tip(root: &Path, b: &str) -> Option<String> {
    let r = Repo::open(root).unwrap();
    r.branches().unwrap().get(b).cloned()
}

/// Points a branch at a commit by hand.
fn set_ref(root: &Path, b: &str, id: &str) {
    let p = root.join(".sc/refs.json");
    let mut refs: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"][b] = id.into();
    fs::write(&p, refs.to_string()).unwrap();
}

/// What lasts of a repository: every file in `.sc` but caches and locks.
fn lasting(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let at = root.join(".sc");
    let (mut dirs, mut all) = (vec![at.clone()], Vec::new());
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

/// Between two directories too: whatever the reason, a refused push leaves no
/// file, approval or private file in the shared one.
#[test]
fn t423_a_refused_push_to_a_directory_leaves_nothing_there() {
    let key = Key::generate().unwrap();
    let public = gov::public_key_hex(&key).unwrap();
    let e = env(&format!(
        "branch main\nprotect core/\napprover carol {public}\n"
    ));
    let h = hub(&e);
    let refused = |from: &str, to: &str, why: &str| {
        let was = lasting(&h);
        let back = tip(&e.root, to);
        set_ref(&e.root, to, from);
        let said = push(&e, &h, to).unwrap_err().to_string();
        assert!(said.contains(why), "{said}");
        assert!(lasting(&h) == was, "{why}: something stayed");
        if let Some(b) = back {
            set_ref(&e.root, to, &b);
        }
    };
    // Without the approval the rules ask for, but with one that says nothing.
    let core = on(&e, "core", "core/a.txt", "x\n", person("p"));
    let mallory = Key::generate().unwrap();
    (e.repo)
        .approve(&core, "main", &mallory, "mallory", false, "", &person("m"))
        .unwrap();
    refused(&core, "main", "approv");
    // A file that somebody else has locked, on a new branch.
    let locked = ["src/a.txt".to_string()];
    let far = Repo::open(&h).unwrap();
    far.take_locks(&locked, "", &person("ann")).unwrap();
    let art = on(&e, "art", "src/a.txt", "x\n", person("p"));
    refused(&art, "art", "has locked");
    far.unlock_files(&locked, &person("ann"), None).unwrap();
    // Nor does a pull that the shared repository is told to do.
    set_ref(&e.root, "main", &core);
    let was = lasting(&h);
    let r = far.pull(&e.root, "main", false, &person("p"), None, None);
    assert!(r.unwrap_err().to_string().contains("approv"));
    assert!(lasting(&h) == was, "a pull left something");
    set_ref(&e.root, "main", &tip(&h, "main").unwrap());

    // The branch moved meanwhile.
    let other = on(&e, "other", "b.txt", "x\n", person("p"));
    let e2 = e.d.path().join("e2");
    let (two, _) = Repo::clone_from(&h, &e2, &person("q"), None, None).unwrap();
    put(&e2, "c.txt", "c\n");
    commit(&two, "c", person("q"));
    two.push(&h, "main", &person("q"), None, None).unwrap();
    refused(&other, "main", "Pull first");

    // What it needs may come in the same push, and then it lands.
    push(&e, &h, "core").unwrap();
    e.repo
        .pull(&h, "main", false, &person("p"), None, None)
        .unwrap();
    (e.repo)
        .approve(&core, "main", &key, "carol", false, "", &person("carol"))
        .unwrap();
    e.repo.merge("core", &person("p"), None).unwrap();
    assert_eq!(push(&e, &h, "main").unwrap().outcome, "pushed");
}

/// The same with a vault on both sides: what is private does not go ahead of
/// the answer either.
#[test]
fn t423_a_refused_push_leaves_no_private_file_in_the_shared_vault() {
    let e = env("");
    let vault = |n: &str| Vault::init(&e.d.path().join(n), &Key::generate().unwrap()).unwrap();
    let (v, hv) = (vault("v"), vault("hv"));
    let h = e.d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    let p = person("p");
    let go = |b: &str| e.repo.push(&h, b, &p, Some(&v), Some(&hv));
    let save = |file: &str| {
        put(&e.root, file, &format!("{file}\n"));
        let opts = CommitOpts {
            message: file.into(),
            by: p.clone(),
            ..Default::default()
        };
        e.repo.commit(&opts, Some(&v)).unwrap()
    };
    put(&e.root, ".sc-visibility", "public **\nprivate plans/**\n");
    save("plans/a.txt");
    go("main").unwrap();
    let far = Repo::open(&h).unwrap();
    let locked = ["b.txt".to_string()];
    far.take_locks(&locked, "", &person("ann")).unwrap();
    put(&e.root, "plans/b.txt", "the next plan\n");
    save("b.txt");
    let (was, items) = (lasting(&h), hv.list().unwrap().len());
    assert!(matches!(go("main"), Err(RepoError::FileLocked(_))));
    assert!(lasting(&h) == was && hv.list().unwrap().len() == items);
    far.unlock_files(&locked, &person("ann"), None).unwrap();
    let done = go("main").unwrap();
    assert!(done.outcome == "pushed" && hv.list().unwrap().len() > items);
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

fn commit_of(root: &Path, parents: &[&str], tree: &str) -> String {
    let c = json!({
        "format": 3, "parents": parents, "tree": tree, "message": "m",
        "by": { "person": "p" }, "time": 9,
    });
    object(root, "commit", c.to_string().as_bytes())
}

fn tree_id(r: &Repo, commit: &str) -> String {
    r.read_commit(commit).unwrap().tree
}

fn governance<T: std::fmt::Debug>(r: Result<T, RepoError>, says: &str) {
    match r {
        Err(RepoError::Governance(m)) if m.contains(says) => {}
        r => panic!("{r:?}"),
    }
}

// ---- approvals ----

/// T46: each reason not to sign stands alone: an agent with a key that is
/// not the author's, the author in person, and a name that is not one.
#[test]
fn t46_each_refusal_to_approve_stands_alone() {
    let e = env("branch main\n");
    let x = on(&e, "feat", "a.txt", "2\n", person("carol"));
    let k = Key::generate().unwrap();
    let approve = |name: &str, by: By| e.repo.approve(&x, "main", &k, name, false, "", &by);
    governance(approve("ann", agent("bot", "ann")), "agents never approve");
    governance(approve("carol", person("carol")), "someone else");
    assert!(approve("an\nn", person("ann")).is_err());
    assert!(e.repo.approvals(&x).unwrap().is_empty());
    approve("ann", person("ann")).unwrap();
}

/// T46: an agent whose name is on the list of approvers is still behind its
/// own commit.
#[test]
fn t46_an_agent_listed_as_an_approver_does_not_count_for_its_own_work() {
    let k = Key::generate().unwrap();
    let pk = gov::public_key_hex(&k).unwrap();
    let e = env(&format!(
        "branch main\nprotect a.txt\napprover ann {pk}\napprover bot {pk}\n"
    ));
    let x = on(&e, "feat", "a.txt", "2\n", agent("bot", "carol"));
    let by = person("someone");
    e.repo
        .approve(&x, "main", &k, "bot", false, "", &by)
        .unwrap();
    governance(e.repo.merge("feat", &person("x"), None), "approval");
    e.repo
        .approve(&x, "main", &k, "ann", false, "", &by)
        .unwrap();
    e.repo.merge("feat", &person("x"), None).unwrap();
}

/// The evidence of a private change does not name the file.
#[test]
fn evidence_does_not_name_private_files() {
    let k = Key::generate().unwrap();
    let pk = gov::public_key_hex(&k).unwrap();
    let e = env(&format!(
        "branch main\nprotect plans/**\napprover ann {pk}\n"
    ));
    let v = Vault::init(&e.d.path().join("v"), &Key::generate().unwrap()).unwrap();
    // The rules file is what keeps `main` as it is, so start another line.
    e.repo.switch("feat", None, true, &person("p")).unwrap();
    put(&e.root, "plans/a.md", "the plan\n");
    put(&e.root, ".sc-visibility", "public **\nprivate plans/**\n");
    let opts = CommitOpts {
        message: "plan".into(),
        by: person("carol"),
        ..Default::default()
    };
    let x = e.repo.commit(&opts, Some(&v)).unwrap().id;
    e.repo
        .switch("main", Some(&v), false, &person("p"))
        .unwrap();
    e.repo
        .approve(&x, "main", &k, "ann", false, "", &person("ann"))
        .unwrap();
    e.repo.merge("feat", &person("x"), Some(&v)).unwrap();
    let ev = e.repo.evidence("main", 0, Some(&v)).unwrap();
    let said = serde_json::to_string(&ev).unwrap();
    assert!(said.contains("(private file)"), "{said}");
    assert!(!said.contains("plans/a.md"), "{said}");
}

// ---- checks ----

/// T70: what a check printed on a merged result may quote anything it read.
/// The record that travels to the shared repository leaves it out.
#[test]
fn t70_the_record_of_a_merged_result_leaves_the_output_out() {
    let e = env("branch main\ncheck t echo the-check-said-this\n");
    let one = on(&e, "one", "b.txt", "1\n", person("p"));
    let two = on(&e, "two", "c.txt", "1\n", person("p"));
    for (b, id) in [("one", &one), ("two", &two)] {
        e.repo
            .verify(id, "main", None, &person("ci"), None)
            .unwrap();
        e.repo.merge(b, &person("p"), None).unwrap();
    }
    let merged = e.repo.head().unwrap().unwrap();
    let rec = e.repo.check_records(&merged).unwrap();
    assert_eq!(rec.len(), 1);
    // Nor does it keep a hash of what they printed (T373).
    assert!(rec[0].checks.iter().all(|c| c.output_hash.is_empty()));
    for f in fs::read_dir(e.root.join(".sc/checks")).unwrap() {
        for l in fs::read_to_string(f.unwrap().path()).unwrap().lines() {
            let r: Value = serde_json::from_str(l).unwrap();
            assert_eq!(r["checks"][0]["tail"], "");
        }
    }
}

/// Code under test never sees where the vault and its key are.
#[cfg(unix)]
#[test]
fn checks_run_without_our_settings() {
    let e = env("branch main\ncheck t env > \"$OUT\"\n");
    on(&e, "feat", "b.txt", "1\n", person("p"));
    let out = e.d.path().join("seen");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .current_dir(&e.root)
        .args(["verify", "feat", "--into", "main"])
        .env_remove("SC_AGENT")
        .env("SC_PERSON", "ci")
        .env("SC_SECRET_PLACE", "/somewhere")
        .env("OUT", &out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let seen = fs::read_to_string(&out).unwrap();
    assert!(seen.contains("OUT="), "{seen}");
    assert!(!seen.lines().any(|l| l.starts_with("SC_")), "{seen}");
}

// ---- branches ----

/// T127: the branch a person is on may protect a name that neither `main`
/// nor the new branch's own commit speaks of.
#[test]
fn t127_the_current_branch_can_protect_a_new_one() {
    let e = env("");
    let first = e.repo.head().unwrap().unwrap();
    e.repo.switch("ops", None, true, &person("p")).unwrap();
    put(&e.root, ".sc-governance", "branch release\n");
    commit(&e.repo, "rules", person("p"));
    let make = |b: &str| e.repo.create_branch(b, Some(&first), &person("p"));
    governance(make("release"), "protected");
    make("other").unwrap();
}

// ---- the shared repository ----

/// Two repositories never mix, whichever way the data would go.
#[test]
fn t67_only_clones_of_one_repository_sync() {
    let e = env("");
    let h = hub(&e);
    let other = env("");
    // Not the very commit the first one has.
    put(&other.root, "b.txt", "other\n");
    commit(&other.repo, "other", person("p"));
    assert!(push(&other, &h, "main").is_err());
    assert!(other.repo.set_remote(&h).is_err());
    let r = other.repo.pull(&h, "main", true, &person("p"), None, None);
    assert!(r.is_err());
    let r = e
        .repo
        .pull(&other.root, "main", true, &person("p"), None, None);
    assert!(r.is_err());
    assert_eq!(tip(&h, "main"), tip(&e.root, "main"));
    assert_ne!(tip(&other.root, "main"), tip(&e.root, "main"));
}

/// Branches are read with their names and commits checked, so a hand-edited
/// list on either side goes no further.
#[test]
fn t68_a_branch_list_with_a_bad_name_or_commit_is_damage() {
    let e = env("");
    let h = hub(&e);
    let id = e.repo.head().unwrap().unwrap();
    let list = h.join(".sc/refs.json");
    let whole = fs::read_to_string(&list).unwrap();
    for (name, to) in [("../x", &id[..]), ("-f", &id), ("x", "../../x")] {
        set_ref(&h, name, to);
        let r = Repo::open(&h).unwrap();
        assert!(matches!(r.branches(), Err(RepoError::Corrupt(_))), "{name}");
        let r = e.repo.pull(&h, "main", false, &person("p"), None, None);
        assert!(r.is_err(), "{name}");
        fs::write(&list, &whole).unwrap();
    }
    assert!(Repo::open(&h).unwrap().branches().is_ok());
}

/// T68: every tree on the way is checked, not only the newest: history
/// that no machine can check out stays readable for nobody.
#[test]
fn t68_a_bad_tree_in_the_middle_of_a_push_is_refused() {
    let long = "n".repeat(300);
    let e = env("");
    let h = hub(&e);
    let before = tip(&h, "main").unwrap();
    let blob = object(&e.root, "blob", b"data");
    let t = |files: Value, dirs: Value| {
        let t = json!({ "files": files, "dirs": dirs }).to_string();
        object(&e.root, "tree", t.as_bytes())
    };
    let sub = t(json!({ "y": blob }), json!({}));
    for (what, bad) in [
        ("case", t(json!({ "Aa": blob, "aA": blob }), json!({}))),
        ("long file", t(json!({ &long: blob }), json!({}))),
        ("long folder", t(json!({}), json!({ &long: sub }))),
    ] {
        let c1 = commit_of(&e.root, &[&before], &bad);
        let c2 = commit_of(&e.root, &[&c1], &tree_id(&e.repo, &before));
        set_ref(&e.root, "main", &c2);
        assert!(push(&e, &h, "main").is_err(), "{what}");
        assert_eq!(tip(&h, "main").unwrap(), before, "{what}");
    }
}

/// A push into a repository somebody works in would leave their files
/// behind the branch.
#[test]
fn a_push_does_not_move_a_branch_under_a_working_folder() {
    let e = env("");
    let other = e.d.path().join("other");
    let c = Repo::clone_from(&e.root, &other, &person("q"), None, None);
    let (c, _) = c.unwrap();
    let before = c.head().unwrap();
    put(&e.root, "a.txt", "2\n");
    commit(&e.repo, "2", person("p"));
    assert!(push(&e, &other, "main").is_err());
    assert_eq!(tip(&other, "main"), before);
}

/// T67: a commit on a protected branch has at most two parents: a third
/// would bring history nobody looked at.
#[test]
fn t67_a_merge_of_three_is_refused() {
    let e = env("branch main\n");
    let h = hub(&e);
    let old = e.repo.head().unwrap().unwrap();
    let feat = on(&e, "feat", "b.txt", "1\n", person("p"));
    let stray = on(&e, "stray", "c.txt", "1\n", person("p"));
    let tree = tree_id(&e.repo, &feat);
    let three = commit_of(&e.root, &[&old, &feat, &stray], &tree);
    set_ref(&e.root, "main", &three);
    governance(push(&e, &h, "main"), "two parents");
    let two = commit_of(&e.root, &[&old, &feat], &tree);
    set_ref(&e.root, "main", &two);
    push(&e, &h, "main").unwrap();
}

/// T52, T67: under a hold the branch's own line only grows. A commit that
/// holds the old tip as its second parent rewinds that line.
#[test]
fn t52_a_hold_keeps_the_line_of_commits_at_the_remote() {
    for (rules, ok) in [("hold\n", false), ("approvals 2\n", true)] {
        let e = env(rules);
        let init = e.repo.head().unwrap().unwrap();
        put(&e.root, "a.txt", "2\n");
        let second = commit(&e.repo, "2", person("p"));
        let h = hub(&e);
        let around = commit_of(&e.root, &[&init, &second], &tree_id(&e.repo, &init));
        set_ref(&e.root, "main", &around);
        assert_eq!(push(&e, &h, "main").is_ok(), ok, "{rules}");
    }
}

/// T124: a working repository with no remote may be the shared one. Neither
/// a held branch, nor one the current branch's rules name, is replaced.
#[test]
fn t124_take_remote_keeps_a_held_or_named_branch() {
    for (case, ok) in [("hold", false), ("named", false), ("free", true)] {
        let e = env("");
        let r = &e.repo;
        r.switch("dev", None, true, &person("p")).unwrap();
        if case == "hold" {
            put(&e.root, ".sc-governance", "hold\n");
        }
        put(&e.root, "a.txt", "base\n");
        commit(r, "dev", person("p"));
        r.switch("main", None, false, &person("p")).unwrap();
        r.switch("ops", None, true, &person("p")).unwrap();
        if case == "named" {
            put(&e.root, ".sc-governance", "branch dev\n");
        }
        put(&e.root, "o.txt", "1\n");
        commit(r, "ops", person("p"));
        // Another copy of the same repository with its own `dev`.
        let other = e.d.path().join("other");
        let (c, _) = Repo::clone_from(&e.root, &other, &person("q"), None, None).unwrap();
        let init = c.resolve("main").unwrap();
        let theirs = commit_of(&other, &[&init], &tree_id(&c, &init));
        set_ref(&other, "dev", &theirs);
        let before = tip(&e.root, "dev");
        assert!(r.remote().is_none());
        let done = r.pull(&other, "dev", true, &person("p"), None, None);
        assert_eq!(done.is_ok(), ok, "{case}: {done:?}");
        assert_eq!(tip(&e.root, "dev") == before, !ok, "{case}");
    }
}

/// A merge whose conflicts are settled leaves clean files, but it is not
/// finished: a pull under it would be recorded as part of the merge.
#[test]
fn a_pull_waits_for_the_merge_in_progress() {
    let e = env("");
    let h = hub(&e);
    let other = e.d.path().join("other");
    let (c, _) = Repo::clone_from(&h, &other, &person("q"), None, None).unwrap();
    on(&e, "side", "a.txt", "side\n", person("p"));
    put(&e.root, "a.txt", "main\n");
    commit(&e.repo, "2", person("p"));
    push(&e, &h, "main").unwrap();
    push(&e, &h, "side").unwrap();
    for b in ["main", "side"] {
        c.pull(&h, b, false, &person("q"), None, None).unwrap();
    }
    put(&e.root, "b.txt", "1\n");
    commit(&e.repo, "3", person("p"));
    push(&e, &h, "main").unwrap();
    let before = c.head().unwrap();
    assert_eq!(
        c.merge("side", &person("q"), None).unwrap().outcome,
        "conflicts"
    );
    assert_eq!(c.resolve_conflict("a.txt", Take::Ours, None).unwrap(), 0);
    assert!(c.status().unwrap().is_empty());
    let pull = || c.pull(&h, "main", false, &person("q"), None, None);
    assert!(pull().is_err());
    assert_eq!(c.head().unwrap(), before);
    c.merge_abort(None).unwrap();
    pull().unwrap();
}

// ---- file locks ----

fn lock(e: &Env, p: &str, by: By) -> Result<usize, RepoError> {
    e.repo
        .lock_files(&[p.to_string()], "", &by)
        .map(|l| l.len())
}

/// T117: an agent that could lock the rules files could keep people from
/// changing the rules that bind it.
#[test]
fn t117_an_agent_cannot_lock_the_rules_files() {
    let e = env("");
    for p in [".sc-visibility", ".sc-governance"] {
        assert!(lock(&e, p, agent("bot", "ann")).is_err(), "{p}");
        assert_eq!(lock(&e, p, person("ann")).unwrap(), 1);
    }
}

/// T118: a name that is public by itself but private as a folder, before
/// there is a folder, stays out of the shared repository.
#[test]
fn t118_a_name_with_private_files_beneath_cannot_be_locked() {
    let e = env("");
    put(&e.root, ".sc-visibility", "public **\nprivate plans/*\n");
    assert!(lock(&e, "plans", person("ann")).is_err());
    assert_eq!(lock(&e, "plan", person("ann")).unwrap(), 1);
}

/// T120: a table edited to name another file, or a log that leads
/// elsewhere, stops commits instead of quietly letting them through.
#[test]
fn t120_an_edited_table_or_a_linked_log_is_damage() {
    let e = env("");
    lock(&e, "a.txt", person("ann")).unwrap();
    let table = e.root.join(".sc/locks.json");
    let whole = fs::read_to_string(&table).unwrap();
    let mut t: Value = serde_json::from_str(&whole).unwrap();
    let mut l = t["locks"]["a.txt"].take();
    l["path"] = "b.txt".into();
    t["locks"] = json!({ "a.txt": l });
    fs::write(&table, t.to_string()).unwrap();
    put(&e.root, "a.txt", "2\n");
    let go = || try_commit(&e.repo, "2", person("bea"));
    assert!(matches!(go(), Err(RepoError::Corrupt(_))));
    fs::write(&table, whole).unwrap();
    assert!(matches!(go(), Err(RepoError::FileLocked(_))));
    #[cfg(unix)]
    {
        let log = e.root.join(".sc/locks.jsonl");
        let away = e.d.path().join("elsewhere");
        fs::rename(&log, &away).unwrap();
        std::os::unix::fs::symlink(&away, &log).unwrap();
        assert!(matches!(go(), Err(RepoError::Corrupt(_))));
    }
}

/// Commands with a host as the remote that never get as far as a connection.
#[test]
fn a_host_as_the_remote_says_what_is_missing() {
    let e = env("");
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
            .args(args)
            .current_dir(&e.root)
            .env("SC_PERSON", "p")
            .env_remove("SC_HOST_CA")
            .env_remove("SC_TOKEN")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.code().unwrap(), text)
    };
    // A password in the address would end up in a file.
    let (code, text) = run(&["remote", concat!("sc://ada:", "secret@host.example/game")]);
    assert!(
        code == 2 && text.contains("sc://host[:port]/name"),
        "{text}"
    );
    assert_eq!(run(&["remote", "sc://host.example/game"]).0, 0);
    // `land` and `lock` too: a queue or lock kept only here would guard nothing.
    for args in [&["push"][..], &["pull"], &["land"], &["lock", "a.txt"]] {
        let (code, text) = run(args);
        assert!(
            code == 2 && text.contains("SC_HOST_CA is not set"),
            "{text}"
        );
    }
    for file in ["locks.json", "locks.jsonl", "queue"] {
        assert!(!e.root.join(".sc").join(file).exists(), "{file}");
    }
}
