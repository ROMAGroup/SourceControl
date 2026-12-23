//! Commits made elsewhere are scanned for secrets where a branch takes them
//! in (T44): a push, a landing, a pull into the shared repository, a merge
//! that only moves the branch, and the landing queue.
//!
//! The commits are written object by object, as an `sc` would that does not
//! know the shape of the secret.

use sc::repo::{By, CommitOpts, QueueState, Repo, RepoError};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

mod older;
mod queue_common;
use older::secret;
use queue_common::{Q, agent, drain, person};

struct Lab {
    d: tempfile::TempDir,
    w: Repo,
    hub: PathBuf,
    /// What the next commit holds.
    files: BTreeMap<String, String>,
}

impl Lab {
    fn new() -> Lab {
        let d = tempfile::tempdir().unwrap();
        let (root, hub) = (d.path().join("w"), d.path().join("hub"));
        fs::create_dir(&root).unwrap();
        let w = Repo::init(&root).unwrap();
        let files = BTreeMap::from([
            (".sc-visibility".to_string(), "public **\n".to_string()),
            ("a".to_string(), "1\n".to_string()),
        ]);
        for (p, t) in &files {
            fs::write(root.join(p), t).unwrap();
        }
        let opts = CommitOpts {
            message: "start".into(),
            by: person("ann"),
            ..Default::default()
        };
        w.commit(&opts, None).unwrap();
        Repo::init_bare(&hub, None).unwrap();
        let l = Lab { d, w, hub, files };
        l.push("main").unwrap();
        l
    }

    fn at(&self, r: &Path, branch: &str) -> Option<String> {
        let r = Repo::open(r).unwrap();
        r.branches().unwrap().get(branch).cloned()
    }

    /// A commit of an older `sc` on `branch` of `root`, over these parents.
    fn older(&self, root: &Path, branch: &str, parents: &[&str]) -> String {
        self.older_as(root, branch, parents, "m")
    }

    /// The same, whose id comes before (or after) that of `other`: nothing
    /// may hang on which comes first.
    fn older_by_id(&self, branch: &str, parents: &[&str], other: &str, before: bool) -> String {
        let root = self.w.root();
        (0..)
            .map(|n| self.older_as(root, branch, parents, &format!("m{n}")))
            .find(|id| (id.as_str() < other) == before)
            .unwrap()
    }

    fn older_as(&self, root: &Path, branch: &str, parents: &[&str], message: &str) -> String {
        older::commit(root, branch, parents, &self.files, message)
    }

    fn put(&mut self, path: &str, text: &str) {
        self.files.insert(path.into(), text.into());
    }

    fn push(&self, branch: &str) -> Result<(), RepoError> {
        let by = person("ann");
        self.w.push(&self.hub, branch, &by, None, None).map(|_| ())
    }

    fn land(&self, branch: &str) -> Result<(), RepoError> {
        let (by, to) = (person("ann"), "main");
        self.w
            .land(&self.hub, branch, to, &by, None, None)
            .map(|_| ())
    }
}

/// Refused for these files, which it names and does not show.
#[track_caller]
fn refused(r: Result<(), RepoError>, names: &[&str]) -> String {
    match r {
        Err(RepoError::Secrets(why)) => {
            assert!(names.iter().all(|n| why.contains(n)), "{why}");
            assert!(!why.contains("ghp_"), "{why}");
            why
        }
        r => panic!("not refused for a secret: {r:?}"),
    }
}

/// Where the secret is in the file of that commit, as a refusal names it.
fn place(commit: &str, path: &str) -> String {
    format!("{}:{path}:1:10", &commit[..12])
}

fn holds(root: &Path, text: &str) -> bool {
    let mut full = b"sc-blob\n".to_vec();
    full.extend_from_slice(text.as_bytes());
    let id = sc::crypto::hex(blake3::hash(&full).as_bytes());
    root.join(".sc/objects")
        .join(&id[..2])
        .join(&id[2..])
        .exists()
}

#[test]
fn t44_a_push_or_a_landing_brings_no_secret_of_an_older_sc() {
    let mut l = Lab::new();
    let main = l.at(&l.hub, "main").unwrap();
    l.put("src/deep/s.py", &secret());
    let root = l.w.root().to_path_buf();
    l.older(&root, "main", &[&main]);
    l.older(&root, "b1", &[&main]);
    let tip = l.at(&root, "main").unwrap();
    let why = refused(l.push("main"), &[&place(&tip, "src/deep/s.py")]);
    assert!(why.contains("1 place(s)") && why.contains("(github-token)"));
    assert!(!why.contains("stays in the history"), "{why}");
    refused(l.push("b1"), &["src/deep/s.py"]);
    refused(l.land("b1"), &["src/deep/s.py"]);
    assert_eq!(l.at(&l.hub, "main").unwrap(), main);
    assert_eq!(l.at(&l.hub, "b1"), None);
    // Nothing of it was left there for whoever can read the folder.
    assert!(!holds(&l.hub, &secret()));
    // Without it, they go.
    l.put("src/deep/s.py", "TOKEN = os.environ[\"TOKEN\"]\n");
    l.older(&root, "b1", &[&main]);
    l.land("b1").unwrap();
}

/// What a later commit takes out is still in the history that everyone gets.
#[test]
fn t44_a_secret_taken_out_again_is_still_in_the_history() {
    let mut l = Lab::new();
    let main = l.at(&l.hub, "main").unwrap();
    let root = l.w.root().to_path_buf();
    l.put("s.py", &secret());
    let bad = l.older(&root, "main", &[&main]);
    l.put("s.py", "nothing\n");
    l.older(&root, "main", &[&bad]);
    let why = refused(l.push("main"), &[&place(&bad, "s.py")]);
    assert!(why.contains("stays in the history"), "{why}");
    // Also as the second parent of a merge.
    let side = l.at(&root, "main").unwrap();
    l.files.remove("s.py");
    l.older(&root, "main", &[&main, &side]);
    refused(l.push("main"), &["s.py", &bad[..12]]);
    assert!(!holds(&l.hub, &secret()));
}

/// A file that a new commit moved may come from another new one. (It went
/// through where the id of the one that moved it came first.)
#[test]
fn t44_a_secret_that_was_moved_in_the_next_commit_is_new_too() {
    for before in [true, false] {
        let mut l = Lab::new();
        let main = l.at(&l.hub, "main").unwrap();
        let root = l.w.root().to_path_buf();
        l.put("s.py", &secret());
        let added = l.older(&root, "b1", &[&main]);
        l.files.remove("s.py");
        l.put("dir/t.py", &secret());
        let moved = l.older_by_id("b1", &[&added], &added, before);
        refused(l.push("b1"), &["dir/t.py"]);
        // Gone again.
        l.files.remove("dir/t.py");
        l.older(&root, "main", &[&moved]);
        refused(l.push("main"), &[&place(&added, "s.py")]);
        // Taken over from a side by a merge, under another name.
        l.put("t.py", &secret());
        l.older_by_id("b2", &[&main, &added], &added, before);
        refused(l.push("b2"), &["t.py"]);
        assert!(!holds(&l.hub, &secret()));
    }
}

/// A false alarm in an old commit would keep a project out of every new
/// shared repository. A person lets that one place in, and the journal there
/// says so. An agent does not.
#[test]
fn t44_a_person_lets_one_named_place_through() {
    let mut l = Lab::new();
    let root = l.w.root().to_path_buf();
    let main = l.at(&root, "main").unwrap();
    l.put("old.py", &secret());
    let first = l.older(&root, "main", &[&main]);
    // Two in one file.
    l.put("old.py", &format!("{}# more\n{0}", secret()));
    let second = l.older(&root, "main", &[&first]);
    l.files.remove("old.py");
    // A name that looks like another's version.
    let odd = format!("old.py@{}", &first[..12]);
    l.put(&odd, &format!("{}# now\n", secret()));
    let tip = l.older(&root, "main", &[&second]);
    let hub = l.d.path().join("new");
    Repo::init_bare(&hub, None).unwrap();
    let send = |names: &[&str], by: &By| {
        let mut w = Repo::open(&root).unwrap();
        w.allow_secrets(names.iter().map(|n| n.to_string()).collect());
        w.push(&hub, "main", by, None, None).map(|_| ())
    };
    let ann = person("ann");
    let all = [
        place(&first, "old.py"),
        place(&second, "old.py"),
        format!("{}:old.py:3:10", &second[..12]),
        place(&tip, &odd),
    ];
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    let why = refused(send(&[], &ann), &all);
    assert!(why.contains("4 place(s)"), "{why}");
    // Each by its name: the others are still refused, in the same file too.
    for one in 0..all.len() {
        let mut names = all.clone();
        let left = names.remove(one);
        let why = refused(send(&names, &ann), &[left, "1 place(s)"]);
        assert!(!names.iter().any(|n| why.contains(n)), "{why}");
    }
    let r = send(&all, &agent("claude"));
    assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
    // Nor with nobody's name for the journal.
    for nobody in [By::default(), person(" ")] {
        let r = send(&all, &nobody);
        assert!(
            matches!(&r, Err(RepoError::Usage(w)) if w.contains("--person")),
            "{r:?}"
        );
    }
    // Nor one that is not refused, is not there, or is no such name. A
    // branch is none: what it holds can change after somebody looked.
    let (short, at) = (&tip[..12], |r: &str| format!("{r}:{odd}:1:10"));
    for wrong in [
        format!("{short}:a:1:1"),
        format!("{short}:nothing.py:1:10"),
        format!("{short}:{odd}:1:11"),
        format!("{short}:{odd}"),
        odd.clone(),
        at("HEAD"),
        at("main"),
        at(&tip[..8]),
    ] {
        let mut names = all.clone();
        names.push(&wrong);
        let r = send(&names, &ann);
        assert!(
            matches!(&r, Err(RepoError::Usage(w)) if w.contains(&wrong)),
            "{wrong}: {r:?}"
        );
    }
    // Another client gives a branch the name of that commit.
    l.older(&root, short, &[&main]);
    let r = send(&all, &ann);
    assert!(
        matches!(&r, Err(RepoError::Usage(w)) if w.contains("not the id")),
        "{r:?}"
    );
    let p = root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"].as_object_mut().unwrap().remove(short);
    fs::write(&p, refs.to_string()).unwrap();

    assert_eq!(l.at(&hub, "main"), None);
    assert!(!holds(&hub, &secret()));
    // A push that was refused leaves nothing let in for the next.
    let mut w = Repo::open(&root).unwrap();
    for names in [&all[1..], &[], &all] {
        w.allow_secrets(names.iter().map(|n| n.to_string()).collect());
        let r = w.push(&hub, "main", &ann, None, None).map(|_| ());
        match all.len() - names.len() {
            0 => r.unwrap(),
            n => drop(refused(r, &[&format!("{n} place(s)")])),
        }
    }
    let log = Repo::open(&hub).unwrap().journal_entries().unwrap();
    let said = &log.last().unwrap().secrets_allowed;
    assert_eq!(said.len(), all.len(), "{said:?}");
    assert!(
        all.iter().all(|n| said.iter().any(|s| s.starts_with(n))),
        "{said:?}"
    );
    assert!(!format!("{said:?}").contains("ghp_"));
    assert!(Repo::open(&hub).unwrap().audit().unwrap().ok);
    // It was for these contents only.
    l.put(&odd, &format!("{}# changed\n", secret()));
    let tip = l.older(&root, "main", &[&tip]);
    refused(send(&[], &ann), &[&place(&tip, &odd)]);
}

/// Two on one line are two, in every way to give a name its value: a yes to
/// the first says nothing of the second.
#[test]
fn t44_two_on_one_line_are_named_each() {
    // Made up, and never whole in this file.
    let (a, b) = (
        ["Tz7kQw93", "LmXv2Rb8"].concat(),
        ["Gm3fJt60", "KaEw9No7"].concat(),
    );
    for line in [
        format!("password = \"{a}\"; password2 = \"{b}\""),
        format!("{{\"password\": \"{a}\", \"client_secret\": \"{b}\"}}"),
        format!("let password: &str = \"{a}\"; let secret: &str = \"{b}\";"),
        format!("set(\"password\", \"{a}\"); set(\"api_key\", \"{b}\");"),
        format!("password = \"{a}\"; let secret: &str = \"{b}\";"),
        format!("let secret: &str = \"{a}\"; password = \"{b}\""),
        format!("x => {{ 'password' => '{a}', 'secret' => '{b}' }}"),
        format!("let password: &str = \"{a}\"; let secret = (\n    \"{b}\"\n);"),
    ] {
        let mut l = Lab::new();
        let root = l.w.root().to_path_buf();
        let main = l.at(&root, "main").unwrap();
        l.put("s.rs", &format!("{line}\n"));
        let tip = l.older(&root, "main", &[&main]);
        let send = |names: &[String]| {
            let mut w = Repo::open(&root).unwrap();
            w.allow_secrets(names.to_vec());
            w.push(&l.hub, "main", &person("ann"), None, None)
                .map(|_| ())
        };
        let why = refused(send(&[]), &["2 place(s)"]);
        let at = format!("{}:s.rs:1:", &tip[..12]);
        let names: Vec<String> = why
            .split(&[' ', '`'][..])
            .filter(|w| w.starts_with(&at))
            .take(2)
            .map(String::from)
            .collect();
        assert_ne!(names[0], names[1], "{why}");
        for (one, other) in [(0, 1), (1, 0)] {
            let why = refused(send(&names[one..=one]), &["1 place(s)", &names[other]]);
            assert!(!why.contains(&format!("{} (", names[one])), "{line}: {why}");
        }
        assert!(!why.contains(&a) && !why.contains(&b), "{why}");
        send(&names).unwrap();
    }
}

/// A file with more than a scan keeps cannot be named whole, so it stays out.
#[test]
fn t44_what_cannot_be_named_is_not_let_in() {
    let mut l = Lab::new();
    let root = l.w.root().to_path_buf();
    let main = l.at(&root, "main").unwrap();
    let n = sc::scan::MAX_FINDINGS + 2;
    l.put("s.py", &secret().repeat(n));
    let tip = l.older(&root, "main", &[&main]);
    let mut w = Repo::open(&root).unwrap();
    let names = (1..=sc::scan::MAX_FINDINGS).map(|i| format!("{}:s.py:{i}:10", &tip[..12]));
    w.allow_secrets(names.collect());
    let r = w.push(&l.hub, "main", &person("ann"), None, None);
    refused(r.map(|_| ()), &["2 more in", "s.py"]);
}

/// An older `sc` runs both sides of its own push, so the branch and its
/// commits can be on the shared repository already. `main` does not take
/// them from there: by a push, by a landing that moves it, by one that
/// merges, or by the queue.
#[test]
fn t44_a_branch_that_is_there_already_is_not_taken_over() {
    let mut l = Lab::new();
    let main = l.at(&l.hub, "main").unwrap();
    let (root, hub) = (l.w.root().to_path_buf(), l.hub.clone());
    let clean = l.files.clone();
    l.put("s.py", &secret());
    for r in [&root, &hub] {
        l.older(r, "b1", &[&main]);
    }
    l.older(&root, "main", &[&main]);
    refused(l.push("main"), &["s.py"]);
    refused(l.land("b1"), &["s.py"]);
    // `main` moved, so the shared repository would merge.
    l.files = clean;
    l.put("m", "m\n");
    let moved = l.older(&root, "b0", &[&main]);
    l.land("b0").unwrap();
    assert_eq!(l.at(&hub, "main").unwrap(), moved);
    refused(l.land("b1"), &["s.py"]);
    assert_eq!(l.at(&hub, "main").unwrap(), moved);
    // Another branch may still go on from there: it is not new.
    l.put("s.py", &secret());
    let b1 = l.at(&hub, "b1").unwrap();
    l.put("more", "more\n");
    l.older(&root, "b2", &[&b1]);
    l.push("b2").unwrap();
    // A person can let `main` take it over, by its name.
    l.older(&root, "main", &[&moved, &b1]);
    refused(l.push("main"), &["s.py"]);
    let tip = l.at(&root, "main").unwrap();
    let mut w = Repo::open(&root).unwrap();
    w.allow_secrets(vec![place(&tip, "s.py")]);
    w.push(&hub, "main", &person("ann"), None, None).unwrap();
}

/// A push that failed can leave a commit in the shared repository that is on
/// no branch there. It is as new as any, also to a clone that is behind and
/// looks for what both sides have.
#[test]
fn t44_what_a_failed_push_left_there_is_still_new() {
    let mut l = Lab::new();
    let main = l.at(&l.hub, "main").unwrap();
    let (root, hub) = (l.w.root().to_path_buf(), l.hub.clone());
    l.put("m", "someone landed\n");
    l.older(&hub, "main", &[&main]);
    l.files.remove("m");
    l.put("s.py", &secret());
    let bad = l.older(&root, "b1", &[&main]);
    assert_eq!(l.older(&hub, "gone", &[&main]), bad);
    let p = hub.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"].as_object_mut().unwrap().remove("gone");
    fs::write(&p, refs.to_string()).unwrap();
    l.files.remove("s.py");
    l.older(&root, "b1", &[&bad]);
    refused(l.push("b1"), &[&place(&bad, "s.py")]);
}

/// A protected `main` takes only merge commits, which are scanned when they
/// are made: by the client.
#[test]
fn t44_a_merge_commit_of_a_changed_client_is_scanned_too() {
    let mut q = Q::new("branch main\ncheck tests exit 0\n");
    q.branch("b1", &[("x", "x")], &person("ann"));
    q.w.switch("main", None, false, &person("ann")).unwrap();
    q.w.verify("b1", "main", None, &person("ann"), None)
        .unwrap();
    q.w.merge("b1", &person("ann"), None).unwrap();
    let (root, tip) = (q.w.root().to_path_buf(), q.tip());
    let b1 = q.w.branches().unwrap()["b1"].clone();
    let read = |p: &str| {
        let at = q.w.branches().unwrap()["main"].clone();
        let b = q.w.read_file(&at, p, None).unwrap();
        (p.to_string(), String::from_utf8(b).unwrap())
    };
    let mut l = Lab::new();
    l.files = [".sc-visibility", ".sc-governance", "start", "x"]
        .map(read)
        .into();
    l.put("s.py", &secret());
    l.older(&root, "main", &[&tip, &b1]);
    let r = q.w.push(&q.hub, "main", &person("ann"), None, None);
    refused(r.map(|_| ()), &["s.py"]);
    assert_eq!(q.tip(), tip);
}

/// The scanner learns. What a branch has already stops nobody: not a push of
/// something else, not a file that only moved, not a branch that starts there.
#[test]
fn what_is_there_already_stops_nobody() {
    let mut l = Lab::new();
    let main = l.at(&l.hub, "main").unwrap();
    let (root, hub) = (l.w.root().to_path_buf(), l.hub.clone());
    l.put("dir/s.py", &secret());
    for r in [&root, &hub] {
        l.older(r, "main", &[&main]);
    }
    let old = l.at(&hub, "main").unwrap();
    l.put("b", "2\n");
    let c = l.older(&root, "main", &[&old]);
    l.push("main").unwrap();
    l.files.remove("dir/s.py");
    l.put("elsewhere/s.py", &secret());
    let c = l.older(&root, "main", &[&c]);
    l.older(&root, "new", &[&c]);
    l.push("new").unwrap();
    l.push("main").unwrap();
    // A change to the file is asked about, as in a commit.
    l.put("elsewhere/s.py", &format!("{}# more\n", secret()));
    l.older(&root, "main", &[&c]);
    refused(l.push("main"), &["elsewhere/s.py"]);
}

/// The shared repository judges what it pulls like a push, and a merge that
/// only moves the branch brings the same files as one that makes a commit.
#[test]
fn t44_a_pull_into_the_shared_repository_and_a_merge_are_scanned() {
    let mut l = Lab::new();
    let main = l.at(&l.hub, "main").unwrap();
    let root = l.w.root().to_path_buf();
    l.put("s.py", &secret());
    l.older(&root, "b1", &[&main]);
    l.older(&root, "b2", &[&main]);
    let hub = Repo::open(&l.hub).unwrap();
    let by = person("ann");
    let r = hub.pull(&root, "b1", false, &by, None, None);
    refused(r.map(|_| ()), &["s.py"]);
    assert!(!holds(&l.hub, &secret()));
    refused(l.w.merge("b1", &by, None).map(|_| ()), &["s.py"]);
    assert_eq!(l.at(&root, "main").unwrap(), main);
    assert!(!root.join("s.py").exists());
    // A clone still gets all there is: it is not the shared side.
    let c = l.d.path().join("clone");
    Repo::clone_from(&root, &c, &by, None, None).unwrap();
    assert!(l.at(&c, "b1").is_some());
}

/// The queue moves an unprotected branch without a merge commit.
#[test]
fn t44_the_queue_sends_back_a_secret_of_an_older_sc() {
    let q = Q::new("check tests exit 0\n");
    let by = person("ann");
    let (hub, tip) = (q.hub.clone(), q.tip());
    let read = |p: &str| {
        let at = q.w.branches().unwrap()["main"].clone();
        let b = q.w.read_file(&at, p, None).unwrap();
        (p.to_string(), String::from_utf8(b).unwrap())
    };
    let mut l = Lab::new();
    l.files = [".sc-visibility", ".sc-governance", "start"]
        .map(read)
        .into();
    l.put("s.py", &secret());
    let id = l.older(&hub, "b1", &[&tip]);
    let there = Repo::open(&hub).unwrap();
    let e = there.queue_add("b1", "main", "", &by, None, None).unwrap();
    assert_eq!(e.commit, id);
    drain(&mut q.lander());
    assert_eq!(q.tip(), tip);
    assert_eq!(q.state(e.id), QueueState::SentBack);
    let why = q.entry(e.id).why.unwrap().summary;
    assert!(why.contains("s.py") && !why.contains("ghp_"), "{why}");
}
