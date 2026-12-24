//! A person answers once for what only looks like a secret (T44, T111): in a
//! history that comes from Git or GitHub, in a commit and in a push. By
//! commit, file and place, so it is no yes to anything else or later.

mod common;
use common::hub::{Hub, git, put};
use common::{fails, ok, text};
use sc::repo::{By, CommitOpts, ImportOpts, Listed, Repo, RepoError, read_list, write_list};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// One made-up key for each `n`, never whole in this file.
fn key(n: usize) -> String {
    let v = ["aB3dE5fG7hJ9kL1m", "N3pQ5rS7tV9wX1y", "Z3bC"].concat();
    format!("TOKEN = \"ghp_{v}{n}\"\n")
}

fn ann() -> By {
    By {
        person: Some("ann".into()),
        ..Default::default()
    }
}

fn bot() -> By {
    By {
        agent: Some("bot".into()),
        ..ann()
    }
}

/// A Git repository, and one of ours to bring it into.
struct Lab {
    d: tempfile::TempDir,
    git: PathBuf,
    root: PathBuf,
}

impl Lab {
    fn new() -> Lab {
        let d = tempfile::tempdir().unwrap();
        let (src, root) = (d.path().join("git"), d.path().join("w"));
        for p in [&src, &root] {
            fs::create_dir(p).unwrap();
        }
        git(&src, &["init", "-q"]);
        put(&root, &[(".sc-visibility", b"public **\n")]);
        Repo::init(&root).unwrap();
        Lab { d, git: src, root }
    }

    /// A Git commit that changes these files (none: takes one out).
    fn commit(&self, files: &[(&str, Option<&str>)]) -> String {
        for (p, t) in files {
            match t {
                Some(t) => put(&self.git, &[(p, t.as_bytes())]),
                None => fs::remove_file(self.git.join(p)).unwrap(),
            }
        }
        git(&self.git, &["add", "-A", "-f"]);
        git(&self.git, &["commit", "-q", "-m", "m"]);
        git(&self.git, &["rev-parse", "HEAD"])
    }

    fn open(&self, one: &[String], list: &[String]) -> Repo {
        let mut r = Repo::open(&self.root).unwrap();
        r.allow_secrets(one.to_vec());
        r.allow_listed(list.iter().cloned().map(Listed::from).collect());
        r
    }

    fn with(&self, list: &[Listed]) -> Repo {
        let mut r = self.open(&[], &[]);
        r.allow_listed(list.to_vec());
        r
    }

    fn import(&self, r: &Repo, by: &By) -> Result<usize, RepoError> {
        r.import_git(&self.git, &ImportOpts::default(), by, None)
            .map(|i| i.commits)
    }

    /// What an import is refused for, by name.
    #[track_caller]
    fn asked(&self, r: &Repo) -> Vec<String> {
        let e = self.import(r, &ann()).unwrap_err();
        assert!(matches!(e, RepoError::Blocked(_)), "{e}");
        assert!(!e.to_string().contains("ghp_"));
        names(r)
    }
}

fn names(r: &Repo) -> Vec<String> {
    let found = r.secrets_found();
    assert!(!format!("{found:?}").contains("ghp_"));
    found.into_iter().map(|f| f.name.unwrap()).collect()
}

fn at(commit: &str, rest: &str) -> String {
    format!("{commit}:{rest}")
}

fn let_in(root: &Path) -> Vec<(Option<String>, Vec<String>)> {
    let all = Repo::open(root).unwrap().journal_entries().unwrap();
    all.into_iter()
        .filter(|e| !e.secrets_allowed.is_empty())
        .map(|e| (e.by.person, e.secrets_allowed))
        .collect()
}

fn holds_key(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().flatten().any(|e| {
        let p = e.path();
        match p.is_dir() {
            true => holds_key(&p),
            false => String::from_utf8_lossy(&fs::read(&p).unwrap()).contains("ghp_"),
        }
    })
}

#[test]
fn t111_a_person_answers_once_for_a_whole_history() {
    let l = Lab::new();
    let (k1, k2, k3) = (key(1), key(2), key(3));
    let a = l.commit(&[("t/a.py", Some(&k1)), ("ok", Some("ok\n"))]);
    // Another version of the file, and two in one.
    let b = l.commit(&[("t/a.py", Some(&format!("{k1}\n{k2}")))]);
    // Taken out again, and one more elsewhere.
    let c = l.commit(&[("t/a.py", None), ("b.py", Some(&k3))]);
    let all = [
        at(&a, "t/a.py:1:10"),
        at(&b, "t/a.py:1:10"),
        at(&b, "t/a.py:3:10"),
        at(&c, "b.py:1:10"),
    ];
    // All of the history, not the first commit that has one.
    let r = l.open(&[], &[]);
    assert_eq!(l.asked(&r), all);
    // One left out stops all of it, and it alone is asked about.
    for left in 0..all.len() {
        let mut some = all.to_vec();
        let one = some.remove(left);
        for r in [l.open(&some, &[]), l.open(&[], &some)] {
            assert_eq!(l.asked(&r), [one.as_str()]);
        }
    }
    // Not by an agent, nor by nobody.
    for r in [l.open(&all, &[]), l.open(&[], &all)] {
        let e = l.import(&r, &bot()).unwrap_err();
        assert!(matches!(e, RepoError::Governance(_)), "{e}");
        let e = l.import(&r, &By::default()).unwrap_err();
        assert!(e.to_string().contains("--person"), "{e}");
    }
    // Nor for a place that is none, one by one.
    for wrong in [
        at(&a, "t/a.py:1:11"),
        at(&a, "nothing:1:10"),
        at(&c, "t/a.py:1:10"),
        // Another commit can be made that starts the same.
        format!("{}:t/a.py:1:10", &a[..12]),
        "main:b.py:1:10".into(),
        "b.py".into(),
    ] {
        let mut some = all.to_vec();
        some.push(wrong.clone());
        let e = l.import(&l.open(&some, &[]), &ann()).unwrap_err();
        assert!(
            matches!(&e, RepoError::Usage(m) if m.contains(&wrong)),
            "{wrong}: {e}"
        );
    }
    let objects = l.root.join(".sc/objects");
    assert!(!objects.exists() || !holds_key(&objects));
    assert!(Repo::open(&l.root).unwrap().branches().unwrap().is_empty());
    assert!(let_in(&l.root).is_empty());

    let r = l.open(&[], &all);
    assert_eq!(l.import(&r, &ann()).unwrap(), 3);
    assert_eq!(r.secrets_let_in().len(), all.len());
    let said = let_in(&l.root);
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].0.as_deref(), Some("ann"));
    for (name, note) in all.iter().zip(&said[0].1) {
        let short = format!("{}{}", &name[..12], &name[40..]);
        assert!(
            note.starts_with(&format!("{short} (github-token)")),
            "{note}"
        );
    }
    assert!(Repo::open(&l.root).unwrap().audit().unwrap().ok);
}

/// What comes in later is asked about when it comes, whatever was said before.
#[test]
fn t111_a_yes_is_not_for_what_comes_later() {
    let l = Lab::new();
    let first = l.commit(&[("a.py", Some(&key(1)))]);
    let list = [at(&first, "a.py:1:10")];
    l.import(&l.open(&[], &list), &ann()).unwrap();
    // Nothing new with a secret: nobody is asked, and an agent may do it.
    l.commit(&[("ok", Some("ok\n"))]);
    assert_eq!(l.import(&l.open(&[], &[]), &bot()).unwrap(), 1);
    // The same file moved, whole.
    l.commit(&[("a.py", None), ("b.py", Some(&key(1)))]);
    assert_eq!(l.import(&l.open(&[], &[]), &bot()).unwrap(), 1);
    // A change to it, one beside it, and one in another file.
    let more = l.commit(&[
        ("b.py", Some(&format!("{}{}", key(1), key(2)))),
        ("c.py", Some(&key(3))),
    ]);
    let new = ["b.py:1:10", "b.py:2:10", "c.py:1:10"].map(|p| at(&more, p));
    // The old list again changes nothing.
    assert_eq!(l.asked(&l.open(&[], &list)), new);
    let e = l.import(&l.open(&[], &new), &bot()).unwrap_err();
    assert!(matches!(e, RepoError::Governance(_)), "{e}");
    // Named one by one, the old one is an error: there is nothing to allow.
    let e = l.import(&l.open(&list, &new), &ann()).unwrap_err();
    assert!(e.to_string().contains(&list[0]), "{e}");
    l.import(&l.open(&[], &new), &ann()).unwrap();
    assert_eq!(let_in(&l.root).len(), 2);
}

/// Several branches: the journal has each yes once.
#[test]
fn a_yes_is_noted_once() {
    let l = Lab::new();
    let a = l.commit(&[("a.py", Some(&key(1)))]);
    git(&l.git, &["branch", "b1"]);
    git(&l.git, &["branch", "b2"]);
    let list = [at(&a, "a.py:1:10")];
    l.import(&l.open(&[], &list), &ann()).unwrap();
    let said = let_in(&l.root);
    assert_eq!((said.len(), said[0].1.len()), (1, 1));
}

fn commit(r: &Repo, by: &By) -> Result<String, RepoError> {
    let opts = CommitOpts {
        message: "m".into(),
        by: by.clone(),
        ..Default::default()
    };
    r.commit(&opts, None).map(|c| c.id)
}

/// The same for files that were copied in, or written here.
#[test]
fn t44_a_person_answers_for_a_commit_too() {
    let l = Lab::new();
    put(
        &l.root,
        &[
            ("a.py", key(1).as_bytes()),
            ("b.py", format!("{0}{0}", key(2)).as_bytes()),
        ],
    );
    let r = l.open(&[], &[]);
    let e = commit(&r, &ann()).unwrap_err();
    assert!(matches!(&e, RepoError::Blocked(f) if f == &["a.py", "b.py"]));
    let all = names(&r);
    assert_eq!(all.len(), 3);
    for left in 0..all.len() {
        let mut some = all.clone();
        let one = some.remove(left);
        let r = l.open(&[], &some);
        commit(&r, &ann()).unwrap_err();
        assert_eq!(names(&r), [one]);
    }
    let e = commit(&l.open(&[], &all), &bot()).unwrap_err();
    assert!(matches!(e, RepoError::Governance(_)), "{e}");
    assert!(let_in(&l.root).is_empty());
    commit(&l.open(&[], &all), &ann()).unwrap();
    assert_eq!(let_in(&l.root)[0].1.len(), 3);
    // Another change is nothing to ask about; one to that file is.
    put(&l.root, &[("c", b"c\n")]);
    commit(&l.open(&[], &[]), &bot()).unwrap();
    let text = format!("# more\n{}", key(1));
    put(&l.root, &[("a.py", text.as_bytes())]);
    let r = l.open(&[], &all);
    commit(&r, &ann()).unwrap_err();
    assert_eq!(names(&r).len(), 1);
    assert_ne!(names(&r)[0], all[0]);
}

/// The shared repository goes by its own journal. What one side said is
/// nothing to it, or a client could answer for itself. The other way round a
/// clone takes over what was let in there, and merges it.
#[test]
fn t44_the_shared_repository_asks_for_itself() {
    let l = Lab::new();
    let hub = l.d.path().join("hub");
    commit(&l.open(&[], &[]), &ann()).unwrap();
    Repo::init_bare(&hub, None).unwrap();
    let r = l.open(&[], &[]);
    r.push(&hub, "main", &ann(), None, None).unwrap();
    // Someone else has a clone from before.
    let c = l.d.path().join("c");
    Repo::clone_from(&hub, &c, &ann(), None, None).unwrap();

    put(&l.root, &[("a.py", key(1).as_bytes())]);
    let r = l.open(&[], &[]);
    commit(&r, &ann()).unwrap_err();
    let list = names(&r);
    let id = commit(&l.open(&[], &list), &ann()).unwrap();
    let r = l.open(&[], &list);
    let e = r.push(&hub, "main", &ann(), None, None).unwrap_err();
    assert!(matches!(e, RepoError::Secrets(_)), "{e}");
    assert_eq!(names(&r), [at(&id, "a.py:1:10")]);
    assert!(let_in(&hub).is_empty());
    let r = l.open(&[], &names(&r));
    r.push(&hub, "main", &ann(), None, None).unwrap();
    assert_eq!(let_in(&hub).len(), 1);

    // The other clone: by a merge that only moves the branch...
    let c1 = Repo::open(&c).unwrap();
    c1.switch("b1", None, true, &bot()).unwrap();
    c1.switch("b2", None, true, &bot()).unwrap();
    c1.pull(&hub, "main", false, &bot(), None, None).unwrap();
    c1.merge("main", &bot(), None).unwrap();
    // ...and by one that makes a commit.
    c1.switch("b1", None, false, &bot()).unwrap();
    put(&c, &[("mine", b"mine\n")]);
    commit(&c1, &bot()).unwrap();
    let m = c1.merge("main", &bot(), None).unwrap();
    assert_eq!(m.outcome, "merged");
    // It goes there on another branch: that version was let in.
    c1.push(&hub, "b1", &bot(), None, None).unwrap();
    c1.land(&hub, "b1", "main", &bot(), None, None).unwrap();
    // Not where the shared repository says nothing of it.
    let other = l.d.path().join("other");
    Repo::init_bare(&other, None).unwrap();
    let e = c1.push(&other, "main", &bot(), None, None).unwrap_err();
    assert!(matches!(e, RepoError::Secrets(_)), "{e}");
}

/// Which repository is the shared one, anybody can say. So one that was made
/// up says nothing of contents that are new here.
#[test]
fn t44_a_made_up_shared_repository_lets_nothing_new_in() {
    let l = Lab::new();
    commit(&l.open(&[], &[]), &ann()).unwrap();
    let fake = l.d.path().join("fake");
    Repo::clone_from(&l.root, &fake, &ann(), None, None).unwrap();
    // A person's yes there, to the very same contents.
    put(&fake, &[("a.py", key(1).as_bytes())]);
    let mut f = Repo::open(&fake).unwrap();
    commit(&f, &ann()).unwrap_err();
    let list = names(&f);
    f.allow_listed(list.into_iter().map(Listed::from).collect());
    commit(&f, &ann()).unwrap();
    assert_eq!(let_in(&fake).len(), 1);
    let r = l.open(&[], &[]);
    r.set_remote(&fake).unwrap();
    put(&l.root, &[("a.py", key(1).as_bytes())]);
    let e = commit(&r, &bot()).unwrap_err();
    assert!(matches!(e, RepoError::Blocked(_)), "{e}");
}

/// What did not happen is not in the journal, and not said to be: not with
/// what the same process does next, for somebody else.
#[test]
fn t44_a_yes_to_what_was_refused_goes_nowhere() {
    let l = Lab::new();
    put(&l.root, &[("a.py", key(1).as_bytes())]);
    let first = l.open(&[], &[]);
    commit(&first, &ann()).unwrap_err();
    let one = names(&first);
    put(&l.root, &[("b.py", key(2).as_bytes())]);
    // Half of it.
    let r = l.open(&one, &[]);
    commit(&r, &ann()).unwrap_err();
    assert!(r.secrets_let_in().is_empty());
    for p in ["a.py", "b.py"] {
        fs::rename(l.root.join(p), l.d.path().join(p)).unwrap();
    }
    put(&l.root, &[("c", b"c\n")]);
    let cat = By {
        person: Some("cat".into()),
        ..Default::default()
    };
    // Nor by a name for something else.
    let e = commit(&r, &cat).unwrap_err();
    assert!(e.to_string().contains(&one[0]), "{e}");
    let r = l.open(&[], &one);
    commit(&r, &cat).unwrap();
    r.switch("b1", None, true, &cat).unwrap();
    assert!(let_in(&l.root).is_empty());
    fs::rename(l.d.path().join("a.py"), l.root.join("a.py")).unwrap();
    commit(&l.open(&[], &[]), &bot()).unwrap_err();
    // A push that a rule there refuses, after the question of the secret.
    let id = commit(&l.open(&[], &one), &ann()).unwrap();
    let hub = l.d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    let r = l.open(&[at(&id, "a.py:1:10")], &[]);
    r.push(&hub, "b1", &ann(), None, None).unwrap();
    let (here, there) = (let_in(&l.root).len(), let_in(&hub).len());
    assert_eq!((here, there), (1, 1));
    put(&l.root, &[("a.py", key(3).as_bytes())]);
    let r = l.open(&[], &[]);
    commit(&r, &ann()).unwrap_err();
    let id = commit(&l.open(&[], &names(&r)), &ann()).unwrap();
    let r = l.open(&[at(&id, "a.py:1:10"), at(&id, "c:1:1")], &[]);
    r.push(&hub, "b1", &ann(), None, None).unwrap_err();
    r.switch("b2", None, true, &cat).unwrap();
    assert!(r.secrets_let_in().is_empty());
    assert_eq!((let_in(&l.root).len(), let_in(&hub).len()), (2, 1));
}

/// Over a thousand in one file: a scan does not say where the rest is.
#[test]
fn t44_what_is_not_all_named_stays_out() {
    let l = Lab::new();
    let many = key(1).repeat(sc::scan::MAX_FINDINGS + 1);
    l.commit(&[("a.py", Some(&many))]);
    let r = l.open(&[], &[]);
    l.import(&r, &ann()).unwrap_err();
    let named = |r: &Repo| -> Vec<String> {
        let found = r.secrets_found();
        assert_eq!(found.iter().filter(|f| f.name.is_none()).count(), 1);
        found.into_iter().filter_map(|f| f.name).collect()
    };
    let all = named(&r);
    assert_eq!(all.len(), sc::scan::MAX_FINDINGS);
    let r = l.open(&[], &all);
    l.import(&r, &ann()).unwrap_err();
    assert_eq!(r.secrets_found().len(), 1);
    // A commit, too.
    put(&l.root, &[("a.py", many.as_bytes())]);
    let r = l.open(&[], &[]);
    commit(&r, &ann()).unwrap_err();
    let r = l.open(&[], &named(&r));
    commit(&r, &ann()).unwrap_err();
    assert_eq!(r.secrets_found().len(), 1);
}

/// A name is of one file and of whole contents.
#[test]
fn t44_a_name_is_exact() {
    let l = Lab::new();
    put(&l.root, &[("a.py", key(1).as_bytes())]);
    let r = l.open(&[], &[]);
    commit(&r, &ann()).unwrap_err();
    let name = names(&r).remove(0);
    let (id, rest) = name.split_once(':').unwrap();
    for wrong in [
        format!("{id}:b.py:1:10"),
        format!("{}:{rest}", &id[..12]),
        format!("{id}:a.py:1:11"),
        rest.to_string(),
    ] {
        for r in [
            l.open(&[], std::slice::from_ref(&wrong)),
            l.open(std::slice::from_ref(&wrong), &[]),
        ] {
            commit(&r, &ann()).unwrap_err();
        }
    }
    // The same contents in two files are two places.
    put(&l.root, &[("b.py", key(1).as_bytes())]);
    let r = l.open(std::slice::from_ref(&name), &[]);
    commit(&r, &ann()).unwrap_err();
    assert_eq!(names(&r), [format!("{id}:b.py:1:10")]);
}

/// In a list and by itself: it was asked for, so it has to be there. A short
/// one in a list is none, whatever is given beside it.
#[test]
fn a_name_given_twice() {
    let l = Lab::new();
    let hub = l.d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    put(&l.root, &[("a.py", key(1).as_bytes())]);
    let r = l.open(&[], &[]);
    commit(&r, &ann()).unwrap_err();
    let id = commit(&l.open(&names(&r), &[]), &ann()).unwrap();
    let push = |one: &[String], list: &[String]| {
        let r = l.open(one, list);
        r.push(&hub, "main", &ann(), None, None).map(|_| ())
    };
    let (yes, no) = (at(&id, "a.py:1:10"), at(&id, "a.py:1:11"));
    let e = push(&[yes.clone(), no.clone()], std::slice::from_ref(&no)).unwrap_err();
    assert!(matches!(&e, RepoError::Usage(m) if m.contains(&no)), "{e}");
    let short = format!("{}:a.py:1:10", &id[..12]);
    let other = format!("{}:.sc-visibility:1:1", &id[..12]);
    let e = push(&[other], std::slice::from_ref(&short)).unwrap_err();
    assert!(e.to_string().contains(".sc-visibility:1:1"), "{e}");
    let e = push(&[], &[short]).unwrap_err();
    assert!(matches!(e, RepoError::Secrets(_)), "{e}");
    assert!(let_in(&hub).is_empty());
    push(&[yes], &[]).unwrap();
}

/// The list: what says the same is under the first that does, and what is
/// taken out of it is asked about.
#[test]
fn the_list_is_for_a_person_to_read() {
    let l = Lab::new();
    let begin = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    let end = ["-----END ", "PRIVATE KEY-----"].concat();
    let pem = |body: &str| format!("{begin}\n{}{end}\n", format!("{body}\n").repeat(30));
    // The same first lines, and another key.
    let two = pem("AAAA").replacen(&format!("AAAA\n{end}"), &format!("BBBB\n{end}"), 1);
    assert_ne!(two, pem("AAAA"));
    l.commit(&[
        ("a.txt", Some(&pem("AAAA"))),
        ("b.txt", Some(&two)),
        ("c.txt", Some(&format!("{}more\n", pem("AAAA")))),
    ]);
    let r = l.open(&[], &[]);
    l.asked(&r);
    let found = r.secrets_found();
    let same: Vec<bool> = found.iter().map(|f| f.same_as.is_some()).collect();
    assert_eq!(same, [false, false, true]);
    let list = write_list(&found, |f| Some(format!("page of {}", f.path)));
    assert!(list.contains("2 different one(s)"), "{list}");
    assert!(list.contains("page of b.txt") && list.contains("the same as"));
    assert!(!list.contains("AAAA"));
    let mut names = read_list(&list).unwrap();
    assert_eq!(names.len(), 3);
    names.remove(1);
    assert_eq!(l.asked(&l.with(&names)).len(), 1);
    l.import(&l.with(&read_list(&list).unwrap()), &ann())
        .unwrap();

    // Beside each other on one line, as in a file made by a machine, and a
    // key that begins where another ends.
    let l = Lab::new();
    let (one, two) = (key(1), key(2));
    let line = format!("{} {} {}\n", one.trim(), two.trim(), one.trim());
    let keys = format!("{begin}\nAAAA\n{end}{begin}\nBBBB\n{end}{begin}\nCCCC\n{end}\n");
    // No end: all that follows could be of it.
    let open = format!("{begin}\nAAAA\n");
    let bytes = |c: &[u8]| [c, b"\xff ", key(1).as_bytes()].concat();
    l.commit(&[
        ("l.js", Some(&line)),
        ("k", Some(&keys)),
        ("o1", Some(&open)),
        ("o2", Some(&format!("{open}more\n"))),
    ]);
    put(&l.git, &[("b1", &bytes(b"x")), ("b2", &bytes(b"y"))]);
    l.commit(&[]);
    let r = l.open(&[], &[]);
    l.asked(&r);
    let found = r.secrets_found();
    assert_eq!(found.len(), 10);
    assert!(found.iter().all(|f| f.same_as.is_none()), "{found:?}");
}

/// The list that a refusal gives.
fn list_of(r: &Repo) -> Vec<Listed> {
    read_list(&write_list(&r.secrets_found(), |_| None)).unwrap()
}

/// What each line of a list says is so when the list is used. Between writing
/// it and the yes an agent could change it, or what it is about.
#[test]
fn t111_a_list_that_says_what_is_not_so() {
    let refused = |e: RepoError, why: &str| {
        assert!(matches!(&e, RepoError::Usage(m) if m.contains(why)), "{e}");
    };
    // A real key said to be the same as a made-up one.
    let lies = |good: &[Listed], real: usize, made: usize| {
        let mut same = good.to_vec();
        same[real].same_as = Some(good[made].name.clone());
        let mut kind = good.to_vec();
        kind[real].what = Some("jwt".into());
        let mut other = good.to_vec();
        other[real].contents = good[made].contents.clone();
        // One that is nowhere is the same as nothing. Said of the last, which
        // no other line names, so that this alone is why it is refused.
        let mut gone = good.to_vec();
        let last = gone.iter_mut().find(|l| l.name.contains(":d.py:")).unwrap();
        last.same_as = Some(good[made].name.replace("a.py", "z.py"));
        [
            (same, "not the same"),
            (gone, "not the same"),
            (kind, "something else"),
            (other, "other contents"),
        ]
    };

    // An import.
    let l = Lab::new();
    l.commit(&[
        ("a.py", Some(&key(1))),
        ("b.py", Some(&key(2))),
        ("c.py", Some(&format!("{}x\n", key(1)))),
        ("d.py", Some(&format!("y\n{}", key(2)))),
    ]);
    let r = l.open(&[], &[]);
    l.asked(&r);
    let good = list_of(&r);
    let of = |f: &str| good.iter().position(|x| x.name.contains(f)).unwrap();
    assert_eq!(
        good[of("d.py")].same_as.as_ref(),
        Some(&good[of("b.py")].name)
    );
    for (bad, why) in lies(&good, of("b.py"), of("a.py")) {
        refused(l.import(&l.with(&bad), &ann()).unwrap_err(), why);
    }
    // Each a copy of the other: then a person is shown neither.
    let mut both = good.clone();
    both[of("b.py")].same_as = Some(good[of("d.py")].name.clone());
    refused(
        l.import(&l.with(&both), &ann()).unwrap_err(),
        "not the same",
    );
    assert!(!holds_key(&l.root) && let_in(&l.root).is_empty());
    // One taken out is asked about, and what is the same as it is no lie.
    let mut less = good.clone();
    less.remove(of("b.py"));
    let asked = l.asked(&l.with(&less));
    assert_eq!(asked, [good[of("b.py")].name.clone()]);
    l.import(&l.with(&good), &ann()).unwrap();

    // A commit.
    let l = Lab::new();
    put(
        &l.root,
        &[
            ("a.py", key(1).as_bytes()),
            ("b.py", key(2).as_bytes()),
            ("d.py", format!("y\n{}", key(2)).as_bytes()),
        ],
    );
    let r = l.open(&[], &[]);
    commit(&r, &ann()).unwrap_err();
    let good = list_of(&r);
    assert!(good[2].same_as.is_some());
    for (bad, why) in lies(&good, 1, 0) {
        refused(commit(&l.with(&bad), &ann()).unwrap_err(), why);
    }
    commit(&l.with(&good), &ann()).unwrap();

    // A push.
    let hub = l.d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    let push = |list: &[Listed]| {
        let r = l.with(list);
        let done = r.push(&hub, "main", &ann(), None, None).map(|_| ());
        (done, r)
    };
    let good = list_of(&push(&[]).1);
    assert!(good.len() == 3 && good[2].same_as.is_some());
    for (bad, why) in lies(&good, 1, 0) {
        refused(push(&bad).0.unwrap_err(), why);
    }
    assert!(let_in(&hub).is_empty());
    push(&good).0.unwrap();
}

/// Git does not check what a folder gives for an id; `sc` does, so neither the
/// list that was read nor a new one with the same names lets another key in.
#[test]
fn t111_contents_swapped_after_the_list() {
    let l = Lab::new();
    l.commit(&[("a.py", Some(&key(1)))]);
    let r = l.open(&[], &[]);
    l.asked(&r);
    let list = list_of(&r);
    put(&l.git, &[("real", key(9).as_bytes())]);
    let real = git(&l.git, &["hash-object", "-w", "real"]);
    let made = git(&l.git, &["rev-parse", "HEAD:a.py"]);
    let object = |id: &str| l.git.join(".git/objects").join(&id[..2]).join(&id[2..]);
    fs::remove_file(object(&made)).unwrap();
    fs::copy(object(&real), object(&made)).unwrap();
    for r in [
        l.with(&list),
        l.open(&[list[0].name.clone()], &[]),
        l.open(&[], &[]),
    ] {
        let e = l.import(&r, &ann()).unwrap_err();
        assert!(e.to_string().contains("other contents than its id"), "{e}");
        assert!(r.secrets_found().is_empty());
    }
    assert!(!holds_key(&l.root));
}

/// Every line is whole: a short id can be made again in seconds.
#[test]
fn what_a_line_of_a_list_is() {
    let (id, blob) = ("a".repeat(40), "b".repeat(64));
    let line = format!("{id}:x y:1:2\tjwt\tcontents {blob}");
    let all = read_list(&format!("# note\n\n{line}\r\n{line}\thttps://x.example/\n")).unwrap();
    assert_eq!(all[0].name, format!("{id}:x y:1:2"));
    assert_eq!((&all[0].page, &all[0].same_as), (&None, &None));
    assert_eq!(all[1].page.as_deref(), Some("https://x.example/"));
    let short = &id[..12];
    for bad in [
        format!("{id}:x:1:2"),
        format!("{id}:x:1:2\tjwt"),
        format!("{id}:x:1:2\tjwt\tthe same as {id}:y:1:2"),
        format!("{short}:x:1:2\tjwt\tcontents {blob}"),
        format!("{}:x:1:2\tjwt\tcontents {blob}", "g".repeat(40)),
        format!("{id}:x:1:2\tjwt\tcontents {}", &blob[..12]),
        format!("{line}\tthe same as {short}:y:1:2"),
        format!("{line}\thttps://x.example/\tmore"),
    ] {
        assert_eq!(read_list(&format!("{line}\n{bad}\n")), Err(2), "{bad}");
    }
}

/// A file name cannot end a line of the list and start another.
#[test]
fn a_name_from_a_stranger_writes_no_lines() {
    for bad in ["\n", "\t", "\u{2028}", "\u{202e}", "\u{85}"] {
        let f = sc::repo::LooksSecret {
            name: None,
            what: "github-token".into(),
            commit: None,
            path: format!("a{bad}0123:b:1:1"),
            line: 1,
            column: 1,
            same_as: None,
            contents: None,
        };
        let list = write_list(&[f], |_| None);
        assert!(!list.contains(&format!("a{bad}")), "{list:?}");
        assert!(read_list(&list).unwrap().is_empty());
    }
}

/// Runs it, and pipes this to it.
fn piped(c: &mut Command, answer: &str) -> std::process::Output {
    let c = c.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut c = c.stderr(Stdio::piped()).spawn().unwrap();
    // It may be refused before it asks.
    let _ = c.stdin.take().unwrap().write_all(answer.as_bytes());
    c.wait_with_output().unwrap()
}

#[derive(Clone, Copy, PartialEq)]
enum Half {
    Unseen,
    Piped,
}

fn typed(c: &mut Command, answer: &str) -> Option<(i32, String)> {
    at_terminal(c, answer, None)
}

/// Runs it at a terminal and types this once it asks: its exit code, and what
/// was to be read there. At `half` of one the names go elsewhere, or the yes
/// comes from a pipe.
#[cfg(target_os = "linux")]
fn at_terminal(c: &mut Command, answer: &str, half: Option<Half>) -> Option<(i32, String)> {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    let desk = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&desk).unwrap();
    unlockpt(&desk).unwrap();
    let path = ptsname(&desk, Vec::new()).unwrap();
    let path = std::ffi::OsStr::from_bytes(path.to_bytes());
    let end = || {
        let f = fs::File::options().read(true).write(true).open(path);
        Stdio::from(f.unwrap())
    };
    let piped = half == Some(Half::Piped);
    c.stdin(if piped { Stdio::piped() } else { end() });
    c.stdout(Stdio::null());
    c.stderr(match half {
        Some(Half::Unseen) => Stdio::null(),
        _ => end(),
    });
    let mut child = c.spawn().unwrap();
    if let Some(mut i) = child.stdin.take() {
        let _ = i.write_all(answer.as_bytes());
    }
    // So that only the program has the other end, and its end is seen here.
    c.stdin(Stdio::null()).stderr(Stdio::null());
    let mut desk = fs::File::from(desk);
    let (mut said, mut buf, mut asked) = (Vec::new(), [0; 4096], false);
    if half == Some(Half::Unseen) {
        desk.write_all(answer.as_bytes()).unwrap();
    }
    while let Ok(n @ 1..) = desk.read(&mut buf) {
        said.extend(&buf[..n]);
        if half.is_none() && !asked && said.ends_with(b" in: ") {
            asked = true;
            desk.write_all(answer.as_bytes()).unwrap();
        }
    }
    let code = child.wait().unwrap().code().unwrap();
    Some((code, String::from_utf8_lossy(&said).replace("\r\n", "\n")))
}

/// There is no terminal to be had for a test here.
#[cfg(not(target_os = "linux"))]
fn at_terminal(_: &mut Command, _: &str, _: Option<Half>) -> Option<(i32, String)> {
    None
}

/// Who can write the list can put a true one with a real key in its place.
/// The person sees that before it comes in.
#[test]
fn t111_another_true_list_in_place_of_the_one_that_was_read() {
    let l = Lab::new();
    l.commit(&[
        ("made.py", Some(&key(1))),
        ("real.py", Some(&key(2))),
        ("same.py", Some(&format!("y\n{}", key(2)))),
    ]);
    let import = |more: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
        c.current_dir(&l.root)
            .env("SC_HOME", l.d.path().join("home"));
        c.env("SC_PERSON", "ann").env_remove("SC_AGENT");
        c.args(["git", "import", "../git"]).args(more);
        c
    };
    fails(&mut import(&["--list-secrets", "../all"]), 1);
    let all = fs::read_to_string(l.d.path().join("all")).unwrap();
    assert!(all.contains("Use it right away"), "{all}");
    let list = ["--allow-secrets-in", "../all"];
    // Nobody typed what comes from a pipe, or saw what went elsewhere.
    let o = piped(&mut import(&list), "yes\n");
    let err = text(&o).1;
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(err.contains("nobody typed yes at a terminal"), "{err}");
    for half in [Half::Unseen, Half::Piped] {
        let o = at_terminal(&mut import(&list), "yes\n", Some(half));
        assert!(o.is_none_or(|(code, _)| code == 2));
    }
    assert!(!holds_key(&l.root) && let_in(&l.root).is_empty());
    let Some((code, no)) = typed(&mut import(&list), "no\n") else {
        return;
    };
    assert_eq!(code, 2, "{no}");
    assert!(
        no.contains("at 3 place(s)") && no.contains("let all 3 in"),
        "{no}"
    );
    for l in read_list(&all).unwrap() {
        assert!(no.contains(&l.name), "{} in {no}", l.name);
    }
    assert!(no.contains(", the same as "), "{no}");
    assert!(!no.contains("ghp_") && !holds_key(&l.root));
    let (code, yes) = typed(&mut import(&list), "yes\n").unwrap();
    assert_eq!(code, 0, "{yes}");
    assert_eq!(let_in(&l.root)[0].1.len(), 3);
}

/// From GitHub: a clone, and what comes later.
#[test]
fn t111_a_clone_from_github_with_made_up_keys() {
    let hub = Hub::start();
    let w = hub.repo("ann/engine", &[("a b.py", key(1).as_bytes())]);
    fs::remove_file(w.join("a b.py")).unwrap();
    hub.commit("ann/engine", "gone");
    let top = hub.net.dir.path();
    let clone = |more: &[&str]| {
        let mut c = hub.net.sc(top);
        c.args(["github", "clone", "ann/engine", "copy"]).args(more);
        c
    };
    let err = fails(&mut clone(&[]), 1);
    assert!(
        err.contains("a b.py:1:10 (github-token)") && err.contains("--list-secrets FILE"),
        "{err}"
    );
    let err = fails(&mut clone(&["--list-secrets", "l"]), 1);
    assert!(err.contains("wrote 1 place(s)"), "{err}");
    assert!(!top.join("copy").exists());
    let list = fs::read_to_string(top.join("l")).unwrap();
    assert!(
        list.contains("\thttps://github.com/ann/engine/blob/") && list.contains("/a%20b.py#L1"),
        "{list}"
    );
    assert!(!list.contains("ghp_"));
    // It leads to no other page.
    put(top, &[("lie", list.replace("#L1", "#L2").as_bytes())]);
    put(top, &[("far", list.replace("/ann/", "/eve/").as_bytes())]);
    for bad in ["lie", "far"] {
        let err = fails(&mut clone(&["--allow-secrets-in", bad]), 2);
        assert!(err.contains("changed the list"), "{err}");
    }
    // It does not write over a file.
    let err = fails(&mut clone(&["--list-secrets", "l"]), 1);
    assert!(err.contains("not written"), "{err}");
    let o = clone(&["--allow-secrets-in", "l"])
        .env("SC_AGENT", "bot")
        .output()
        .unwrap();
    assert!(!o.status.success() && text(&o).1.contains("agent"));
    assert!(!top.join("copy").exists());
    // It names what it would let in, with its page, and asks.
    let name = read_list(&list).unwrap().remove(0).name;
    let o = piped(&mut clone(&["--allow-secrets-in", "l"]), "yes\n");
    assert_eq!(o.status.code(), Some(2));
    assert!(!top.join("copy").exists());
    match typed(&mut clone(&["--allow-secrets-in", "l"]), "yes\n") {
        Some((code, said)) => {
            assert_eq!(code, 0, "{said}");
            let named = format!("\"{name}\" (github-token)");
            assert!(
                said.contains(&named) && said.contains("/a%20b.py#L1"),
                "{said}"
            );
        }
        None => drop(ok(&mut clone(&["--allow-secret", &name]))),
    }
    let c = top.join("copy");
    let sc = |a: &[&str]| {
        let mut s = hub.net.sc(&c);
        s.args(a);
        s
    };
    let journal = ok(&mut sc(&["journal"]));
    assert!(journal.contains("let through"), "{journal}");

    put(&w, &[("ok", b"ok\n")]);
    hub.commit("ann/engine", "fine");
    ok(&mut sc(&["github", "pull"]));
    // One that comes later, joined with work here.
    put(&c, &[("mine", b"mine\n")]);
    ok(&mut sc(&["commit", "-m", "mine"]));
    put(&w, &[("new.py", key(2).as_bytes())]);
    hub.commit("ann/engine", "new");
    let pull = ["github", "pull", "--allow-secrets-in", "../l"];
    if let Some((code, said)) = typed(&mut sc(&pull), "yes\n") {
        assert_eq!(code, 1, "{said}");
        assert!(said.contains("new.py:1:10"), "{said}");
    }
    assert!(!c.join("new.py").exists());
    fails(&mut sc(&["github", "pull", "--list-secrets", "../l2"]), 1);
    let l2 = fs::read_to_string(top.join("l2")).unwrap();
    let name = read_list(&l2).unwrap().remove(0).name;
    // The name is of what comes in, not of the merge commit after it.
    ok(&mut sc(&["github", "pull", "--allow-secret", &name]));
    assert!(c.join("new.py").exists() && c.join("mine").exists());
    ok(&mut sc(&["fsck"]));

    // Both sides change such a file: what the merge makes of it is new, and a
    // commit's to ask about.
    let lines = format!("{}{}", key(2), "x\n".repeat(9));
    put(&w, &[("new.py", lines.as_bytes())]);
    let theirs = hub.commit("ann/engine", "longer");
    let name = format!("{theirs}:new.py:1:10");
    ok(&mut sc(&["github", "pull", "--allow-secret", &name]));
    put(&c, &[("new.py", format!("{lines}ours\n").as_bytes())]);
    let err = fails(&mut sc(&["commit", "-m", "ours"]), 1);
    let ours = err.split_whitespace().find(|w| w.ends_with(":new.py:1:10"));
    ok(&mut sc(&[
        "commit",
        "-m",
        "ours",
        "--allow-secret",
        ours.unwrap(),
    ]));
    put(&w, &[("new.py", format!("# theirs\n{lines}").as_bytes())]);
    let theirs = hub.commit("ann/engine", "theirs");
    let name = format!("{theirs}:new.py:2:10");
    let err = fails(&mut sc(&["github", "pull", "--allow-secret", &name]), 1);
    assert!(err.contains("`sc commit --list-secrets FILE`"), "{err}");
    fails(
        &mut sc(&["commit", "-m", "both", "--list-secrets", "../l3"]),
        1,
    );
    let both = ["commit", "-m", "both", "--allow-secrets-in", "../l3"];
    assert_eq!(piped(&mut sc(&both), "yes\n").status.code(), Some(2));
    match typed(&mut sc(&both), "yes\n") {
        Some((code, said)) => assert_eq!(code, 0, "{said}"),
        None => {
            let l3 = fs::read_to_string(top.join("l3")).unwrap();
            let name = read_list(&l3).unwrap().remove(0).name;
            ok(&mut sc(&["commit", "-m", "both", "--allow-secret", &name]));
        }
    }
    assert_eq!(
        fs::read_to_string(c.join("new.py")).unwrap(),
        format!("# theirs\n{lines}ours\n")
    );

    // A file that is no list is not shown.
    put(top, &[("env", key(4).as_bytes())]);
    let err = fails(
        &mut sc(&["commit", "-m", "m", "--allow-secrets-in", "../env"]),
        2,
    );
    assert!(
        err.contains("line 1 is not of a list") && !err.contains("ghp_"),
        "{err}"
    );
}
