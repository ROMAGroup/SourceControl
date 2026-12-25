//! What is private on either side of a merge is not made public by it.
#![cfg(unix)]
use sc::crypto::Key;
use sc::repo::{By, CommitOpts, Repo, RepoError};
use sc::vault::Vault;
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
fn w(e: &Env, p: &str, s: &str) {
    let f = e.root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}
fn p() -> By {
    By {
        person: Some("p".into()),
        agent: None,
        model: None,
    }
}
fn agent() -> By {
    By {
        person: Some("p".into()),
        agent: Some("bot".into()),
        model: Some("m".into()),
    }
}
fn commit(e: &Env, by: By) -> Result<String, RepoError> {
    e.repo
        .commit(
            &CommitOpts {
                message: "m".into(),
                by,
                ..Default::default()
            },
            Some(&e.vault),
        )
        .map(|r| r.id)
}
fn commit_yes(e: &Env) {
    e.repo
        .commit(
            &CommitOpts {
                message: "m".into(),
                by: p(),
                allow_exposure: true,
                ..Default::default()
            },
            Some(&e.vault),
        )
        .unwrap();
}
fn all_files(p: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    for e in fs::read_dir(p).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(all_files(&p));
        } else {
            out.push(p);
        }
    }
    out
}
/// A stored object holds the secret in the open.
fn open(e: &Env) -> bool {
    all_files(&e.root.join(".sc"))
        .iter()
        .any(|f| fs::read(f).unwrap().windows(10).any(|w| w == b"the secret"))
}
fn sw(e: &Env, b: &str) {
    e.repo.switch(b, Some(&e.vault), false, &p()).unwrap();
}

const LONG: &str = "a design that everyone may read, long enough\n";

/// We made a file private and wrote a secret in it; they moved it, under
/// the old rules. A clean merge, no question asked.
#[test]
fn m1_ours_private_theirs_moved() {
    let e = env("public **\n");
    w(&e, "design.txt", LONG);
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    fs::create_dir_all(e.root.join("docs")).unwrap();
    fs::rename(e.root.join("design.txt"), e.root.join("docs/design.txt")).unwrap();
    commit(&e, p()).unwrap();
    sw(&e, "main");
    w(&e, ".sc-visibility", "public **\nprivate /design.txt\n");
    w(&e, "design.txt", "the secret plan, now private\n");
    commit(&e, p()).unwrap();
    assert!(!open(&e), "precondition");
    let r = e
        .repo
        .merge("side", &agent(), Some(&e.vault))
        .map(|m| m.outcome);
    assert!(!open(&e), "an agent's plain merge made it public: {r:?}");
}

/// The same the other way round.
#[test]
fn m2_theirs_private_ours_moved() {
    let e = env("public **\n");
    w(&e, "design.txt", LONG);
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, ".sc-visibility", "public **\nprivate /design.txt\n");
    w(&e, "design.txt", "the secret plan, now private\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    fs::create_dir_all(e.root.join("docs")).unwrap();
    fs::rename(e.root.join("design.txt"), e.root.join("docs/design.txt")).unwrap();
    commit(&e, p()).unwrap();
    assert!(!open(&e), "precondition");
    let r = e
        .repo
        .merge("side", &agent(), Some(&e.vault))
        .map(|m| m.outcome);
    assert!(!open(&e), "an agent's plain merge made it public: {r:?}");
}

/// Refused, then given up: `sc merge --abort` leaves their private file in
/// the folder, and the next commit stores it in the open.
#[test]
fn m3_abort_leaves_the_private_file_and_the_next_commit_publishes_it() {
    let e = env("public a*\n");
    w(&e, "a.txt", "one\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, "plan.txt", "the secret plan\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    w(&e, ".sc-visibility", "public **\n");
    commit_yes(&e);
    let r = e.repo.merge("side", &p(), Some(&e.vault));
    assert!(matches!(r, Err(RepoError::Exposure(_))), "precondition");
    e.repo.merge_abort(Some(&e.vault)).unwrap();
    let left = e.root.join("plan.txt").exists();
    w(&e, "a.txt", "two\n");
    let r = commit(&e, agent());
    assert!(!open(&e), "left behind: {left}, then {r:?}");
}

/// Giving up a merge never takes an edit along: a private file that came
/// with it and was edited stops the abort, a public one stays.
#[test]
fn m3b_abort_keeps_what_you_edited() {
    let e = env("public a*\npublic open*\n");
    w(&e, "a.txt", "one\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, "plan.txt", "the secret plan\n");
    w(&e, "open.txt", "theirs\n");
    w(&e, "a.txt", "side\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    w(&e, "a.txt", "main\n");
    commit(&e, p()).unwrap();
    let r = e.repo.merge("side", &p(), Some(&e.vault)).unwrap();
    assert_eq!(r.outcome, "conflicts", "precondition");
    w(&e, "open.txt", "theirs and mine\n");
    w(&e, "plan.txt", "the secret plan, edited\n");
    let err = e.repo.merge_abort(Some(&e.vault)).unwrap_err().to_string();
    assert!(err.contains("plan.txt") && err.contains("edited"), "{err}");
    let has = |f: &str| fs::read_to_string(e.root.join(f)).unwrap();
    assert_eq!(has("plan.txt"), "the secret plan, edited\n");
    fs::remove_file(e.root.join("plan.txt")).unwrap();
    e.repo.merge_abort(Some(&e.vault)).unwrap();
    assert_eq!(has("open.txt"), "theirs and mine\n");
    assert_eq!(has("a.txt"), "main\n");
}

/// What cannot be compared without the vault is never called settled.
#[test]
fn m3c_a_private_conflict_is_told_without_the_vault() {
    let e = env("public a*\n");
    let put = |s: &str| w(&e, "plan.bin", s);
    put("\0the secret plan\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    put("\0the secret plan, theirs\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    put("\0the secret plan, ours\n");
    commit(&e, p()).unwrap();
    let r = e.repo.merge("side", &p(), Some(&e.vault)).unwrap();
    assert_eq!(r.outcome, "conflicts", "precondition");
    let edited = || {
        let c = e.repo.conflicts_now().unwrap();
        assert_eq!((c.len(), c[0].marks), (1, false));
        c[0].edited
    };
    assert!(!edited());
    put("\0the secret plan, mixed\n");
    assert!(edited());
    // Nothing here says what the two sides held.
    fs::remove_dir_all(e.root.join(".sc/local/private")).unwrap();
    let fresh = Repo::open(&e.root).unwrap();
    assert!(!fresh.conflicts_now().unwrap()[0].edited);
}

/// Which side deleted a private file is told while that can be seen, and
/// nobody is named when it cannot.
#[test]
fn m3d_who_deleted_a_private_file_is_told() {
    for ours_deleted in [true, false] {
        let e = env("public a*\n");
        w(&e, "plan.txt", "the secret plan\n");
        commit(&e, p()).unwrap();
        e.repo.create_branch("side", None, &p()).unwrap();
        let change = |delete: bool| {
            if delete {
                fs::remove_file(e.root.join("plan.txt")).unwrap();
            } else {
                w(&e, "plan.txt", "the secret plan, changed\n");
            }
            commit(&e, p()).unwrap();
        };
        change(ours_deleted);
        sw(&e, "side");
        change(!ours_deleted);
        sw(&e, "main");
        let r = e.repo.merge("side", &p(), Some(&e.vault)).unwrap();
        assert_eq!(r.outcome, "conflicts", "precondition");
        let by = || {
            let c = Repo::open(&e.root).unwrap().conflicts_now().unwrap();
            assert_eq!(c.len(), 1);
            assert_eq!(c[0].conflict.kind, "delete-vs-change");
            c[0].deleted_by
        };
        let who = if ours_deleted { "ours" } else { "theirs" };
        assert_eq!(by(), Some(who));
        // Nothing here says what the two sides held.
        fs::remove_dir_all(e.root.join(".sc/local/private")).unwrap();
        assert_eq!(by(), None);
    }
}

/// The merge is worked out with the vault, and committed without it.
#[test]
fn m4_commit_without_the_vault() {
    let e = env("public a*\n");
    w(&e, "a.txt", "one\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, "plan.txt", "the secret plan\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    w(&e, ".sc-visibility", "public **\n");
    commit_yes(&e);
    let _ = e.repo.merge("side", &p(), Some(&e.vault));
    let r = e
        .repo
        .commit(
            &CommitOpts {
                message: "m".into(),
                by: agent(),
                skip_private: true,
                ..Default::default()
            },
            None,
        )
        .map(|r| r.id);
    assert!(!open(&e), "{r:?}");
}

/// Private contents over a file the other side has in the open.
#[test]
fn m5_private_over_their_public_name() {
    let e = env("public **\nprivate plan.txt\n");
    w(&e, "plan.txt", "the secret plan\n");
    w(&e, "a.txt", "1\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, "new.txt", "hello\n");
    w(&e, "a.txt", "2\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    w(&e, "a.txt", "3\n");
    commit(&e, p()).unwrap();
    let m = e.repo.merge("side", &p(), Some(&e.vault)).unwrap();
    assert_eq!(m.outcome, "conflicts");
    w(&e, "a.txt", "4\n");
    fs::copy(e.root.join("plan.txt"), e.root.join("new.txt")).unwrap();
    let r = commit(&e, agent());
    assert!(!open(&e), "{r:?}");
}

/// A file that has been public here for long, edited while a merge of an
/// older branch waits: called newly public, and an agent cannot commit.
#[test]
fn m8_false_alarm_for_a_file_long_public_here() {
    let e = env("public a*\n");
    w(&e, "a.txt", "1\n");
    w(&e, "readme", "one\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, "a.txt", "2\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    w(&e, ".sc-visibility", "public **\n");
    w(&e, "a.txt", "3\n");
    commit_yes(&e);
    let m = e.repo.merge("side", &agent(), Some(&e.vault)).unwrap();
    assert_eq!(m.outcome, "conflicts");
    w(&e, "a.txt", "23\n");
    w(&e, "readme", "one, and a word on what a.txt does now\n");
    let r = commit(&e, agent());
    assert!(r.is_ok(), "{r:?}");
}

/// Random merges: a line written while its file was private never reaches a
/// public object without a person's yes.
#[test]
fn m9_random_merges() {
    let mut s: u64 = std::env::var("SEED")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or(7);
    let t0 = std::time::Instant::now();
    let (mut merges, mut refused, mut found) = (0, 0, 0);
    let names = ["a", "b", "d/a", "d/b", "e/x"];
    let secs = std::env::var("SC_RANDOM_SECS")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or(5);
    while t0.elapsed().as_secs() < secs && found < 4 {
        let mut r = |n: usize| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            ((s >> 8) % n as u64) as usize
        };
        let e = env("public **\n");
        let body = |i: usize| {
            (0..6)
                .map(|l| format!("line {l} of file {i}, everyone may read it\n"))
                .collect::<String>()
        };
        for (i, name) in names.iter().enumerate().take(2) {
            w(&e, name, &body(i));
        }
        commit(&e, p()).unwrap();
        e.repo.create_branch("side", None, &p()).unwrap();
        let mut log = vec![];
        let tree = |e: &Env| -> Vec<(String, Vec<u8>)> {
            let mut v = vec![];
            for f in names.iter().chain([".sc-visibility"].iter()) {
                if let Ok(d) = fs::read(e.root.join(f)) {
                    v.push((f.to_string(), d));
                }
            }
            v
        };
        let put_back = |e: &Env, v: &[(String, Vec<u8>)]| {
            for f in names {
                let _ = fs::remove_file(e.root.join(f));
            }
            for (f, d) in v {
                fs::create_dir_all(e.root.join(f).parent().unwrap()).unwrap();
                fs::write(e.root.join(f), d).unwrap();
            }
        };
        let mut n = 0;
        for step in 0..10 {
            let b = ["main", "side"][r(2)];
            if e.repo.current_branch().unwrap() != b {
                sw(&e, b);
            }
            let before = tree(&e);
            let rules = fs::read_to_string(e.root.join(".sc-visibility")).unwrap();
            let private = |rules: &str, f: &str| rules.contains(&format!("private /{f}\n"));
            let here: Vec<&str> = names
                .iter()
                .copied()
                .filter(|f| e.root.join(f).exists())
                .collect();
            match r(6) {
                0 | 1 if !here.is_empty() => {
                    let f = here[r(here.len())];
                    let t = fs::read_to_string(e.root.join(f)).unwrap();
                    let mut l: Vec<String> = t.lines().map(String::from).collect();
                    n += 1;
                    let i = r(l.len());
                    l[i] = if private(&rules, f) {
                        format!("the secret {step}-{n}")
                    } else {
                        format!("plain {step}-{n}")
                    };
                    w(&e, f, &(l.join("\n") + "\n"));
                    log.push(format!("{b}: edit {f} private={}", private(&rules, f)));
                }
                2 if !here.is_empty() => {
                    let f = here[r(here.len())];
                    let to = names[r(names.len())];
                    if here.contains(&to) {
                        continue;
                    }
                    fs::create_dir_all(e.root.join(to).parent().unwrap()).unwrap();
                    fs::rename(e.root.join(f), e.root.join(to)).unwrap();
                    log.push(format!("{b}: move {f} {to}"));
                }
                3 => {
                    let f = names[r(names.len())];
                    let line = format!("private /{f}\n");
                    let new = if rules.contains(&line) {
                        rules.replace(&line, "")
                    } else {
                        rules.clone() + &line
                    };
                    w(&e, ".sc-visibility", &new);
                    log.push(format!("{b}: toggle private {f}"));
                }
                _ => {
                    let o = if b == "main" { "side" } else { "main" };
                    merges += 1;
                    let mut m = e
                        .repo
                        .merge(o, &agent(), Some(&e.vault))
                        .map(|m| m.outcome.to_string());
                    if m.as_deref().ok() == Some("conflicts") {
                        let take = [sc::merge::Take::Ours, sc::merge::Take::Theirs][r(2)];
                        let mut good = true;
                        for c in e.repo.conflicts() {
                            good &= e
                                .repo
                                .resolve_conflict(&c.path, take, Some(&e.vault))
                                .is_ok();
                        }
                        m = commit(&e, agent()).map(|_| format!("resolved {take:?} {good}"));
                    }
                    log.push(format!("{b}: merge {o} -> {m:?}"));
                    if m.is_err() {
                        refused += 1;
                        let _ = e.repo.merge_abort(Some(&e.vault));
                        put_back(&e, &before);
                    }
                    if open(&e) {
                        found += 1;
                        println!("LEAK\n  {}", log.join("\n  "));
                        break;
                    }
                    continue;
                }
            }
            if let Err(x) = commit(&e, p()) {
                log.push(format!("   refused {x:?}"));
                put_back(&e, &before);
            }
            if open(&e) {
                panic!("commit leak {}", log.join("\n  "));
            }
        }
    }
    println!("merges {merges} refused {refused} leaks {found}");
    assert_eq!(found, 0);
}

/// What is in the folder and where the branches are.
fn state(e: &Env) -> (Vec<(PathBuf, Vec<u8>)>, Vec<u8>) {
    let mut files: Vec<_> = all_files(&e.root)
        .into_iter()
        .filter(|f| !f.starts_with(e.root.join(".sc")))
        .map(|f| (f.clone(), fs::read(f).unwrap()))
        .collect();
    files.sort();
    (files, fs::read(e.root.join(".sc/refs.json")).unwrap())
}

/// `sc overlap` and `sc merge --preview` say "needs the vault" where the
/// merge without it would refuse, and only there. `make` gets the
/// repository on `side`, one commit with a private file behind it.
fn foretold(policy: &str, make: &dyn Fn(&Env), forget: bool, said: &str, with_vault: &str) {
    let e = env(policy);
    w(&e, "plan.bin", "\0the secret plan\n");
    w(&e, "a.txt", "one\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    make(&e);
    if forget {
        // This computer never saw what is private there.
        let side = e.repo.resolve("side").unwrap();
        let known = e.root.join(".sc/local/private");
        for f in all_files(&known) {
            if f.to_string_lossy().contains(&side) {
                fs::remove_file(f).unwrap();
            }
        }
    }
    let r = Repo::open(&e.root).unwrap();
    let before = state(&e);
    let told = |v| {
        let f = r.overlap(v).unwrap();
        let m = r.merge_preview("side", v).unwrap();
        assert_eq!((f.len(), f[0].outcome), (1, m.outcome));
        assert_eq!(f[0].conflicts.len(), m.conflicts.len());
        m.outcome
    };
    assert_eq!(told(None), said);
    let r2 = Repo::open(&e.root).unwrap();
    let merged = r2.merge("side", &p(), None);
    if said == "needs-vault" {
        let why = merged.expect_err("the merge needs it too").to_string();
        assert!(why.contains("et SC_VAULT_DIR"), "{why}");
        assert!(!why.contains("--skip-private"), "{why}");
        assert!(state(&e) == before, "a refused merge changed something");
        assert_eq!(
            Repo::open(&e.root)
                .unwrap()
                .merge_preview("side", Some(&e.vault))
                .unwrap()
                .outcome,
            with_vault
        );
    } else {
        assert_eq!(format!("would-{}", merged.unwrap().outcome), with_vault);
    }
}

const OWN: &str = "public a*\npublic .sc-*\nprivate **\npublic a*\npublic .sc-*\n";

/// They only went on: with another private file, known here or not.
#[test]
fn m10_a_fast_forward_that_needs_the_vault_is_foretold() {
    let new = |e: &Env| {
        w(e, "new.bin", "\0another secret\n");
        commit(e, p()).unwrap();
        sw(e, "main");
    };
    for forget in [true, false] {
        foretold(OWN, &new, forget, "needs-vault", "would-fast-forward");
    }
    // Nothing private changed there.
    let public = |e: &Env| {
        w(e, "a.txt", "two\n");
        commit(e, p()).unwrap();
        sw(e, "main");
    };
    foretold(
        OWN,
        &public,
        false,
        "would-fast-forward",
        "would-fast-forward",
    );
}

/// Both went on.
#[test]
fn m11_a_merge_that_needs_the_vault_is_foretold() {
    let both = |theirs: &'static str, ours: &'static str| {
        move |e: &Env| {
            w(e, theirs, "\0theirs, a secret\n");
            commit(e, p()).unwrap();
            sw(e, "main");
            w(e, ours, "\0ours, something else\n");
            commit(e, p()).unwrap();
        }
    };
    for forget in [true, false] {
        let new = both("new.bin", "a.txt");
        foretold(OWN, &new, forget, "needs-vault", "would-merge");
        let same = both("plan.bin", "plan.bin");
        foretold(OWN, &same, forget, "needs-vault", "would-conflict");
    }
}

/// A protected branch judges the private files a merge brings, so it has to
/// see them, also where none are here.
#[test]
fn m12_a_protected_branch_that_needs_the_vault_is_foretold() {
    let e = env("public **\nprivate *.bin\n");
    w(&e, "a.txt", "one\n");
    w(&e, ".sc-governance", "branch main\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, "new.bin", "\0a secret\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    fs::remove_dir_all(e.root.join(".sc/local/private")).unwrap();
    let r = Repo::open(&e.root).unwrap();
    assert_eq!(r.overlap(None).unwrap()[0].outcome, "needs-vault");
    let why = r.merge("side", &p(), None).unwrap_err().to_string();
    assert!(why.contains("et SC_VAULT_DIR"), "{why}");
}

/// `--skip-private` is a way on for a commit, and for nothing else.
#[test]
fn m13_only_a_commit_is_told_to_skip_private_files() {
    let e = env(OWN);
    w(&e, "a.txt", "one\n");
    w(&e, "plan.bin", "\0the secret plan\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, "plan.bin", "\0the secret plan, theirs\n");
    commit(&e, p()).unwrap();
    let r = Repo::open(&e.root).unwrap();
    let why = |r: Result<(), RepoError>| r.unwrap_err().to_string();
    let to_main = why(r.switch("main", None, false, &p()));
    assert!(to_main.contains("set SC_VAULT_DIR"), "{to_main}");
    assert!(!to_main.contains("skip-private"), "{to_main}");
    assert_eq!(r.current_branch().unwrap(), "side");

    w(&e, "a.txt", "two\n");
    let opts = |skip_private| CommitOpts {
        message: "m".into(),
        by: p(),
        skip_private,
        ..Default::default()
    };
    let blind = |o: &CommitOpts| Repo::open(&e.root).unwrap().commit(o, None);
    let no = why(blind(&opts(false)).map(drop));
    assert!(no.contains("or pass --skip-private"), "{no}");
    // Also where this computer does not know which they are.
    fs::remove_dir_all(e.root.join(".sc/local/private")).unwrap();
    let no = why(blind(&opts(false)).map(drop));
    assert!(no.contains("or pass --skip-private"), "{no}");
    blind(&opts(true)).unwrap();
}
