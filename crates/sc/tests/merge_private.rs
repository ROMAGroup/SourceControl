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

/// Private rules are read before a fast-forward, to see what they open.
#[test]
fn m14_private_rules_are_in_the_forecast() {
    let public = |e: &Env| {
        w(e, "a.txt", "two\n");
        commit(e, p()).unwrap();
        sw(e, "main");
    };
    foretold(
        "public a*\n",
        &public,
        false,
        "needs-vault",
        "would-fast-forward",
    );
}

/// What is out of sight stops only a merge that would look at it.
#[test]
fn m15_needs_vault_is_not_said_where_the_merge_goes_through() {
    let e = env("public **\nprivate *.bin\n");
    w(&e, "a.txt", "one\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, "new.bin", "\0a secret\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    let said = || {
        let r = Repo::open(&e.root).unwrap();
        r.overlap(None).unwrap()[0].outcome
    };
    assert_eq!(said(), "needs-vault");
    // The same file lies here, untracked: nothing to read.
    w(&e, "new.bin", "\0a secret\n");
    assert_eq!(said(), "would-fast-forward");
    w(&e, "new.bin", "\0another\n");
    assert_eq!(said(), "needs-vault");
    fs::remove_file(e.root.join("new.bin")).unwrap();
    // None is private here, and nothing protects this branch.
    fs::remove_dir_all(e.root.join(".sc/local/private")).unwrap();
    assert_eq!(said(), "would-fast-forward");
    let r = Repo::open(&e.root).unwrap();
    assert_eq!(r.merge("side", &p(), None).unwrap().outcome, "fast-forward");
}

/// They made a file private that everyone may read here: the merge takes it
/// from the vault, though its contents are the same.
#[test]
fn m21_a_file_that_became_private_there_is_in_the_forecast() {
    let e = env("public **\n");
    w(&e, "design.txt", LONG);
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, ".sc-visibility", "public **\nprivate /design.txt\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    let r = Repo::open(&e.root).unwrap();
    assert_eq!(r.overlap(None).unwrap()[0].outcome, "needs-vault");
    let did = r.merge("side", &p(), None);
    assert!(matches!(did, Err(RepoError::OnlyInVault)), "{did:?}");
}

/// A protected branch looks at the base, the tip and every agent's commit.
#[test]
fn m16_all_a_protected_branch_judges_is_in_the_forecast() {
    for hidden in ["base", "middle", "before an agent's"] {
        let e = env("public **\nprivate *.bin\n");
        w(&e, "a.txt", "one\n");
        w(&e, ".sc-governance", "branch main\n");
        if hidden == "base" {
            w(&e, "x.bin", "\0a secret\n");
        }
        commit(&e, p()).unwrap();
        e.repo.create_branch("side", None, &p()).unwrap();
        sw(&e, "side");
        if hidden != "base" {
            w(&e, "x.bin", "\0a secret\n");
            let by = if hidden == "middle" { agent() } else { p() };
            commit(&e, by).unwrap();
        }
        fs::remove_file(e.root.join("x.bin")).unwrap();
        let by = if hidden == "before an agent's" {
            agent()
        } else {
            p()
        };
        commit(&e, by).unwrap();
        sw(&e, "main");
        let _ = fs::remove_file(e.root.join("x.bin"));
        fs::remove_dir_all(e.root.join(".sc/local/private")).unwrap();
        let r = Repo::open(&e.root).unwrap();
        assert_eq!(
            r.overlap(None).unwrap()[0].outcome,
            "needs-vault",
            "{hidden}"
        );
        let why = r.merge("side", &p(), None);
        assert!(matches!(why, Err(RepoError::OnlyInVault)), "{why:?}");
    }
}

/// Also where the rules themselves are private.
#[test]
fn m17_a_commit_under_private_rules_is_told_to_skip() {
    for by in [p(), agent()] {
        let e = env("public a*\n");
        w(&e, "a.txt", "one\n");
        commit(&e, p()).unwrap();
        w(&e, "a.txt", "two\n");
        let o = CommitOpts {
            message: "m".into(),
            by,
            ..Default::default()
        };
        let why = e.repo.commit(&o, None).unwrap_err().to_string();
        assert!(why.contains("or pass --skip-private"), "{why}");
    }
}

/// `sc` in the repository, without a vault: its exit code and what it says.
fn sc(e: &Env, args: &[&str]) -> (i32, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(args)
        .current_dir(&e.root)
        .env_remove("SC_VAULT_DIR")
        .env_remove("SC_VAULT_KEY_FILE")
        .env("SC_PERSON", "p")
        .env("SC_HOME", e.root.parent().unwrap().join("home"))
        .output()
        .unwrap();
    let said = [out.stdout, out.stderr].concat();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&said).into_owned(),
    )
}

/// A script that asks first goes on only after a plain yes: a known conflict
/// is told, vault or no vault, and one that needs the vault is no yes.
#[test]
fn m18_the_forecast_is_no_yes_without_the_vault() {
    for clash in [true, false] {
        let e = env(OWN);
        w(&e, "a.txt", "one\n");
        w(&e, "plan.bin", "\0the secret plan\n");
        commit(&e, p()).unwrap();
        e.repo.create_branch("side", None, &p()).unwrap();
        sw(&e, "side");
        w(&e, "a.txt", "theirs\n");
        w(&e, "new.bin", "\0another secret\n");
        commit(&e, p()).unwrap();
        sw(&e, "main");
        w(&e, if clash { "a.txt" } else { "ab.txt" }, "ours\n");
        commit(&e, p()).unwrap();
        for ask in [&["overlap"][..], &["merge", "side", "--preview"]] {
            let (code, said) = sc(&e, ask);
            if clash {
                assert_eq!(code, 1, "{said}");
                assert!(said.contains("a.txt"), "{said}");
            } else {
                assert_eq!(code, 2, "{said}");
                assert!(said.contains("set SC_VAULT_DIR"), "{said}");
            }
            let json = sc(&e, &[ask, &["--json"]].concat());
            assert_eq!(json.0, code);
            let outcome = if clash {
                "would-conflict"
            } else {
                "needs-vault"
            };
            assert!(json.1.contains(&format!("\"{outcome}\"")), "{}", json.1);
        }
    }
}

/// A merge that has its files but may not commit them says how to go on, and
/// that works.
#[test]
fn m19_a_merge_that_stops_before_its_commit_says_how_to_go_on() {
    let e = env(OWN);
    w(&e, "a.txt", "one\n");
    w(&e, "plan.bin", "\0the secret plan\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, "a.txt", "two\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    w(&e, "ab.txt", "ours\n");
    commit(&e, p()).unwrap();
    let (code, said) = sc(&e, &["merge", "side"]);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("the files are merged"), "{said}");
    assert!(said.contains("`sc commit --skip-private`"), "{said}");
    let (code, said) = sc(&e, &["commit", "-m", "merged", "--skip-private"]);
    assert_eq!(code, 0, "{said}");
    assert!(sc(&e, &["overlap"]).1.contains("already merged here"));
}

/// Random repositories: without the vault, the forecast is what the merge
/// then does.
#[test]
fn m20_random_forecasts_come_true() {
    let seen = random_forecasts(11, 80, None);
    for (what, stopped) in [
        ("needs-vault", true),
        ("would-merge", false),
        ("would-fast-forward", false),
        ("would-conflict", false),
    ] {
        assert!(seen.contains_key(&(what, stopped)), "{seen:?}");
    }
}

/// The same for somebody who was not let in to the private files yet: with no
/// vault, with one that opens none of them, and with one that opens others.
#[test]
fn m27_random_forecasts_come_true_for_somebody_not_let_in_yet() {
    for own in [Own::None, Own::Opens(false), Own::Opens(true)] {
        let seen = random_forecasts(12, 40, Some(own));
        for what in ["needs-vault", "would-merge", "would-fast-forward"] {
            assert!(seen.keys().any(|k| k.0 == what), "{own:?}: {seen:?}");
        }
    }
}

/// The vault of somebody not let in: whether it opens other commits' files.
#[derive(Debug, Clone, Copy)]
enum Own {
    None,
    Opens(bool),
}

/// How often each forecast was given, and whether the merge then stopped.
fn random_forecasts(
    seed: u64,
    cases: u64,
    outside: Option<Own>,
) -> std::collections::BTreeMap<(&'static str, bool), u32> {
    let mut s: u64 = seed;
    let mut r = |n: u64| {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        (s >> 8) % n
    };
    let rules = [OWN, "public a*\n", "public **\nprivate *.bin\n"];
    let mut seen = std::collections::BTreeMap::new();
    for case in 0..cases {
        let e = env(rules[r(3) as usize]);
        w(&e, "a.txt", "one\n");
        if r(3) == 0 {
            w(&e, ".sc-governance", "branch main\n");
            let mut own = fs::read_to_string(e.root.join(".sc-visibility")).unwrap();
            own.push_str("public .sc-governance\n");
            w(&e, ".sc-visibility", &own);
        }
        if r(3) > 0 {
            w(&e, "x.bin", "\0a secret\n");
        }
        commit(&e, p()).unwrap();
        e.repo.create_branch("side", None, &p()).unwrap();
        for (b, commits) in [("side", 1 + r(2)), ("main", r(2))] {
            if commits > 0 {
                sw(&e, b);
            }
            for n in 0..commits {
                let f = ["a.txt", "ab.txt", "x.bin", "y.bin"][r(4) as usize];
                if r(4) == 0 && f != "a.txt" && e.root.join(f).exists() {
                    fs::remove_file(e.root.join(f)).unwrap();
                } else {
                    w(&e, f, &format!("\0{b} {case} {n}\n"));
                }
                let by = if b == "side" && r(2) == 0 {
                    agent()
                } else {
                    p()
                };
                // (A protected `main` may want a person's approval.)
                if commit(&e, by).is_err() {
                    let _ = fs::remove_file(e.root.join("never"));
                }
            }
        }
        if e.repo.current_branch().unwrap() != "main" && e.repo.status().unwrap().is_empty() {
            sw(&e, "main");
        }
        if !e.repo.status().unwrap().is_empty() || e.repo.current_branch().unwrap() != "main" {
            continue;
        }
        let own = outside.map(|own| match own {
            Own::None => (not_let_in(&e, false), false),
            Own::Opens(others) => (not_let_in(&e, others), true),
        });
        let v = own.as_ref().filter(|o| o.1).map(|o| &o.0);
        // What this computer knows of the private files: all, not that side's,
        // or none.
        let side = match if own.is_some() { 0 } else { r(3) } {
            0 => String::new(),
            1 => e.repo.resolve("side").unwrap(),
            _ => "nothing".into(),
        };
        let known = e.root.join(".sc/local/private");
        for f in known
            .exists()
            .then(|| all_files(&known))
            .into_iter()
            .flatten()
        {
            if f.to_string_lossy().contains(&side) {
                fs::remove_file(f).unwrap();
            }
        }
        // (Its own private files are changes to one that knows of none.)
        if !Repo::open(&e.root).unwrap().status().unwrap().is_empty() {
            continue;
        }
        let before = state(&e);
        let said = Repo::open(&e.root).unwrap().overlap(v).unwrap()[0].outcome;
        let did = Repo::open(&e.root).unwrap().merge("side", &p(), v);
        let stopped = matches!(
            did,
            Err(RepoError::OnlyInVault
                | RepoError::PrivateDiffer(..)
                | RepoError::NotShared(..)
                | RepoError::MergesLocked(..))
        );
        let same = state(&e) == before;
        match said {
            "needs-vault" => assert!(stopped && same, "case {case}: {did:?}"),
            // Told although the vault is missing too.
            "would-conflict" => assert!(
                stopped || did.as_ref().is_ok_and(|m| m.outcome == "conflicts"),
                "case {case}: {did:?}"
            ),
            _ => assert!(!stopped, "case {case}: {said}, but {did:?}"),
        }
        // One that waits can be dropped, and the folder is as it was.
        let r = Repo::open(&e.root).unwrap();
        if r.merging().is_some() {
            // (With the vault, where it deleted a private file from here.)
            match r.merge_abort(v) {
                Err(RepoError::OnlyInVault) if own.is_none() => {
                    r.merge_abort(Some(&e.vault)).unwrap();
                }
                did => did.unwrap(),
            }
            assert!(state(&e) == before, "case {case}: {did:?}");
        }
        *seen.entry((said, stopped)).or_insert(0) += 1;
    }
    eprintln!("{seen:?}");
    seen
}

/// This computer never saw what is private on its own branch, and the folder
/// has none of it: public work merges all the same.
#[test]
fn m22_public_work_merges_where_nothing_is_known_of_private_files() {
    let e = env("public **\nprivate *.bin\n");
    w(&e, "a.txt", "one\n");
    w(&e, "x.bin", "\0a secret\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, "a.txt", "two\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    fs::remove_dir_all(e.root.join(".sc/local/private")).unwrap();
    fs::remove_file(e.root.join("x.bin")).unwrap();
    let r = Repo::open(&e.root).unwrap();
    assert_eq!(r.overlap(None).unwrap()[0].outcome, "would-fast-forward");
    let did = r.merge("side", &p(), None).unwrap();
    assert_eq!(did.outcome, "fast-forward");
}

/// Private files that never came into this folder count as none here.
#[test]
fn m23_private_files_that_never_came_here_are_none_in_the_forecast() {
    for theirs_known in [true, false] {
        let e = env("public **\nprivate *.bin\n");
        w(&e, "a.txt", "one\n");
        w(&e, "x.bin", "\0a secret\n");
        commit(&e, p()).unwrap();
        e.repo.create_branch("side", None, &p()).unwrap();
        sw(&e, "side");
        w(&e, "x.bin", "\0a secret, changed\n");
        commit(&e, p()).unwrap();
        sw(&e, "main");
        // As a pull leaves it whose private files nobody here could open.
        fs::write(e.root.join(".sc/local/private-missing"), "").unwrap();
        fs::remove_file(e.root.join("x.bin")).unwrap();
        if !theirs_known {
            let side = e.repo.resolve("side").unwrap();
            for f in all_files(&e.root.join(".sc/local/private")) {
                if f.to_string_lossy().contains(&side) {
                    fs::remove_file(f).unwrap();
                }
            }
        }
        let r = Repo::open(&e.root).unwrap();
        let said = r.overlap(None).unwrap()[0].outcome;
        let did = r.merge("side", &p(), None);
        if theirs_known {
            assert_eq!(said, "needs-vault");
            assert!(matches!(did, Err(RepoError::OnlyInVault)), "{did:?}");
        } else {
            assert_eq!(said, "would-fast-forward");
            assert_eq!(did.unwrap().outcome, "fast-forward");
        }
    }
}

/// Leaves the folder as a clone by somebody who was not let in yet: the
/// private files are shared by key, and none of them came here. Gives a vault
/// of their own, which opens none. `others`: it opens some, of other commits.
fn not_let_in(e: &Env, others: bool) -> Vault {
    let at = e.root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&at).unwrap()).unwrap();
    refs["branches"][sc::repo::SEALED] = refs["branches"]["main"].clone();
    fs::write(&at, serde_json::to_vec(&refs).unwrap()).unwrap();
    let known = e.root.join(".sc/local/private");
    if known.exists() {
        fs::remove_dir_all(&known).unwrap();
        for f in fs::read_dir(&e.root).unwrap().map(|f| f.unwrap().path()) {
            if f.extension().is_some_and(|x| x == "bin") {
                fs::remove_file(f).unwrap();
            }
        }
        fs::write(e.root.join(".sc/local/private-missing"), "").unwrap();
    }
    let own = Vault::init(
        &e.root.parent().unwrap().join("own"),
        &Key::generate().unwrap(),
    )
    .unwrap();
    if others {
        use sc::ring::{Kept, Me, Ring};
        let (id, me) = (e.repo.id(), Me::in_vault(&own).unwrap());
        let ring = Ring::first(id, "ann", &me).unwrap();
        Kept::begin(ring, &me).keep(&own).unwrap();
    }
    own
}

/// `main` and `side` part after a commit with a private file.
fn parted(rules: Option<&str>, theirs: &str, ours: &str) -> Env {
    let e = env("public **\nprivate *.bin\n");
    w(&e, "a.txt", "one\n");
    w(&e, "x.bin", "\0a secret\n");
    if let Some(r) = rules {
        w(&e, ".sc-governance", r);
    }
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, theirs, "theirs\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    w(&e, ours, "ours\n");
    commit(&e, p()).unwrap();
    e
}

/// The hidden branch that private files travel in is no branch to merge, and
/// one that cannot be told (it and this one both changed private files) leaves
/// what is known of the others.
#[test]
fn m24_somebody_not_let_in_yet_gets_a_forecast_of_every_branch() {
    let e = parted(None, "a.txt", "a.txt");
    e.repo.create_branch("line", Some("side"), &p()).unwrap();
    for b in ["side", "main"] {
        sw(&e, b);
        w(&e, "x.bin", &format!("\0changed on {b}\n"));
        commit(&e, p()).unwrap();
    }
    e.repo.create_branch("old", Some("main"), &p()).unwrap();
    let own = not_let_in(&e, false);
    for v in [None, Some(&own)] {
        let r = Repo::open(&e.root).unwrap();
        let f = r.overlap(v).unwrap();
        let said: Vec<_> = f.iter().map(|f| (f.branch.as_str(), f.outcome)).collect();
        let expected = [
            ("line", "would-conflict"),
            ("old", "up-to-date"),
            ("side", "needs-vault"),
        ];
        assert_eq!(said, expected);
        assert!(r.overlap_of(Some(sc::repo::SEALED), v).is_err());
    }
}

/// Nor is it one for somebody who can read all of it.
#[test]
fn m25_the_hidden_branch_is_in_no_forecast() {
    let e = parted(None, "a.txt", "ab.txt");
    not_let_in(&e, false);
    let f = Repo::open(&e.root).unwrap().overlap(Some(&e.vault));
    let f = f.unwrap();
    let said: Vec<_> = f.iter().map(|f| (f.branch.as_str(), f.outcome)).collect();
    assert_eq!(said, [("side", "would-merge")]);
}

/// What a merge says that stopped before its commit works: to go on, and to
/// drop it, also when private files of theirs came with it.
#[test]
fn m26_a_merge_by_somebody_not_let_in_yet_goes_on_or_back() {
    for (with, go_on) in [(false, false), (false, true), (true, false), (true, true)] {
        let e = parted(None, "a.txt", "ab.txt");
        let own = not_let_in(&e, false);
        let v = with.then_some(&own);
        let r = Repo::open(&e.root).unwrap();
        let before = state(&e);
        assert_eq!(r.overlap(v).unwrap()[0].outcome, "would-merge");
        let why = r.merge("side", &p(), v).unwrap_err();
        assert!(matches!(why, RepoError::MergeNeedsVault), "{why}");
        let why = why.to_string();
        for way in [
            "`sc commit --skip-private`",
            "`sc merge --abort`",
            "`sc private share`",
        ] {
            assert!(why.contains(way), "{why}");
        }
        assert_eq!(fs::read(e.root.join("a.txt")).unwrap(), b"theirs\n");
        if go_on {
            let opts = CommitOpts {
                message: "merged".into(),
                by: p(),
                skip_private: true,
                ..Default::default()
            };
            r.commit(&opts, v).unwrap();
            assert_eq!(r.overlap(v).unwrap()[0].outcome, "up-to-date");
        } else {
            r.merge_abort(v).unwrap();
            assert!(r.merging().is_none());
            assert_eq!(state(&e).0, before.0);
        }
        // Once they are let in, what never came is still known to be missing.
        assert_eq!(r.fill_private(&e.vault).unwrap(), 1);
        assert!(r.status().unwrap().is_empty());
    }
}

/// Theirs deleted the only private file there was: the merge does not bring it
/// back, and dropping the merge does.
#[test]
fn m28_the_last_private_file_deleted_there_stays_deleted() {
    for (clash, back) in [(false, false), (true, false), (true, true)] {
        let e = env("public **\nprivate *.bin\n");
        w(&e, "a.txt", "one\n");
        w(&e, "x.bin", "\0a secret\n");
        commit(&e, p()).unwrap();
        e.repo.create_branch("side", None, &p()).unwrap();
        sw(&e, "side");
        fs::remove_file(e.root.join("x.bin")).unwrap();
        w(&e, "a.txt", "theirs\n");
        commit(&e, p()).unwrap();
        sw(&e, "main");
        w(&e, if clash { "a.txt" } else { "ab.txt" }, "ours\n");
        commit(&e, p()).unwrap();
        let before = state(&e);
        let m = e.repo.merge("side", &p(), Some(&e.vault)).unwrap();
        assert_eq!(m.outcome, if clash { "conflicts" } else { "merged" });
        assert!(!e.root.join("x.bin").exists());
        if back {
            e.repo.merge_abort(Some(&e.vault)).unwrap();
            assert!(state(&e) == before);
            continue;
        }
        if clash {
            w(&e, "a.txt", "both\n");
            commit(&e, p()).unwrap();
        }
        assert!(!e.root.join("x.bin").exists());
        assert!(
            e.repo
                .read_file(&e.repo.resolve("main").unwrap(), "x.bin", Some(&e.vault))
                .is_err()
        );
        assert!(e.repo.status().unwrap().is_empty());
    }
}

/// Somebody whose new vault was not let in yet, in the folder they had: a
/// merge of private files that it cannot open does not delete those here. Nor
/// where theirs only goes on from ours. This test once wanted that to go
/// through, since nothing is lost in the branch then. But it took the files out
/// of the folder, and that vault cannot bring them back.
#[test]
fn m29_a_new_vault_does_not_merge_private_files_away() {
    for goes_on in [false, true] {
        let e = env("public **\nprivate *.bin\n");
        w(&e, "a.txt", "one\n");
        w(&e, "x.bin", "\0a secret\n");
        w(&e, "z.bin", "\0another\n");
        commit(&e, p()).unwrap();
        e.repo.create_branch("side", None, &p()).unwrap();
        sw(&e, "side");
        w(&e, "x.bin", "\0changed\n");
        commit(&e, p()).unwrap();
        sw(&e, "main");
        if !goes_on {
            w(&e, "ab.txt", "ours\n");
            commit(&e, p()).unwrap();
        }
        let (known, aside) = (e.root.join(".sc/local/private"), e.root.join(".sc/aside"));
        let side = e.repo.resolve("side").unwrap();
        for f in all_files(&known) {
            if f.to_string_lossy().contains(&side) {
                fs::remove_file(f).unwrap();
            }
        }
        fs::rename(&known, &aside).unwrap();
        let own = not_let_in(&e, false);
        fs::rename(&aside, &known).unwrap();
        let before = state(&e);
        let r = Repo::open(&e.root).unwrap();
        assert_eq!(r.overlap(Some(&own)).unwrap()[0].outcome, "needs-vault");
        let why = r.merge("side", &p(), Some(&own)).unwrap_err();
        assert!(matches!(why, RepoError::PrivateDiffer(_, 2)), "{why}");
        assert!(why.to_string().contains("`sc private share`"), "{why}");
        assert!(state(&e) == before);
    }
}

/// Private files that came with a merge leave when it is dropped, and are not
/// left behind when nothing says any more which they are.
#[test]
fn m30_dropping_a_merge_leaves_no_private_file_behind() {
    for (never_came, forgotten) in [(true, false), (false, true)] {
        let e = env("public **\nprivate *.bin\n");
        w(&e, "a.txt", "one\n");
        w(&e, "x.bin", "\0a secret\n");
        commit(&e, p()).unwrap();
        e.repo.create_branch("side", None, &p()).unwrap();
        sw(&e, "side");
        w(&e, "a.txt", "theirs\n");
        w(&e, "y.bin", "\0another\n");
        let side = commit(&e, p()).unwrap();
        sw(&e, "main");
        w(&e, "a.txt", "ours\n");
        commit(&e, p()).unwrap();
        if never_came {
            // Let in since, and not pulled yet.
            fs::remove_file(e.root.join("x.bin")).unwrap();
            fs::write(e.root.join(".sc/local/private-missing"), "").unwrap();
        }
        let before = state(&e);
        let r = Repo::open(&e.root).unwrap();
        let m = r.merge("side", &p(), Some(&e.vault)).unwrap();
        assert_eq!(m.outcome, "conflicts");
        assert!(e.root.join("y.bin").exists());
        if forgotten {
            for f in all_files(&e.root.join(".sc/local/private")) {
                if f.to_string_lossy().contains(&side) {
                    fs::remove_file(f).unwrap();
                }
            }
            let why = r.merge_abort(None).unwrap_err();
            assert!(matches!(why, RepoError::OnlyInVault), "{why}");
        }
        r.merge_abort(Some(&e.vault)).unwrap();
        assert!(state(&e) == before);
        let missing = usize::from(never_came);
        assert_eq!(r.fill_private(&e.vault).unwrap(), missing);
        assert!(r.status().unwrap().is_empty());
    }
}

/// Cloned with no vault, `sc` does not know yet how private files are shared:
/// a new vault that has none of them did not lose any.
#[test]
fn m31_a_vault_made_after_the_clone_lost_nothing() {
    let e = parted(None, "a.txt", "ab.txt");
    let own = not_let_in(&e, false);
    let at = e.root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&at).unwrap()).unwrap();
    let gone = refs["branches"].as_object_mut().unwrap();
    gone.remove(sc::repo::SEALED).unwrap();
    fs::write(&at, serde_json::to_vec(&refs).unwrap()).unwrap();
    let r = Repo::open(&e.root).unwrap();
    assert_eq!(r.overlap(Some(&own)).unwrap()[0].outcome, "would-merge");
    let why = r.merge("side", &p(), Some(&own)).unwrap_err();
    assert!(matches!(why, RepoError::MergeNeedsVault), "{why}");
    r.merge_abort(Some(&own)).unwrap();
}

/// A merge refuses two files whose names differ only in case, so the forecast
/// is no yes.
#[test]
fn m32_names_that_differ_in_case_are_in_the_forecast() {
    let e = env("public **\n");
    w(&e, "a.txt", "one\n");
    commit(&e, p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    sw(&e, "side");
    w(&e, "new.txt", "theirs\n");
    commit(&e, p()).unwrap();
    sw(&e, "main");
    w(&e, "New.txt", "ours\n");
    commit(&e, p()).unwrap();
    let f = e.repo.overlap(None).unwrap();
    assert_eq!(f[0].outcome, "same-name");
    assert_eq!(f[0].conflicts, ["New.txt", "new.txt"]);
    let seen = e.repo.merge_preview("side", None).unwrap();
    assert_eq!(seen.outcome, "same-name");
    let (code, said) = sc(&e, &["overlap"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("rename one of New.txt and new.txt"), "{said}");
    let (code, said) = sc(&e, &["merge", "side", "--preview"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("rename one of them first"), "{said}");
    let before = state(&e);
    e.repo.merge("side", &p(), None).unwrap_err();
    assert!(state(&e) == before && e.repo.merging().is_none());
}

/// Nothing here knows which private files this branch has, and none are in the
/// folder: a merge can be dropped all the same.
#[test]
fn m33_a_merge_can_be_dropped_where_ours_are_not_known() {
    let e = parted(None, "a.txt", "ab.txt");
    fs::remove_dir_all(e.root.join(".sc/local/private")).unwrap();
    fs::remove_file(e.root.join("x.bin")).unwrap();
    let before = state(&e);
    let r = Repo::open(&e.root).unwrap();
    let why = r.merge("side", &p(), None).unwrap_err();
    assert!(matches!(why, RepoError::MergeNeedsVault), "{why}");
    r.merge_abort(None).unwrap();
    assert!(state(&e) == before);
    assert_eq!(r.fill_private(&e.vault).unwrap(), 1);
}

/// The hidden branch that private files travel in is nothing to merge.
#[test]
fn m34_the_hidden_branch_is_not_merged() {
    let e = parted(None, "a.txt", "ab.txt");
    not_let_in(&e, false);
    let at = e.root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&at).unwrap()).unwrap();
    refs["branches"][sc::repo::SEALED] = refs["branches"]["side"].clone();
    fs::write(&at, serde_json::to_vec(&refs).unwrap()).unwrap();
    let before = state(&e);
    let r = Repo::open(&e.root).unwrap();
    for no in [
        r.merge(sc::repo::SEALED, &p(), Some(&e.vault)),
        r.merge_preview(sc::repo::SEALED, Some(&e.vault)),
    ] {
        let no = no.unwrap_err().to_string();
        assert!(no.contains("for `sc` alone"), "{no}");
    }
    assert!(state(&e) == before);
}

/// The same copy, where somebody made a private file of their own before the
/// key came: another one, or one of the same name. Neither makes the others
/// deleted, nor is it written over or put in the place of one never seen.
#[test]
fn n9_ones_own_private_file_does_not_hide_that_the_others_never_came() {
    for own in ["new.bin", "x.bin"] {
        let e = env("public **\nprivate *.bin\n");
        w(&e, "a.txt", "one\n");
        w(&e, "x.bin", "\0a secret\n");
        w(&e, "y.bin", "\0another\n");
        commit(&e, p()).unwrap();
        let first = e.repo.head().unwrap().unwrap();
        for f in ["x.bin", "y.bin"] {
            fs::remove_file(e.root.join(f)).unwrap();
        }
        fs::remove_file(e.root.join(".sc/local/private").join(&first)).unwrap();
        w(&e, own, "\0my own\n");
        w(&e, "a.txt", "two\n");
        let did = commit(&e, p());
        assert_eq!(did.is_ok(), own == "new.bin", "{own}: {did:?}");
        let head = e.repo.head().unwrap().unwrap();
        for (f, text) in [("x.bin", "\0a secret\n"), ("y.bin", "\0another\n")] {
            let kept = e.repo.read_file(&head, f, Some(&e.vault));
            assert_eq!(kept.ok().as_deref(), Some(text.as_bytes()), "{own}: {f}");
        }
        assert_eq!(fs::read(e.root.join(own)).unwrap(), b"\0my own\n");
    }
}
