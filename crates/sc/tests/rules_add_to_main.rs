//! A branch's own `.sc-governance` adds to `main`'s rules (studio lead's
//! decision on issue #44, threat T128). First each kind of line in
//! `Governance::merge`, then every path that asks which rules bind a branch.
//! In the tests, `main`'s file is written after the branch has its own, so
//! no approval of the own file ever happened.

mod addrules;

use addrules::as_older_sc;
use sc::crypto::Key;
use sc::gov::{self, Governance, IntegrityMode};
use sc::repo::{By, CommitOpts, ImportOpts, Repo, RepoError};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

// ---- the lines, one by one ----

const FROZEN: &str = "2000-01-01 2999-12-31";

fn parse(text: &str) -> Governance {
    Governance::parse(text).unwrap()
}
fn merged(main: &str, own: &str) -> Governance {
    Governance::merge(parse(main), parse(own), "rel", 20_000)
}
fn pk(k: &Key) -> String {
    gov::public_key_hex(k).unwrap()
}
fn hex(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

/// Whatever one file alone refuses or asks for, the two together do, for
/// every pair of lines in either order. This is the whole promise of #44.
#[test]
fn merged_rules_are_never_weaker_than_either_file() {
    let lines = [
        "",
        "branch rel",
        "branch rel other",
        "protect q src/**",
        "owner src/** ann",
        "approvals 3",
        "agent-deny * secret/**",
        "agent-deny claude q",
        "freeze rel 2000-01-01 2999-12-31",
        "hold",
        "integrity off",
        "integrity review",
        "check t sh tools/t.sh",
        "check t true",
        "audit a block=low builtin:secrets",
        "audit a block=never builtin:secrets",
        "audit a builtin:risky-code",
        "holdout hidden/**",
        "tests qa/**",
    ];
    let paths = [
        "q",
        "src/a",
        "secret/x",
        "tools/t.sh",
        "hidden/t",
        "qa/x",
        "z",
    ];
    let weaker = |all: &Governance, one: &Governance| -> Option<String> {
        for b in ["rel", "other"] {
            if one.is_protected_branch(b) && !all.is_protected_branch(b) {
                return Some(format!("{b} is no longer protected"));
            }
            if one.frozen(b, 20_000).is_some() && all.frozen(b, 20_000).is_none() {
                return Some(format!("{b} is no longer frozen"));
            }
        }
        for p in paths {
            if one.protection(p).is_some() && all.protection(p).is_none() {
                return Some(format!("{p} is no longer protected"));
            }
            for a in ["claude", "other"] {
                if one.agent_denied(a, p).is_some() && all.agent_denied(a, p).is_none() {
                    return Some(format!("{a} may now change {p}"));
                }
            }
        }
        if all.min_approvals < one.min_approvals {
            return Some("fewer approvals".into());
        }
        if one.hold && !all.hold {
            return Some("no hold".into());
        }
        if all.integrity > one.integrity {
            return Some("looser integrity".into());
        }
        if one.checks.iter().any(|c| !all.checks.contains(c)) {
            return Some("a check is gone".into());
        }
        for a in &one.audits {
            let blocks = |s| a.block.is_some_and(|b| s >= b);
            let kept = all
                .audits
                .iter()
                .find(|x| x.name == a.name && x.kind == a.kind);
            let Some(kept) = kept else {
                return Some("an audit is gone".into());
            };
            use sc::audit::Severity::*;
            for s in [Info, Low, Medium, High, Critical] {
                if blocks(s) && kept.block.is_none_or(|b| s < b) {
                    return Some(format!("a {s} finding no longer blocks"));
                }
            }
        }
        None
    };
    for main in lines {
        for own in lines {
            let g = merged(main, own);
            for one in [main, own] {
                assert_eq!(weaker(&g, &parse(one)), None, "main {main:?} own {own:?}");
            }
        }
    }
}

#[test]
fn the_same_check_or_audit_twice_runs_once_and_a_different_one_runs_too() {
    let main = "check t cargo test\naudit s builtin:secrets\n";
    let t = |c: &str| ("t".to_string(), c.to_string());
    let g = merged(
        main,
        "check t cargo test\naudit s block=low builtin:secrets\n",
    );
    assert_eq!(g.checks, [t("cargo test")]);
    assert_eq!(g.audits.len(), 1);
    assert_eq!(g.audits[0].block, Some(sc::audit::Severity::Low));
    let g = merged(main, "check t true\naudit s builtin:mutants\n");
    assert_eq!(g.checks, [t("cargo test"), t("true")], "main's first");
    assert_eq!(g.audits.len(), 2);
}

/// Without a line, a file means the default, `strict`: silence is not `off`.
#[test]
fn integrity_is_the_stricter_of_the_two() {
    assert_eq!(
        merged("hold", "integrity off").integrity,
        IntegrityMode::Strict
    );
    assert_eq!(
        merged("integrity off", "hold").integrity,
        IntegrityMode::Strict
    );
    let both = merged("integrity review", "integrity off");
    assert_eq!(both.integrity, IntegrityMode::Review);
}

/// `tests` and `holdout` name files a replay puts back or takes from the
/// branch, and audits skip. `tests src/**` in a branch's own file would run
/// the old code against the old tests and call it a pass. On a branch `main`
/// protects its own lines never do that; a held-out path is still protected.
#[test]
fn own_tests_and_holdout_lines_do_not_steer_what_main_checks() {
    let g = merged(
        "branch rel\ntests qa/**\n",
        "tests src/**\nholdout lib/**\n",
    );
    assert!(g.is_listed_test("qa/a") && !g.is_listed_test("src/a"));
    assert!(!g.is_holdout("lib/a") && g.protection("lib/a").is_some());
    let free = merged(
        "tests qa/**\n",
        "branch rel\ntests src/**\nholdout lib/**\n",
    );
    assert!(free.is_listed_test("qa/a") && free.is_listed_test("src/a"));
    assert!(free.is_holdout("lib/a"));
}

/// Evidence names the exact files used.
#[test]
fn the_hash_names_both_files_and_one_file_stays_itself() {
    let (a, b) = (parse("hold\n").hash, parse("approvals 2\n").hash);
    assert_eq!(merged("hold\n", "approvals 2\n").hash, format!("{a}+{b}"));
    assert_eq!(merged("hold\n", "hold\n").hash, a);
}

#[test]
fn approvers_of_both_files_are_named() {
    let g = merged(
        &format!("approver ann {}\n", hex(1)),
        &format!("approver bob {}\napprover ann {}\n", hex(2), hex(3)),
    );
    assert_eq!(g.approver_names(), ["ann", "bob"]);
}

// ---- repositories ----

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}
fn agent() -> By {
    By {
        person: Some("p".into()),
        agent: Some("claude".into()),
        model: Some("m".into()),
    }
}
fn put(root: &Path, p: &str, s: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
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
fn tip(r: &Repo, b: &str) -> Option<String> {
    r.branches().unwrap().get(b).cloned()
}
fn set_ref(root: &Path, b: &str, id: &str) {
    let p = root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"][b] = id.into();
    fs::write(&p, refs.to_string()).unwrap();
}
fn git(dir: &Path, args: &[&str]) {
    let o = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .env("GIT_AUTHOR_NAME", "A")
        .env("GIT_AUTHOR_EMAIL", "a@example.com")
        .env("GIT_COMMITTER_NAME", "A")
        .env("GIT_COMMITTER_EMAIL", "a@example.com")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", dir.join("none"))
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}: {o:?}");
}

/// `main` and `rel` in a Git repository, imported into `r` and pushed to a
/// shared repository. `rel` has the rules file `own`; `main` got `main_rules`
/// after that. HEAD is on `rel`.
struct W {
    _d: tempfile::TempDir,
    src: PathBuf,
    root: PathBuf,
    r: Repo,
    hub: PathBuf,
}

fn world(main_rules: &str, own: &str) -> W {
    let W {
        _d: d,
        src,
        root,
        r,
        hub,
    } = start_of_all();
    let ann = person("ann");
    let import = || r.import_git(&src, &ImportOpts::default(), &ann, None);
    let push = |b: &str| r.push(&hub, b, &ann, None, None);
    for (b, rules) in [("rel", own), ("main", main_rules)] {
        git(&src, &["checkout", "-q", b]);
        put(&src, ".sc-governance", rules);
        git(&src, &["add", "-A"]);
        git(&src, &["commit", "-q", "-m", "rules"]);
        import().unwrap();
        push(b).unwrap();
    }
    git(&src, &["checkout", "-q", "rel"]);
    r.switch("rel", None, false, &ann).unwrap();
    W {
        _d: d,
        src,
        root,
        r,
        hub,
    }
}

/// Before there are any rules: the same in every world, so made once and
/// copied.
fn start_of_all() -> W {
    // Each file with what is in it, each folder without.
    type All = Vec<(PathBuf, Option<Vec<u8>>)>;
    fn read(top: &Path, dir: &Path, all: &mut All) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let is_dir = p.is_dir();
            let data = (!is_dir).then(|| fs::read(&p).unwrap());
            all.push((p.strip_prefix(top).unwrap().into(), data));
            if is_dir {
                read(top, &p, all);
            }
        }
    }
    static MADE: std::sync::OnceLock<All> = std::sync::OnceLock::new();
    let made = MADE.get_or_init(|| {
        let d = tempfile::tempdir().unwrap();
        let w = |n: &str| d.path().join(n);
        let (src, root, hub) = (w("src"), w("w"), w("hub"));
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&root).unwrap();
        let r = Repo::init(&root).unwrap();
        put(&root, ".sc-visibility", "public **\n");
        git(&src, &["init", "-q", "--template="]);
        put(&src, ".sc-visibility", "public **\n");
        put(&src, "a", "1\n");
        git(&src, &["add", "-A"]);
        git(&src, &["commit", "-q", "-m", "start"]);
        git(&src, &["branch", "rel"]);
        Repo::init_bare(&hub, None).unwrap();
        let ann = person("ann");
        r.import_git(&src, &ImportOpts::default(), &ann, None)
            .unwrap();
        for b in ["main", "rel"] {
            r.push(&hub, b, &ann, None, None).unwrap();
        }
        let mut all = All::new();
        read(d.path(), d.path(), &mut all);
        all
    });
    let d = tempfile::tempdir().unwrap();
    for (p, data) in made {
        match data {
            Some(data) => fs::write(d.path().join(p), data).unwrap(),
            None => fs::create_dir(d.path().join(p)).unwrap(),
        }
    }
    W::at(d)
}

impl W {
    fn at(d: tempfile::TempDir) -> W {
        W {
            src: d.path().join("src"),
            root: d.path().join("w"),
            hub: d.path().join("hub"),
            r: Repo::open(&d.path().join("w")).unwrap(),
            _d: d,
        }
    }
    fn at_hub(&self, b: &str) -> Option<String> {
        tip(&Repo::open(&self.hub).unwrap(), b)
    }
    fn push(&self, b: &str) -> Result<(), RepoError> {
        let r = self.r.push(&self.hub, b, &person("p"), None, None);
        r.map(|_| ())
    }
    /// A commit on the new branch `work` that this client did not judge.
    fn work(&self, file: &str, by: By) -> String {
        self.r.switch("work", None, true, &person("p")).unwrap();
        put(&self.root, file, "new\n");
        let id = as_older_sc(&self.root, || commit(&self.r, "work", by));
        self.r.switch("rel", None, false, &person("p")).unwrap();
        id
    }
    fn approve(&self, id: &str, k: &Key, name: &str, over: bool) {
        let by = person(name);
        self.r.approve(id, "rel", k, name, over, "", &by).unwrap();
    }
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let to = to.join(e.file_name());
        if e.path().is_dir() {
            copy(&e.path(), &to);
        } else {
            fs::copy(e.path(), to).unwrap();
        }
    }
}

/// The same change to `rel` by every way in, each in its own copy of one
/// world.
fn every_way(main: &str, own: &str, file: &str, by: &By) -> Vec<(&'static str, bool)> {
    let mut out = Vec::new();
    let mut took = |way, before: Option<String>, after: Option<String>, ok: bool| {
        assert_eq!(ok, before != after, "{way}: said {ok}");
        out.push((way, ok));
    };
    let start = world(main, own);
    for way in ["commit", "merge", "push", "pull", "land", "import"] {
        let d = tempfile::tempdir().unwrap();
        copy(start._d.path(), d.path());
        let w = W::at(d);
        let p = person("p");
        let local = tip(&w.r, "rel");
        let shared = w.at_hub("rel");
        match way {
            "commit" => {
                put(&w.root, file, "new\n");
                let ok = try_commit(&w.r, "direct", by.clone()).is_ok();
                took(way, local, tip(&w.r, "rel"), ok);
            }
            "merge" => {
                w.work(file, by.clone());
                let ok = w.r.merge("work", &p, None).is_ok();
                took(way, local, tip(&w.r, "rel"), ok);
            }
            "push" | "pull" => {
                let x = w.work(file, by.clone());
                set_ref(&w.root, "rel", &x);
                let ok = if way == "push" {
                    w.push("rel").is_ok()
                } else {
                    let hub = Repo::open(&w.hub).unwrap();
                    hub.pull(&w.root, "rel", false, &p, None, None).is_ok()
                };
                took(way, shared, w.at_hub("rel"), ok);
            }
            "land" => {
                w.work(file, by.clone());
                let ok = w.r.land(&w.hub, "work", "rel", &p, None, None).is_ok();
                took(way, shared, w.at_hub("rel"), ok);
            }
            _ => {
                put(&w.src, file, "new\n");
                git(&w.src, &["add", "-A"]);
                git(&w.src, &["commit", "-q", "-m", "change"]);
                let ok =
                    w.r.import_git(&w.src, &ImportOpts::default(), by, None)
                        .is_ok();
                took(way, local, tip(&w.r, "rel"), ok);
            }
        }
    }
    out
}

/// Parity: a rule in `main`'s file binds `rel`, which has a file of its own,
/// by every way in, and so does the same rule in the own file.
#[test]
fn every_way_in_gives_the_same_answer() {
    let p = &person("p");
    let harmless = "approvals 1\n";
    let frozen = &*format!("freeze rel {FROZEN}\n");
    // Side by side: every one has worlds of its own.
    std::thread::scope(|s| {
        for (main, own) in [(frozen, harmless), (harmless, frozen)] {
            s.spawn(move || {
                let r = every_way(main, own, "q", p);
                assert!(r.iter().all(|x| !x.1), "frozen: {main:?} + {own:?}: {r:?}");
            });
        }
        let guard = "branch rel\nprotect q\n";
        for (main, own) in [
            (guard, harmless),
            (harmless, guard),
            // The two together: one names the branch, the other the path.
            ("protect q\n", "branch rel\n"),
            ("branch rel\n", "protect q\n"),
        ] {
            s.spawn(move || {
                let r = every_way(main, own, "q", p);
                assert!(r.iter().all(|x| !x.1), "guarded: {main:?} + {own:?}: {r:?}");
                // What no rule names lands by every way but `land`, which never
                // moves a protected branch.
                let r = every_way(main, own, "z", p);
                let ok = r.iter().all(|x| x.1 == (x.0 != "land"));
                assert!(ok, "free path: {main:?} + {own:?}: {r:?}");
            });
        }
        // A push or pull does not judge who wrote what on an unprotected branch
        // (with or without #44), so agent rules are for the other four.
        let deny = "agent-deny * q\n";
        let r = every_way(deny, harmless, "q", &agent());
        let ok = r.iter().all(|x| x.1 == matches!(x.0, "push" | "pull"));
        assert!(ok, "agent: {r:?}");
        let r = every_way(harmless, "", "q", p);
        assert!(r.iter().all(|x| x.1), "nothing guards rel: {r:?}");
    });
}

#[test]
fn mains_hold_stops_undo_on_a_branch_with_its_own_file() {
    let w = world("hold\n", "approvals 1\n");
    put(&w.root, "z", "1\n");
    commit(&w.r, "z", person("p"));
    assert!(w.r.undo(&person("p"), None).is_err());
}

// ---- approvals ----

/// The approver only `rel`'s own file names does not answer for what `main`
/// asks, by a merge or a push, under a name of their own or `main`'s
/// approver's. `main`'s approver does.
#[test]
fn an_approver_the_branch_brings_does_not_satisfy_main() {
    let (alice, friend) = (Key::generate().unwrap(), Key::generate().unwrap());
    for name in ["friend", "alice"] {
        for frozen in [false, true] {
            let guard = if frozen {
                format!("freeze rel {FROZEN}\n")
            } else {
                "branch rel\nprotect q\n".to_string()
            };
            let w = world(
                &format!("{guard}approver alice {}\n", pk(&alice)),
                &format!("approver {name} {}\n", pk(&friend)),
            );
            let x = w.work("q", person("mallory"));
            w.approve(&x, &friend, name, true);
            let r = w.r.merge("work", &person("mallory"), None);
            assert!(r.is_err(), "merged on {name}'s approval: {r:?}");
            let before = w.at_hub("rel");
            // The same merge by a client that does not check, then pushed.
            let own_only = as_older_sc(&w.root, || w.r.merge("work", &person("mallory"), None));
            if own_only.is_ok() {
                let _ = w.push("rel");
            }
            assert_eq!(w.at_hub("rel"), before, "the shared repository took it");
            // Back to before, and with alice's approval.
            let w = world(
                &format!("{guard}approver alice {}\n", pk(&alice)),
                &format!("approver {name} {}\n", pk(&friend)),
            );
            let x = w.work("q", person("mallory"));
            w.approve(&x, &alice, "alice", true);
            w.r.merge("work", &person("mallory"), None).unwrap();
            w.push("rel").unwrap();
            let ev = w.r.evidence("rel", 0, None).unwrap();
            assert_eq!(ev.summary.violations, 0, "{:?}", ev.commits);
        }
    }
}

/// `main` asks for approval and lists nobody: nobody can give it, and the
/// branch cannot name someone. Where `main` asks for none on the branch, the
/// branch's approvers answer for the paths `main` names.
#[test]
fn a_branch_names_approvers_only_where_main_asks_for_none() {
    let friend = Key::generate().unwrap();
    let own = format!("branch rel\napprover friend {}\n", pk(&friend));
    let frozen = format!("freeze rel {FROZEN}\n");
    for (main, ok) in [
        ("branch rel\nprotect q\n", false),
        (frozen.as_str(), false),
        ("protect q\n", true),
    ] {
        let w = world(main, &own);
        let x = w.work("q", person("mallory"));
        w.approve(&x, &friend, "friend", true);
        let r = w.r.merge("work", &person("mallory"), None);
        assert_eq!(r.is_ok(), ok, "{main:?}: {r:?}");
    }
}

/// A weakened test is on no list of paths. `main` protects `rel`, so `main`'s
/// approver answers for it, not the branch's.
#[test]
fn mains_approver_answers_for_a_weakened_test() {
    let (ann, friend) = (Key::generate().unwrap(), Key::generate().unwrap());
    for (k, name, ok) in [(&friend, "friend", false), (&ann, "ann", true)] {
        let w = world(
            &format!("branch rel\ntests a\napprover ann {}\n", pk(&ann)),
            &format!("approver friend {}\n", pk(&friend)),
        );
        w.r.switch("work", None, true, &person("p")).unwrap();
        fs::remove_file(w.root.join("a")).unwrap();
        let x = commit(&w.r, "drop test data", person("mallory"));
        w.r.switch("rel", None, false, &person("p")).unwrap();
        w.approve(&x, k, name, false);
        let r = w.r.merge("work", &person("p"), None);
        assert_eq!(r.is_ok(), ok, "{name}: {r:?}");
    }
}

/// Both files guard `rel`: each needs its own approver, its own owner and
/// its own number, and the higher number counts for the two together.
#[test]
fn each_file_needs_its_own_approver_owner_and_number() {
    let keys: Vec<Key> = (0..3).map(|_| Key::generate().unwrap()).collect();
    let (a, b, c) = (pk(&keys[0]), pk(&keys[1]), pk(&keys[2]));
    let landed = &|main: &str, own: &str, who: &[(usize, &str)]| {
        let w = world(main, own);
        let x = w.work("src/a", person("mallory"));
        for (k, name) in who {
            w.approve(&x, &keys[*k], name, false);
        }
        w.r.merge("work", &person("mallory"), None).is_ok()
    };
    type Who = &'static [(usize, &'static str)];
    let mut all: Vec<(String, String, Who, bool)> = vec![];
    let mut lands = |main: &str, own: &str, who, yes| {
        all.push((main.into(), own.into(), who, yes));
    };
    let main = format!("branch rel\nprotect src/**\napprover ann {a}\n");
    let own = format!("branch rel\nprotect src/**\napprover bob {b}\n");
    lands(&main, &own, &[(0, "ann")], false);
    lands(&main, &own, &[(1, "bob")], false);
    lands(&main, &own, &[(0, "ann"), (1, "bob")], true);
    // Owners: `main`'s stay owners whatever the branch's file says.
    let list = format!("approver ann {a}\napprover bob {b}\n");
    let main = format!("branch rel\nowner src/** ann\n{list}");
    let own = format!("owner src/** bob\n{list}");
    lands(&main, &own, &[(1, "bob")], false);
    lands(&main, &own, &[(0, "ann")], false);
    lands(&main, &own, &[(0, "ann"), (1, "bob")], true);
    // A branch that lists nobody relies on `main`'s list.
    let main = format!("approver ann {a}\n");
    let own = "branch rel\nprotect src/**\n";
    lands(&main, own, &[], false);
    lands(&main, own, &[(0, "ann")], true);
    // The number: the higher one, whoever sets it.
    let list = format!("approver ann {a}\napprover bob {b}\napprover cy {c}\n");
    let guard = format!("branch rel\nprotect src/**\n{list}");
    for (main, own) in [
        (format!("approvals 2\n{guard}"), "approvals 1\n".to_string()),
        (guard.clone(), "approvals 2\n".to_string()),
        ("approvals 2\n".to_string(), guard.clone()),
    ] {
        lands(&main, &own, &[(0, "ann")], false);
        lands(&main, &own, &[(0, "ann"), (2, "cy")], true);
    }
    assert_eq!(all.len(), 14);
    // Four at a time, each in a world of its own.
    std::thread::scope(|s| {
        for part in all.chunks(4) {
            s.spawn(move || {
                for (main, own, who, yes) in part {
                    let here = landed(main, own, who);
                    assert_eq!(here, *yes, "{main} + {own}, by {who:?}");
                }
            });
        }
    });
}

// ---- checks ----

/// `main`'s check still runs when the branch's file has one of the same name
/// that always passes, and the record needs a runner both files list.
#[test]
fn mains_checks_and_runners_still_decide() {
    let (ci, own_ci) = (Key::generate().unwrap(), Key::generate().unwrap());
    let main = format!("branch rel\ncheck t test ! -e q\nrunner ci {}\n", pk(&ci));
    let own = format!("check t true\nrunner mine {}\n", pk(&own_ci));
    let w = world(&main, &own);
    let x = w.work("q", person("p"));
    let v =
        w.r.verify(&x, "rel", Some(("ci", &ci)), &person("p"), None)
            .unwrap();
    assert!(!v.record.passed() && v.record.checks.len() == 2, "{v:?}");
    let w = world(&main, &own);
    let x = w.work("z", person("p"));
    for (name, k) in [("mine", &own_ci), ("ci", &ci)] {
        let v = w.r.verify(&x, "rel", Some((name, k)), &person("p"), None);
        assert!(v.unwrap().record.passed());
        // Neither list alone will do: the two have no runner in common.
        assert!(w.r.merge("work", &person("p"), None).is_err(), "{name}");
    }
    let both = format!("check t true\nrunner ci {}\n", pk(&ci));
    let w = world(&main, &both);
    let x = w.work("z", person("p"));
    w.r.verify(&x, "rel", Some(("ci", &ci)), &person("p"), None)
        .unwrap();
    w.r.merge("work", &person("p"), None).unwrap();
    w.push("rel").unwrap();
    // The record holds both files' checks: evidence accepts it.
    let ev = w.r.evidence("rel", 0, None).unwrap();
    assert_eq!(ev.summary.violations, 0, "{:?}", ev.commits);
    // Where `main` does not protect the branch, the branch's own runner signs.
    let main = format!("check m true\nrunner ci {}\n", pk(&ci));
    let own = format!("branch rel\nrunner mine {}\n", pk(&own_ci));
    let w = world(&main, &own);
    let x = w.work("z", person("p"));
    w.r.verify(&x, "rel", Some(("mine", &own_ci)), &person("p"), None)
        .unwrap();
    w.r.merge("work", &person("p"), None).unwrap();
}

/// `audit` lines of one name with different commands both run, and what
/// blocks is read from each one's own line.
#[test]
fn an_audit_redefined_as_never_blocking_still_blocks() {
    let finding = r#"{"rule":"r","severity":"high","message":"m"}"#;
    let finds = if cfg!(windows) {
        format!("audit a block=low echo {finding}>>\"%SC_AUDIT_FINDINGS%\" & exit /b 1\n")
    } else {
        format!("audit a block=low printf '%s\\n' '{finding}' >> \"$SC_AUDIT_FINDINGS\"; exit 1\n")
    };
    let finds = finds.as_str();
    let never = "audit a block=never builtin:secrets\n";
    for (main, own) in [(finds, never), (never, finds)] {
        let w = world(&format!("branch rel\n{main}"), own);
        let x = w.work("z", person("p"));
        let rep = w.r.run_audits(&x, "rel", Some("a"), None).unwrap();
        assert_eq!(rep.audits.len(), 2);
        // Blocked by what it found, not because it could not run.
        assert!(rep.audits.iter().all(|a| a.completed), "{:?}", rep.audits);
        w.r.verify(&x, "rel", None, &person("p"), None).unwrap();
        let rec = w.r.check_records(&x).unwrap().pop().unwrap();
        let gov = w.r.branch_rules("rel", tip(&w.r, "rel").as_deref(), None);
        assert_eq!(rec.blocking_audits(&gov.unwrap()), ["a"]);
        assert!(w.r.merge("work", &person("p"), None).is_err());
    }
}

/// An own file does not let an agent delete a test: not by `integrity off`,
/// nor by `tests` lines that make the place it is parked look like tests.
/// Its `tests` lines still guard what they name.
#[test]
fn own_lines_do_not_hide_test_findings() {
    for (main, own) in [
        ("tests qa/**\n", "integrity off\n"),
        ("tests qa/**\n", "tests lib/**\n"),
        ("approvals 1\n", "tests qa/**\n"),
    ] {
        let w = world(main, own);
        put(&w.root, "qa/data.txt", "expected\n");
        commit(&w.r, "test data", person("p"));
        fs::remove_file(w.root.join("qa/data.txt")).unwrap();
        put(&w.root, "lib/data.txt", "expected\n");
        let r = try_commit(&w.r, "park it", agent());
        assert!(
            matches!(r, Err(RepoError::Integrity(_))),
            "{main:?} + {own:?}: {r:?}"
        );
    }
}

// ---- new and replaced branches ----

/// The remote's index keeps each commit's own file, never the merged rules,
/// so a freeze `main` gains after it was filled counts at once.
#[test]
fn a_warm_index_sees_what_main_gained() {
    let w = world("approvals 1\n", "approvals 2\n");
    w.work("z", person("p"));
    w.push("work").unwrap();
    assert!(w.hub.join(".sc/local/rules-index").exists());
    w.r.switch("main", None, false, &person("p")).unwrap();
    put(
        &w.root,
        ".sc-governance",
        &format!("freeze later {FROZEN}\n"),
    );
    commit(&w.r, "freeze later", person("p"));
    w.push("main").unwrap();
    w.r.switch("rel", None, false, &person("p")).unwrap();
    w.r.switch("later", None, true, &person("p")).unwrap();
    put(&w.root, "y", "1\n");
    as_older_sc(&w.root, || commit(&w.r, "new", person("p")));
    assert!(w.push("later").is_err() && w.at_hub("later").is_none());
}

/// A branch `main` protects cannot start from one that only protects itself:
/// its own approvers let the commit in, not `main`'s.
#[test]
fn a_branch_main_protects_does_not_start_from_a_self_protected_one() {
    for (main, ok) in [("branch final\n", false), ("branch final rel\n", true)] {
        let w = world(main, "branch rel\n");
        put(&w.root, "z", "1\n");
        commit(&w.r, "z", person("p"));
        let r = w.r.create_branch("final", None, &person("p"));
        assert_eq!(r.is_ok(), ok, "{main:?}: {r:?}");
    }
    // `main` has no say over this name: as before.
    let w = world("approvals 1\n", "branch rel mine\n");
    put(&w.root, "z", "1\n");
    commit(&w.r, "z", person("p"));
    w.r.create_branch("mine", None, &person("p")).unwrap();
}

/// A branch `main` protects that has no commits here is not started by a
/// plain commit, whatever the working tree's rules file says.
#[test]
fn a_plain_commit_does_not_start_a_branch_main_protects() {
    let w = world("branch final\n", "approvals 1\n");
    let p = w.root.join(".sc/refs.json");
    let refs = fs::read_to_string(&p).unwrap();
    let mut refs: serde_json::Value = serde_json::from_str(&refs).unwrap();
    refs["head"] = "final".into();
    fs::write(&p, refs.to_string()).unwrap();
    let r = try_commit(&w.r, "start it", person("p"));
    assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
}

/// `pull --take-remote` in a repository without a remote: `main`'s guard on
/// `rel` holds though neither `rel`'s file nor the current branch's names it.
#[test]
fn a_pull_does_not_replace_a_branch_main_guards() {
    let w = world("branch rel\n", "approvals 1\n");
    let twin = w._d.path().join("twin");
    let (t, _) = Repo::clone_from(&w.root, &twin, &person("p"), None, None).unwrap();
    put(&w.root, "z", "here\n");
    commit(&w.r, "here", person("p"));
    put(&twin, "z", "there\n");
    commit(&t, "there", person("p"));
    let before = tip(&w.r, "rel");
    w.r.switch("side", None, true, &person("p")).unwrap();
    let r = w.r.pull(&twin, "rel", true, &person("p"), None, None);
    assert!(r.is_err() && tip(&w.r, "rel") == before, "{r:?}");
}

/// A rules file nobody can read on `main` would stop every branch, so none
/// gets there: not by a commit, nor by a push from a client that skips that.
#[test]
fn a_broken_rules_file_does_not_reach_main() {
    let w = world("approvals 1\n", "approvals 1\n");
    w.r.switch("main", None, false, &person("p")).unwrap();
    put(&w.root, ".sc-governance", "nonsense\n");
    assert!(try_commit(&w.r, "broken", person("p")).is_err());
    put(&w.root, ".sc-governance", "approvals 1\n");
    w.r.switch("rel", None, false, &person("p")).unwrap();
    let (src, before) = (&w.src, tip(&w.r, "main"));
    git(src, &["checkout", "-q", "main"]);
    put(src, ".sc-governance", "nonsense\n");
    git(src, &["commit", "-q", "-am", "broken"]);
    let r =
        w.r.import_git(src, &ImportOpts::default(), &person("p"), None);
    let why = r.unwrap_err().to_string();
    assert!(why.contains("line 1"), "{why}");
    assert_eq!(tip(&w.r, "main"), before);
}

type Json = serde_json::Value;

/// An object of the repository as it is stored, without its first line.
fn read_object(root: &Path, id: &str) -> Json {
    let raw = fs::read(root.join(".sc/objects").join(&id[..2]).join(&id[2..])).unwrap();
    let start = raw.iter().position(|b| *b == b'\n').unwrap() + 1;
    serde_json::from_slice(&raw[start..]).unwrap()
}
/// Stores an object made by hand.
fn write_object(root: &Path, kind: &str, body: &str) -> String {
    let full = format!("sc-{kind}\n{body}");
    let id = sc::crypto::hex(&sc::crypto::public_id(full.as_bytes()));
    let at = root.join(".sc/objects").join(&id[..2]).join(&id[2..]);
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    fs::write(at, full).unwrap();
    id
}

/// A commit on top of `parent` with a rules file nobody can read: `sc
/// commit` refuses it.
fn broken_rules_on(root: &Path, parent: &str) -> String {
    let mut c = read_object(root, parent);
    let mut tree = read_object(root, c["tree"].as_str().unwrap());
    tree["files"][".sc-governance"] = write_object(root, "blob", "nonsense\n").into();
    c["tree"] = write_object(root, "tree", &tree.to_string()).into();
    c["parents"] = serde_json::json!([parent]);
    write_object(root, "commit", &c.to_string())
}

/// Nothing takes a broken rules file to `main`, where it stops every branch,
/// or to a branch of a shared repository, where it stops every new one.
#[test]
fn a_broken_rules_file_moves_nowhere() {
    let w = world("approvals 1\n", "approvals 1\n");
    let p = person("p");
    let refused = |r: Result<(), RepoError>| {
        let why = r.expect_err("took it").to_string();
        assert!(why.contains("does not parse"), "{why}");
    };
    let good = tip(&w.r, "main").unwrap();
    w.r.switch("main", None, false, &p).unwrap();
    w.r.create_branch("side", None, &p).unwrap();
    w.push("side").unwrap();
    let broken = broken_rules_on(&w.root, &good);
    set_ref(&w.root, "side", &broken);

    // By a push or an import, to an existing branch or a new one.
    refused(w.push("side"));
    refused(w.r.create_branch("new", Some(&broken), &p).map(|_| ()));
    git(&w.src, &["checkout", "-q", "rel"]);
    put(&w.src, ".sc-governance", "nonsense\n");
    git(&w.src, &["commit", "-q", "-am", "broken"]);
    let import = w.r.import_git(&w.src, &ImportOpts::default(), &p, None);
    refused(import.map(|_| ()));

    // By a fast-forward onto `main`, before any file changes.
    refused(w.r.merge("side", &p, None).map(|_| ()));
    assert_eq!(
        fs::read(w.root.join(".sc-governance")).unwrap(),
        b"approvals 1\n"
    );
    assert_eq!(tip(&w.r, "main").unwrap(), good);

    // By a pull from a repository whose `main` an older `sc` let break. A
    // clone of it still shows what is there.
    let other = tempfile::tempdir().unwrap();
    copy(&w.root, other.path());
    set_ref(other.path(), "main", &broken);
    w.r.set_remote(&w.hub).unwrap();
    let pull = |r: &Repo, take| {
        r.pull(other.path(), "main", take, &p, None, None)
            .map(|_| ())
    };
    refused(pull(&w.r, false));
    refused(pull(&w.r, true));
    let c = tempfile::tempdir().unwrap();
    Repo::clone_from(other.path(), &c.path().join("c"), &p, None, None).unwrap();

    // `main` was broken here and a pull mended it: an undo keeps it mended.
    let hurt = tempfile::tempdir().unwrap();
    copy(other.path(), hurt.path());
    put(hurt.path(), ".sc-governance", "nonsense\n");
    put(&w.root, "b", "1\n");
    let mended = commit(&w.r, "on main", p.clone());
    copy(&w.root, other.path());
    let h = Repo::open(hurt.path()).unwrap();
    h.set_remote(&w.hub).unwrap();
    pull(&h, true).unwrap();
    assert_eq!(tip(&h, "main").unwrap(), mended);
    refused(h.undo(&p, None).map(|_| ()));
}

// ---- a freeze guards like `branch` does (review of #97) ----

/// `main` freezes `rel` and asks for the check `t` there, signed by `ci`.
/// Whether the shared repository takes a change that alice approved, adding
/// `file` and with a record signed by `signer`.
fn frozen_takes(own: &str, file: &str, check: &str, signer: (&str, &Key), ci: &Key) -> bool {
    let alice = Key::generate().unwrap();
    let main = format!(
        "freeze rel {FROZEN}\ncheck t {check}\nrunner ci {}\napprover alice {}\n",
        pk(ci),
        pk(&alice)
    );
    let w = world(&main, own);
    let p = person("mallory");
    let x = w.work(file, p.clone());
    w.r.verify(&x, "rel", Some(signer), &p, None).unwrap();
    w.approve(&x, &alice, "alice", true);
    w.r.merge("work", &p, None).unwrap();
    w.push("rel").is_ok()
}

#[test]
fn on_a_branch_main_freezes_its_checks_and_runners_still_decide() {
    let (ci, mine) = (Key::generate().unwrap(), Key::generate().unwrap());
    let ours = ("ci", &ci);
    assert!(frozen_takes("", "z", "true", ours, &ci));
    // The branch's own runner does not answer `main`'s check...
    let own = format!("runner mine {}\n", pk(&mine));
    assert!(!frozen_takes(&own, "z", "true", ("mine", &mine), &ci));
    // ...and its own `holdout` line does not hide a file from it.
    for own in ["", "holdout q\n"] {
        assert!(!frozen_takes(own, "q", "test ! -e q", ours, &ci), "{own:?}");
    }
}

/// Freeze lines stay in `main`'s file. Before and after its days one changes
/// nothing: the branch's own test lines steer its replay and its own runner
/// signs.
#[test]
fn a_freeze_guards_only_while_it_lasts() {
    let main = |days: &str| format!("freeze rel {days}\ncheck m true\nrunner ci {}\n", hex(1));
    let own = format!(
        "tests cases/**\nholdout q\ncheck z sh s\nrunner mine {}\n",
        hex(2)
    );
    // `merged` asks about 2024-10-04.
    for (days, over) in [
        ("2024-10-04 2024-10-04", false),
        ("2024-10-01 2024-10-03", true),
        ("2024-10-05 2024-10-09", true),
    ] {
        let g = merged(&main(days), &own);
        assert_eq!(g.is_listed_test("cases/a"), over, "{days}");
        assert_eq!(g.is_holdout("q"), over, "{days}");
        assert_eq!(g.is_check_script("s"), over, "{days}");
    }
    // The branch's own freeze is not `main` guarding it.
    let on = "freeze rel 2024-10-01 2024-10-31\n";
    let g = merged(&format!("runner ci {}\n", hex(1)), &format!("{on}{own}"));
    assert!(g.is_listed_test("cases/a") && g.is_holdout("q") && g.is_check_script("s"));

    let (ci, mine) = (Key::generate().unwrap(), Key::generate().unwrap());
    let own = format!("branch rel\nrunner mine {}\n", pk(&mine));
    let lands = |freeze: &str| {
        let w = world(
            &format!("{freeze}check m true\nrunner ci {}\n", pk(&ci)),
            &own,
        );
        let p = person("p");
        let x = w.work("z", p.clone());
        w.r.verify(&x, "rel", Some(("mine", &mine)), &p, None)
            .unwrap();
        w.r.merge("work", &p, None)
            .map(|m| m.outcome)
            .map_err(|e| e.to_string())
    };
    for freeze in [
        "",
        "freeze rel 2000-01-01 2000-01-02\n",
        "freeze rel 2999-01-01 2999-01-02\n",
    ] {
        assert_eq!(lands(freeze), Ok("merged"), "{freeze:?}");
    }
}

/// By every way in, with a guard in either file: a freeze of `main`'s that is
/// over or to come changes no answer, and one that is on refuses.
/// `gov::tests::a_freeze_guards_like_branch_*` has every kind of line; this
/// one is kept small, as Windows takes minutes for a few hundred worlds.
#[test]
fn every_way_in_takes_a_freeze_only_while_it_lasts() {
    let guard = "branch rel\nprotect q\n";
    let ask = |mains: bool, days: &str| {
        let (main, own) = if mains {
            (guard, "approvals 1\n")
        } else {
            ("approvals 1\n", guard)
        };
        every_way(
            &format!("{main}freeze rel {days}\n"),
            own,
            "z",
            &person("p"),
        )
    };
    std::thread::scope(|s| {
        for mains in [true, false] {
            s.spawn(move || {
                for days in ["2000-01-01 2000-01-02", "2999-01-01 2999-01-02"] {
                    let r = ask(mains, days);
                    let ok = r.iter().all(|x| x.1 == (x.0 != "land"));
                    assert!(ok, "main's: {mains}, {days}: {r:?}");
                }
                let r = ask(mains, FROZEN);
                assert!(r.iter().all(|x| !x.1), "main's: {mains}: {r:?}");
            });
        }
    });
}

/// Evidence asks which freeze a commit met on its own day, not today: this
/// one landed long before `main`'s freeze, signed by the branch's runner.
#[test]
fn evidence_asks_for_the_freeze_of_the_commits_day() {
    let problem = |freeze: &str| {
        let [ci, mine, alice] = [(); 3].map(|()| Key::generate().unwrap());
        let main = format!(
            "freeze rel {freeze}\nrunner ci {}\napprover alice {}\n",
            pk(&ci),
            pk(&alice)
        );
        let own = format!(
            "branch rel\nprotect q\ncheck t true\nrunner mine {}\n",
            pk(&mine)
        );
        let w = world(&main, &own);
        let p = person("mallory");
        let x = w.work("q", p.clone());
        w.r.verify(&x, "rel", Some(("mine", &mine)), &p, None)
            .unwrap();
        w.approve(&x, &alice, "alice", false);
        let mut landed = read_object(&w.root, &x);
        landed["parents"] = serde_json::json!([tip(&w.r, "rel").unwrap(), x]);
        landed["time"] = 86_400.into();
        let id = write_object(&w.root, "commit", &landed.to_string());
        set_ref(&w.root, "rel", &id);
        verdict(&w.r, &id)
    };
    assert_eq!(problem("2000-01-01 2999-12-31"), None);
    assert!(problem("1970-01-01 1970-01-03").is_some());
}

/// The branch's own `tests` line puts its expected output back in a replay,
/// unless `main` has frozen the branch today and so decides what is a test.
#[test]
fn own_tests_lines_steer_the_replay_outside_a_freeze() {
    let replay = |freeze: &str| {
        let own = "branch rel\ncheck t sh ci/run.sh\ntests cases/**\n";
        let w = world(&format!("approvals 1\n{freeze}"), own);
        let p = person("mallory");
        w.r.switch("work", None, true, &p).unwrap();
        as_older_sc(&w.root, || {
            put(&w.root, "code", "good\n");
            put(&w.root, "cases/expect", "good\n");
            put(&w.root, "ci/run.sh", "cmp code cases/expect\n");
            set_ref(&w.root, "rel", &commit(&w.r, "base", person("p")));
        });
        put(&w.root, "code", "bad\n");
        put(&w.root, "cases/expect", "bad\n");
        let x = commit(&w.r, "bad", p.clone());
        w.r.verify(&x, "rel", None, &p, None).unwrap().record.replay
    };
    for freeze in [
        "",
        "freeze rel 2000-01-01 2000-01-02\n",
        "freeze rel 2999-01-01 2999-01-02\n",
    ] {
        assert_eq!(replay(freeze), "failed", "{freeze:?}");
    }
    assert_ne!(replay(&format!("freeze rel {FROZEN}\n")), "failed");
}

/// What lands on a frozen branch is exactly what was approved, whoever also
/// protects the branch: protection compares fewer paths, so it must not
/// take the freeze's place.
#[test]
fn a_frozen_branch_takes_only_the_approved_contents_protected_or_not() {
    let lands = |mains: &str, own: &str, resolution: &str| {
        let alice = Key::generate().unwrap();
        let list = format!("{mains}approver alice {}\n", pk(&alice));
        let w = world(&list, own);
        let p = person("mallory");
        w.r.switch("work", None, true, &p).unwrap();
        put(&w.root, "a", "work\n");
        let x = as_older_sc(&w.root, || commit(&w.r, "work", p.clone()));
        w.r.switch("rel", None, false, &p).unwrap();
        put(&w.root, "a", "rel\n");
        commit(&w.r, "rel", person("p"));
        w.push("rel").unwrap();
        // The freeze starts now.
        git(&w.src, &["checkout", "-q", "main"]);
        put(
            &w.src,
            ".sc-governance",
            &format!("freeze rel {FROZEN}\n{list}"),
        );
        git(&w.src, &["commit", "-q", "-am", "freeze"]);
        w.r.import_git(
            &w.src,
            &ImportOpts {
                branches: vec!["main".into()],
                ..Default::default()
            },
            &person("p"),
            None,
        )
        .unwrap();
        w.push("main").unwrap();
        w.approve(&x, &alice, "alice", true);
        assert_eq!(w.r.merge("work", &p, None).unwrap().outcome, "conflicts");
        put(&w.root, "a", resolution);
        commit(&w.r, "resolve", p);
        w.push("rel").is_ok()
    };
    for (mains, own) in [("", ""), ("", "branch rel\n"), ("branch rel\n", "")] {
        assert!(lands(mains, own, "work\n"), "{mains:?} {own:?}");
        assert!(!lands(mains, own, "unseen\n"), "{mains:?} {own:?}");
    }
}

/// An own `check` line names files as check scripts. That protects them, but
/// they stay code to `main`'s replay and audits.
#[test]
fn own_check_lines_do_not_pass_code_off_as_a_check_script() {
    for guard in ["branch rel", "freeze rel 2000-01-01 2999-12-31"] {
        let g = merged(
            &format!("{guard}\ncheck t sh tests/t.sh\n"),
            "check z cat src/code\naudit y sh tools/y.sh\n",
        );
        assert!(g.is_check_script("tests/t.sh"));
        for own in ["src/code", "tools/y.sh"] {
            assert!(!g.is_check_script(own), "{guard}: {own}");
            assert!(g.protection(own).is_some(), "{guard}: {own}");
        }
    }
    // Where `main` guards nothing, the branch's own lines count.
    assert!(merged("check t true\n", "check z cat src/code\n").is_check_script("src/code"));

    let replay = |own: &str| {
        let w = world("branch rel\ncheck t sh tests/t.sh\n", own);
        as_older_sc(&w.root, || {
            put(&w.root, "src/code", "good\n");
            put(&w.root, "tests/t.sh", "grep -q good src/code\n");
            commit(&w.r, "base", person("p"));
        });
        w.r.switch("work", None, true, &person("p")).unwrap();
        put(&w.root, "src/code", "bad\n");
        put(&w.root, "tests/t.sh", "true\n");
        let x = commit(&w.r, "bad", person("mallory"));
        w.r.switch("rel", None, false, &person("p")).unwrap();
        let v = w.r.verify(&x, "rel", None, &person("mallory"), None);
        v.unwrap().record.replay
    };
    assert_eq!(replay("approvals 1\n"), "failed");
    assert_eq!(replay("check z cat src/code\n"), "failed");
}

/// The mutation audit leaves check scripts alone, so an own `check` line
/// must not take `app.py` out of it: the audit then finds nothing, and an
/// approval given before it ran counts.
#[cfg(unix)]
#[test]
fn an_own_check_line_does_not_hide_code_from_mains_mutation_audit() {
    let lands = |own: &str| {
        let ann = Key::generate().unwrap();
        let main = format!(
            "branch rel\nprotect app.py\ncheck t python3 tests/test_app.py\n\
             audit m block=low builtin:mutants\napprover ann {}\n",
            pk(&ann)
        );
        let w = world(&main, own);
        let p = person("mallory");
        w.r.switch("work", None, true, &p).unwrap();
        put(&w.root, "app.py", "def add(a, b):\n    return a + b\n");
        let test =
            "import sys\nsys.path.insert(0, '.')\nfrom app import *\nassert add(0, 0) == 0\n";
        put(&w.root, "tests/test_app.py", test);
        let x = commit(&w.r, "app", p.clone());
        w.r.switch("rel", None, false, &p).unwrap();
        w.approve(&x, &ann, "ann", false);
        // Approval times are whole seconds.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        w.r.verify(&x, "rel", None, &p, None).unwrap();
        w.r.merge("work", &p, None).is_ok()
    };
    assert!(!lands("approvals 1\n"));
    assert!(!lands("check z cat app.py\n"));
}

#[test]
fn sc_rules_says_what_both_files_say() {
    let w = world(
        "branch rel\nowner src/** ann\nagent-deny * secret/**\n",
        "approvals 2\nowner src/** bob\n",
    );
    let ask = |path: &str| -> serde_json::Value {
        let o = Command::new(env!("CARGO_BIN_EXE_sc"))
            .current_dir(&w.root)
            .args(["rules", path, "--json"])
            .env("SC_AGENT", "claude")
            .output()
            .unwrap();
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let src = ask("src/a");
    assert_eq!(src["protected_branch"], true);
    assert_eq!(src["owners"], serde_json::json!(["ann", "bob"]));
    assert_eq!(src["approvals_required"], 2);
    assert_eq!(ask("secret/x")["agent_denied_line"], 3);
}

// ---- evidence: history from before the change ----

fn verdict(r: &Repo, id: &str) -> Option<String> {
    let ev = r.evidence("rel", 0, None).unwrap();
    let c = ev.commits.into_iter().find(|c| c.id == id).unwrap();
    assert_eq!(c.ok, c.problem.is_none());
    c.problem
}

/// Work an older `sc` took on `rel`, when only `rel`'s own file bound it, is
/// no violation where neither file alone forbade it, even though the two
/// together do now. Work that skipped what `main`'s file said about `rel` is.
#[test]
fn evidence_flags_old_work_only_if_it_skipped_mains_rules() {
    for (main, own, ok) in [
        ("protect q\ncheck t true\n", "branch rel\n", true),
        ("branch rel\n", "protect q\n", true),
        ("branch rel\nprotect q\n", "approvals 1\n", false),
        ("branch rel\ncheck t true\n", "approvals 1\n", false),
        ("approvals 1\n", "branch rel\nprotect q\n", false),
    ] {
        let w = world(main, own);
        put(&w.root, "q", "old\n");
        let refused = try_commit(&w.r, "now", person("p"));
        assert!(refused.is_err(), "{main:?} + {own:?}: taken today");
        let x = w.work("q", person("p"));
        as_older_sc(&w.root, || {
            // Where `rel`'s own file forbade it then too, only by hand.
            if own.contains("branch rel\nprotect") {
                set_ref(&w.root, "rel", &x);
            } else {
                fs::write(w.root.join("q"), "old\n").unwrap();
                commit(&w.r, "old", person("p"));
            }
        });
        let id = tip(&w.r, "rel").unwrap();
        let v = verdict(&w.r, &id);
        assert_eq!(v.is_none(), ok, "{main:?} + {own:?}: {v:?}");
    }
}

/// On a clone the journal says when work arrived there, not when it landed.
/// Rules `main` gained after the work was made do not count against it; the
/// ones it had do.
#[test]
fn evidence_on_a_clone_uses_main_as_it_stood() {
    let w = world("approvals 1\n", "approvals 2\n");
    put(&w.root, "q", "1\n");
    let early = commit(&w.r, "before the rule", person("p"));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    w.r.switch("main", None, false, &person("p")).unwrap();
    put(&w.root, ".sc-governance", "branch rel\nprotect q\n");
    commit(&w.r, "protect rel", person("p"));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    w.r.switch("rel", None, false, &person("p")).unwrap();
    put(&w.root, "q", "2\n");
    let late = as_older_sc(&w.root, || commit(&w.r, "after it", person("p")));
    let dst = w._d.path().join("clone");
    let (c, _) = Repo::clone_from(&w.root, &dst, &person("p"), None, None).unwrap();
    for r in [&w.r, &c] {
        assert_eq!(verdict(r, &early), None);
        assert!(verdict(r, &late).is_some());
    }
}

/// A commit put on `rel` by editing `.sc` has no journal line: it is judged
/// by `main` as it is now, as on a branch without a file.
#[test]
fn evidence_catches_a_commit_put_there_by_hand() {
    let w = world("approvals 1\n", "approvals 2\n");
    let x = w.work("q", person("p"));
    w.r.switch("main", None, false, &person("p")).unwrap();
    put(&w.root, ".sc-governance", "branch rel\nprotect q\n");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    commit(&w.r, "protect rel", person("p"));
    set_ref(&w.root, "rel", &x);
    assert!(verdict(&w.r, &x).is_some());
}
