//! The landing queue (docs/queue.md): what lands, what is sent back, and
//! that the branch works at every step. Attacks (`t2xx_...`) match
//! docs/security/threat-model.md.

mod queue_common;

use queue_common::*;
use sc::crypto::Key;
use sc::gov;
use sc::repo::{CommitOpts, Lander, LanderOpts, QueueEntry, QueueState, Repo, RepoError, Step};
use sc::vault::Vault;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

#[test]
fn good_changes_land_in_order_and_everyones_work_is_there() {
    let mut q = Q::new(&rules());
    let ids: Vec<u64> = (0..4)
        .map(|i| q.put(&format!("b{i}"), &[(&format!("f{i}"), "x\n")]).id)
        .collect();
    assert_eq!(ids, [1, 2, 3, 4]);
    let mut l = q.one_by_one();
    let mut landed = Vec::new();
    while let Step::Landed { entries, commit } = l.step().unwrap() {
        assert_eq!(commit, q.tip());
        landed.extend(entries);
    }
    assert_eq!(landed, ids);
    for i in 0..4 {
        assert!(q.has(&format!("f{i}")));
    }
    let s = q.w.queue_status("main").unwrap();
    assert_eq!(
        (s.health.as_str(), s.waiting.len(), s.recent.len()),
        ("works", 0, 4)
    );
    assert!(s.running);
    // Who wrote what stays in the history; the landing is the lander's.
    let log = q.hub().log(&q.tip(), usize::MAX).unwrap();
    assert!(
        log.iter()
            .any(|(_, c)| c.message == "b2" && c.by == agent("claude"))
    );
    assert_eq!(log[0].1.message, "Land #4 b3 on main");
    drop(l);
    assert!(!q.w.queue_status("main").unwrap().running);
    q.main_always_worked();
}

/// The case merging by hand gets wrong: both work, and no line of text
/// collides, but not together.
#[test]
fn two_changes_that_only_break_together_do_not_both_land() {
    let mut q = Q::new(&rules());
    let (a, b) = (q.put("a", &[("left", "x")]), q.put("b", &[("right", "x")]));
    let c = q.put("c", &[("other", "x")]);
    assert_eq!(drain(&mut q.lander()), None);
    assert_eq!(q.state(a.id), QueueState::Landed);
    assert_eq!(q.state(c.id), QueueState::Landed);
    let b = q.entry(b.id);
    assert_eq!((b.state, b.failed), (QueueState::SentBack, 1));
    let why = b.why.unwrap();
    assert_eq!(
        (why.kind.as_str(), why.check.as_deref()),
        ("check-failed", Some("tests"))
    );
    assert_eq!(why.output.unwrap().trim(), "both sides");
    q.main_always_worked();
}

#[test]
fn a_conflict_is_sent_back_with_its_files_and_the_next_one_lands() {
    let mut q = Q::new(&rules());
    let a = q.put("a", &[("start", "one\n")]);
    let b = q.put("b", &[("start", "two\n")]);
    let c = q.put("c", &[("other", "x")]);
    drain(&mut q.lander());
    assert_eq!(q.state(a.id), QueueState::Landed);
    assert_eq!(q.state(c.id), QueueState::Landed);
    let why = q.entry(b.id).why.unwrap();
    assert_eq!(
        (why.kind.as_str(), why.files),
        ("conflict", vec!["start".to_string()])
    );
    q.main_always_worked();
}

#[test]
fn a_check_that_fails_by_chance_sends_nobody_back() {
    let d = signals();
    let seen = d.path().join("seen");
    let seen = seen.display();
    let flaky = if cfg!(windows) {
        format!("check flaky if not exist \"{seen}\" (echo 1 > \"{seen}\" & exit /b 1)")
    } else {
        format!("check flaky test -e '{seen}' || {{ : > '{seen}'; exit 1; }}")
    };
    let mut q = Q::new(&format!("branch main\n{flaky}\n"));
    let a = q.put("a", &[("f", "x")]);
    // The first run is the change's; `main` by itself passes after it.
    drain(&mut q.lander());
    let a = q.entry(a.id);
    assert_eq!(
        (a.state, a.flaky, a.why),
        (QueueState::Landed, vec!["flaky".to_string()], None)
    );
}

#[test]
fn nobody_is_blamed_while_main_itself_fails_and_what_mends_it_lands() {
    // (Not protected, so that someone could break it by hand.)
    let mut q = Q::new(&format!("{}\n", check()));

    q.w.switch("main", None, false, &person("x")).unwrap();
    fs::write(q.w.root().join("bad"), "x").unwrap();
    q.commit("break it", &person("x"), None).unwrap();
    q.w.push(&q.hub, "main", &person("x"), None, None).unwrap();
    let a = q.put("a", &[("f", "x")]);
    let why = drain(&mut q.lander()).unwrap();
    assert!(why.contains("fails its own checks"), "{why}");
    assert_eq!(
        (q.state(a.id), q.entry(a.id).failed),
        (QueueState::Waiting, 0)
    );
    let s = q.w.queue_status("main").unwrap();
    assert_eq!(
        (s.health.as_str(), s.broken.unwrap().check.as_str()),
        ("broken", "tests")
    );
    // The change that takes it out lands, and then the other one.
    q.w.switch("main", None, false, &person("x")).unwrap();
    q.w.switch("mend", None, true, &person("x")).unwrap();
    fs::remove_file(q.w.root().join("bad")).unwrap();
    q.commit("mend", &person("x"), None).unwrap();
    let m = q.add("mend", &person("x"));
    assert_eq!(drain(&mut q.lander()), None);
    assert_eq!(q.state(m.id), QueueState::Landed);
    assert_eq!(q.state(a.id), QueueState::Landed);
    assert_eq!(q.w.queue_status("main").unwrap().health, "works");
}

fn with_approver() -> (Q, Key) {
    let bob = Key::generate().unwrap();
    let q = Q::new(&format!(
        "{}protect core/\napprover bob {}\n",
        rules(),
        gov::public_key_hex(&bob).unwrap()
    ));
    (q, bob)
}

/// T201: the queue does not stand in for a person.
#[test]
fn t201_a_protected_change_waits_for_its_approval_and_holds_nobody_up() {
    let (mut q, bob) = with_approver();
    let a = q.put("a", &[("core/x", "x")]);
    let b = q.put("b", &[("f", "x")]);
    let mut l = q.lander();
    let why = drain(&mut l).unwrap();
    assert!(why.contains("sc approve"), "{why}");
    assert_eq!(q.state(b.id), QueueState::Landed);
    let a = q.entry(a.id);
    assert_eq!(a.state, QueueState::Waiting);
    assert_eq!(a.blocked.unwrap().kind, "needs-approval");
    assert!(!q.has("core/x"));
    // Approved on a person's own copy and pushed: it lands by itself.
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.w.push(&q.hub, "a", &person("bob"), None, None).unwrap();
    assert_eq!(drain(&mut l), None);
    assert_eq!(q.state(a.id), QueueState::Landed);
    assert!(q.has("core/x") && q.has("f"));
    q.main_always_worked();
}

/// T201: an approval is for one commit; a newer one waits again.
#[test]
fn t201_an_approval_does_not_cover_a_newer_commit() {
    let (mut q, bob) = with_approver();
    q.put("a", &[("core/x", "x")]);
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.more("a", &[("core/x", "something else")], &agent("claude"));
    let a = q.add("a", &agent("claude"));
    assert_eq!(a.id, 1, "it keeps its place");
    assert!(drain(&mut q.lander()).is_some());
    assert_eq!(q.state(1), QueueState::Waiting);
    assert!(!q.has("core/x"));
}

/// T202: tests changed to fit the code pass, and still need a person.
#[test]
fn t202_edited_tests_whose_originals_fail_need_a_person() {
    let same = if cfg!(windows) {
        "check tests if exist tests\\expected.txt fc src\\value.txt tests\\expected.txt >NUL"
    } else {
        "check tests ! test -e tests/expected.txt || cmp src/value.txt tests/expected.txt"
    };
    let bob = Key::generate().unwrap();
    let key = gov::public_key_hex(&bob).unwrap();
    let mut q = Q::new(&format!("branch main\n{same}\napprover bob {key}\n"));
    q.w.switch("base", None, true, &person("x")).unwrap();
    q.more(
        "base",
        &[("src/value.txt", "3\n"), ("tests/expected.txt", "3\n")],
        &person("x"),
    );
    q.add("base", &person("x"));
    let mut l = q.lander();
    drain(&mut l);

    assert_eq!(q.state(1), QueueState::Landed);
    q.w.pull(&q.hub, "main", false, &person("x"), None, None)
        .unwrap();
    let e = q.put(
        "cheat",
        &[("src/value.txt", "4\n"), ("tests/expected.txt", "4\n")],
    );
    assert!(drain(&mut l).unwrap().contains("needs"));
    let e = q.entry(e.id);
    assert_eq!(e.needs, ["tests/expected.txt"]);
    assert_eq!(
        q.hub().read_file(&q.tip(), "src/value.txt", None).unwrap(),
        b"3\n"
    );
    q.w.approve("cheat", "main", &bob, "bob", false, "meant", &person("bob"))
        .unwrap();
    q.w.push(&q.hub, "cheat", &person("bob"), None, None)
        .unwrap();
    assert_eq!(drain(&mut l), None);
    assert_eq!(q.state(e.id), QueueState::Landed);
}

/// T203: what was tested is what lands. A commit replaced, taken out or
/// stopped while its test runs does not.
#[test]
fn t203_what_changes_during_its_test_does_not_land() {
    let rules = format!("branch main\ncheck slow {}\n", sleep(1));
    for how in ["replace", "remove", "pause"] {
        let mut q = Q::new(&rules);
        let e = q.put("a", &[("f", "one")]);
        let mut l = q.lander();
        let t = std::thread::spawn(move || (l.step().unwrap(), l));
        let started = Instant::now();
        while q.w.queue_status("main").unwrap().trying.is_empty() {
            assert!(started.elapsed() < Duration::from_secs(20), "never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        match how {
            "replace" => {
                q.more("a", &[("f", "two")], &agent("claude"));
                q.add("a", &agent("claude"));
            }
            "remove" => drop(q.w.queue_remove(e.id, &agent("claude")).unwrap()),
            _ => q.w.queue_pause("main", Some("demo"), &person("x")).unwrap(),
        }
        let (step, mut l) = t.join().unwrap();
        assert!(matches!(step, Step::Again { .. }), "{how}: {step:?}");
        assert!(!q.has("f"), "{how}");
        match how {
            "replace" => {
                assert_eq!(drain(&mut l), None);
                let now = q.hub().read_file(&q.tip(), "f", None).unwrap();
                assert_eq!(now, b"two");
            }
            "remove" => assert_eq!(drain(&mut l), None),
            _ => {
                assert!(drain(&mut l).unwrap().contains("demo"));
                q.w.queue_pause("main", None, &person("x")).unwrap();
                assert_eq!(drain(&mut l), None);
                assert!(q.has("f"));
            }
        }
    }
}

/// `main` moved by hand while a change was tested: that change is tested
/// again with what is there now.
#[test]
fn t203_a_push_to_main_during_a_test_is_never_undone() {
    let mut q = Q::new(&format!("check slow {}\n", sleep(1)));
    let e = q.put("a", &[("f", "x")]);
    let mut l = q.lander();
    let t = std::thread::spawn(move || (l.step().unwrap(), l));
    while q.w.queue_status("main").unwrap().trying.is_empty() {
        std::thread::sleep(Duration::from_millis(10));
    }
    q.w.switch("main", None, false, &person("x")).unwrap();
    q.more("main", &[("by-hand", "x")], &person("x"));
    q.w.push(&q.hub, "main", &person("x"), None, None).unwrap();
    let (step, mut l) = t.join().unwrap();
    assert!(matches!(step, Step::Again { .. }), "{step:?}");
    assert_eq!(drain(&mut l), None);
    assert_eq!(q.state(e.id), QueueState::Landed);
    assert!(q.has("by-hand") && q.has("f"));
}

/// Killed after the push and before it was written down: found landed.
#[test]
fn what_is_on_main_already_counts_as_landed() {
    let mut q = Q::new(&format!("{}\n", check()));
    let e = q.put("a", &[("f", "x")]);
    q.w.switch("main", None, false, &person("x")).unwrap();
    let c = q.w.merge("a", &person("x"), None).unwrap().commit.unwrap();
    q.w.push(&q.hub, "main", &person("x"), None, None).unwrap();
    let step = q.lander().step().unwrap();
    assert_eq!(
        step,
        Step::Landed {
            entries: vec![e.id],
            commit: c.clone()
        }
    );
    assert_eq!(q.entry(e.id).landed_as, Some(c));
    // The queue did not test those files, so it does not say they work.
    assert_eq!(q.w.queue_status("main").unwrap().health, "not-tested");
}

/// A lander killed at a bad moment leaves a bench nobody can use: it is
/// made again. Anything else in that place is never touched.
#[test]
fn a_damaged_bench_is_made_again_and_nothing_else_is_cleared() {
    let mut q = Q::new(&rules());
    q.put("a", &[("f", "x")]);
    drain(&mut q.lander());
    let tree = q.d.path().join("bench").join("tree");
    fs::write(tree.join("start"), "half written").unwrap();
    fs::write(tree.join(".sc").join("refs.json"), "{").unwrap();
    q.put("b", &[("g", "x")]);
    assert_eq!(drain(&mut q.lander()), None);
    assert!(q.has("g"));
    let mine = q.d.path().join("mine");
    fs::create_dir(&mine).unwrap();
    fs::write(mine.join("thesis"), "years of work").unwrap();
    let r = Lander::start(&q.hub, &mine, opts(), &person("x"), None, None, None);
    assert!(r.is_err());
    assert!(mine.join("thesis").exists());
}

#[test]
fn only_one_lander_works_at_a_time() {
    let q = Q::new(&rules());
    let l = q.lander();
    let e = q.lander_with(opts(), None).err().unwrap();
    assert!(e.to_string().contains("already at work"), "{e}");
    drop(l);
    q.lander();
}

/// T204: with runners listed, results are signed, and a lander that could
/// not sign says so instead of sending everybody back.
#[test]
fn t204_results_are_signed_where_the_rules_ask() {
    let ci = Key::generate().unwrap();
    let hex = gov::public_key_hex(&ci).unwrap();
    let mut q = Q::new(&format!("{}runner ci {hex}\n", rules()));
    let e = q.put("a", &[("f", "x")]);
    let wrong = Key::generate().unwrap();
    for runner in [None, Some(("ci".to_string(), wrong))] {
        let r = q.lander_with(opts(), runner).unwrap().step();
        assert!(matches!(r, Err(RepoError::Usage(_))), "{r:?}");
        assert_eq!(q.state(e.id), QueueState::Waiting);
    }
    let bench = q.d.path().join("bench");
    let as_agent = Lander::start(
        &q.hub,
        &bench,
        opts_of(&agent("claude")),
        &agent("claude"),
        Some(("ci".into(), Key::generate().unwrap())),
        None,
        None,
    );
    let why = as_agent.err().unwrap().to_string();
    assert!(why.contains("cannot sign"), "an agent never signs: {why}");
    let mut l = q.lander_with(opts(), Some(("ci".into(), ci))).unwrap();
    q.put("b", &[("g", "x")]);
    assert_eq!(drain(&mut l), None);
    assert!(q.has("f") && q.has("g"));
    q.main_always_worked();
}

/// A lander killed while it marked its new bench leaves the start of that mark
/// under another name. The next one goes on; anything else in the folder may
/// be somebody's, and stays as it is.
#[test]
fn a_lander_killed_at_its_very_first_start_is_not_in_the_way() {
    let mut q = Q::new(&rules());
    let id = q.hub().id().to_string();
    let bench = q.d.path().join("bench");
    let begun = ".tmp-0123456789abcdef";
    let more = format!("{id}0");
    for (name, had) in [
        (begun, "mine"),
        (begun, &more),
        (".tmp-0123456789abcde", &id),
        (".tmp-mine", ""),
        ("notes", &id),
    ] {
        fs::create_dir(&bench).unwrap();
        fs::write(bench.join(name), had).unwrap();
        // Beside a right one, too.
        fs::write(bench.join(".tmp-ffffffffffffffff"), &id).unwrap();
        let e = q.lander_with(opts(), None).err().expect(name).to_string();
        assert!(e.contains("not a bench"), "{name}: {e}");
        assert_eq!(fs::read_to_string(bench.join(name)).unwrap(), had);
        fs::remove_dir_all(&bench).unwrap();
    }
    fs::create_dir_all(bench.join(begun)).unwrap();
    assert!(q.lander_with(opts(), None).is_err(), "a folder");
    fs::remove_dir_all(&bench).unwrap();
    for had in ["", &id[..5], &id] {
        fs::create_dir(&bench).unwrap();
        fs::write(bench.join(begun), had).unwrap();
        drop(q.lander_with(opts(), None).unwrap());
        fs::remove_dir_all(&bench).unwrap();
    }
    fs::create_dir(&bench).unwrap();
    fs::write(bench.join(begun), &id[..5]).unwrap();
    let e = q.put("a", &[("f", "x")]);
    drain(&mut q.lander_with(opts(), None).unwrap());
    assert_eq!(q.state(e.id), QueueState::Landed);
}

/// A lander's copy of a host's repository is whole as soon as it is there:
/// one that is killed meanwhile leaves nothing in the way of the next.
#[test]
fn a_landers_copy_is_there_whole_or_not_at_all() {
    let d = tempfile::tempdir().unwrap();
    let (id, url) = ("0123456789abcdef".repeat(2), "sc://localhost/game");
    for i in 0..30 {
        let at = d.path().join(format!("copy-{i}"));
        // A folder of theirs that is empty will do.
        if i % 2 == 0 {
            fs::create_dir(&at).unwrap();
        }
        let looks = at.clone();
        let seen = std::thread::spawn(move || {
            while fs::read_dir(&looks).map_or(true, |mut d| d.next().is_none()) {
                std::thread::sleep(Duration::from_micros(50));
            }
            Repo::open(&looks).unwrap().host_remote()
        });
        let made = Repo::lander_copy(&at, &id, url).unwrap();
        assert_eq!(made.root(), Repo::open(&at).unwrap().root());
        assert_eq!(seen.join().unwrap().as_deref(), Some(url));
        assert_eq!(Repo::lander_copy(&at, &id, url).unwrap().id(), id);
    }
    // What is not one stays.
    let mine = d.path().join("mine");
    fs::create_dir(&mine).unwrap();
    fs::write(mine.join("notes"), "mine").unwrap();
    assert!(Repo::lander_copy(&mine, &id, url).is_err());
    assert_eq!(fs::read_to_string(mine.join("notes")).unwrap(), "mine");
    let left = fs::read_dir(d.path()).unwrap().count();
    assert_eq!(left, 31, "nothing beside them is left");
}

/// What a lander that was killed while it made that copy left is gone when the
/// next one starts, and nothing else is; and one that cannot make it leaves
/// nothing either.
#[test]
fn a_copy_that_was_not_finished_does_not_stay() {
    let d = tempfile::tempdir().unwrap();
    let (id, url) = ("0123456789abcdef".repeat(2), "sc://localhost/game");
    let at = |n: &str| d.path().join(n);
    let names = || {
        let all = fs::read_dir(d.path()).unwrap();
        let mut all: Vec<String> = all
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        all.sort();
        all
    };
    // Killed at once, in the middle, and just before the end.
    fs::create_dir(at("copy.part-0123456789abcde0")).unwrap();
    fs::create_dir_all(at("copy.part-0123456789abcde1/.sc/objects")).unwrap();
    Repo::init_bare(&at("copy.part-0123456789abcde2"), Some(&id)).unwrap();
    // Somebody's: with a file of theirs in it, for another copy, or a file.
    let theirs = [
        "copy.part-0123456789abcde3",
        "copy.part-mine",
        "copy2.part-0123456789abcde0",
    ];
    for t in theirs {
        fs::create_dir_all(at(t).join(".sc")).unwrap();
    }
    fs::write(at(theirs[0]).join("notes"), "mine").unwrap();
    fs::write(at("copy.part-0123456789abcde4"), "mine").unwrap();
    let mut stay = vec!["copy", "copy.part-0123456789abcde4"];
    stay.extend(theirs);
    stay.sort();
    Repo::lander_copy(&at("copy"), &id, url).unwrap();
    assert_eq!(names(), stay);
    // Also when the copy is there already.
    fs::create_dir(at("copy.part-0123456789abcde0")).unwrap();
    Repo::lander_copy(&at("copy"), &id, url).unwrap();
    assert_eq!(names(), stay);

    // While another one makes its own, neither takes the other's away.
    fs::create_dir(at("copy.part-0123456789abcde0")).unwrap();
    let making = sc::lockfile::lock(&at("copy.making"), Duration::ZERO)
        .unwrap()
        .unwrap();
    assert!(Repo::lander_copy(&at("copy"), &id, url).is_err());
    assert!(at("copy.part-0123456789abcde0").exists());
    drop(making);
    Repo::lander_copy(&at("copy"), &id, url).unwrap();
    assert_eq!(names(), stay);

    // Somebody's file is in its place, and stays: a rename on Windows would
    // put a folder over it.
    fs::write(at("copy3"), "mine").unwrap();
    assert!(Repo::lander_copy(&at("copy3"), &id, url).is_err());
    assert_eq!(fs::read(at("copy3")).unwrap(), b"mine");
    stay.push("copy3");
    stay.sort();
    assert_eq!(names(), stay);
}

/// T205: private files take part in the test, and what a check printed
/// beside them is not put where everyone reads it. Without the key the
/// lander says so and blames nobody.
#[test]
fn t205_private_files_are_tested_and_their_output_stays_away() {
    let d = tempfile::tempdir().unwrap();
    let key = Key::generate().unwrap();
    let vault = |n: &str| Vault::init(&d.path().join(n), &key).unwrap();
    let (v, hv, bv) = (vault("v"), vault("hv"), vault("bv"));
    let print = if cfg!(windows) {
        "check tests type plans\\secret.txt & if exist bad exit /b 1"
    } else {
        "check tests cat plans/secret.txt; ! test -e bad"
    };
    let policy = "public **\nprivate plans/**\n";
    let mut q = Q::with(policy, &format!("branch main\n{print}\n"), Some((&v, &hv)));
    for (name, file) in [("a", "plans/secret.txt"), ("b", "bad"), ("c", "f")] {
        q.w.switch("main", Some(&v), false, &person("x")).unwrap();
        q.w.switch(name, Some(&v), true, &person("x")).unwrap();
        let f = q.w.root().join(file);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        let text = if name == "a" {
            "the boss is a duck\n"
        } else {
            "x\n"
        };
        fs::write(f, text).unwrap();
        q.commit(name, &person("x"), Some(&v)).unwrap();
        q.w.queue_add(name, "main", "", &person("x"), Some(&v), Some(&hv))
            .unwrap();
        if name == "a" {
            // A lander without the key leaves it in line, and says why.
            let why = drain(&mut q.lander()).unwrap();
            assert!(why.contains("private files"), "{why}");
            assert_eq!((q.state(1), q.entry(1).failed), (QueueState::Waiting, 0));
        }
    }
    let reopen = |n: &str| Vault::open(&d.path().join(n), &key).unwrap();
    let mut l = Lander::start(
        &q.hub,
        &q.d.path().join("bench2"),
        opts(),
        &person("ops"),
        None,
        Some(bv),
        Some(reopen("hv")),
    )
    .unwrap();
    assert_eq!(drain(&mut l), None);
    assert_eq!(q.state(1), QueueState::Landed);
    assert_eq!(q.state(3), QueueState::Landed);
    let b = q.entry(2);
    assert_eq!(b.state, QueueState::SentBack);
    assert_eq!(b.why.unwrap().output, None);
    for f in ["log.jsonl", "state.json"] {
        let raw = fs::read_to_string(q.hub.join(".sc/queue").join(f)).unwrap();
        assert!(!raw.contains("duck") && !raw.contains("plans"), "{f}");
    }
    let tip = q.tip();
    let got = q
        .hub()
        .read_file(&tip, "plans/secret.txt", Some(&hv))
        .unwrap();
    assert_eq!(got, b"the boss is a duck\n");
}

/// T205: a rule or a conflict about a private file does not put its name in
/// the queue.
#[test]
fn t205_names_of_private_files_stay_away() {
    let d = tempfile::tempdir().unwrap();
    let (key, bob) = (Key::generate().unwrap(), Key::generate().unwrap());
    let vault = |n: &str| Vault::init(&d.path().join(n), &key).unwrap();
    let open = |n: &str| Vault::open(&d.path().join(n), &key).unwrap();
    let (v, hv, bv) = (vault("v"), vault("hv"), vault("bv"));
    let rules = format!(
        "{}protect plans/guarded/**\napprover bob {}\n",
        rules(),
        gov::public_key_hex(&bob).unwrap()
    );
    let policy = "public **\nprivate plans/**\n";
    let mut q = Q::with(policy, &rules, Some((&v, &hv)));
    for (name, file) in [
        ("a", "plans/hero.txt"),
        ("b", "plans/hero.txt"),
        ("c", "plans/guarded/end.txt"),
    ] {
        q.w.switch("main", Some(&v), false, &person("x")).unwrap();
        q.w.switch(name, Some(&v), true, &person("x")).unwrap();
        let f = q.w.root().join(file);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, format!("{name}\n")).unwrap();
        q.commit(name, &person("x"), Some(&v)).unwrap();
        q.w.queue_add(name, "main", "", &person("x"), Some(&v), Some(&hv))
            .unwrap();
    }
    let mut l = Lander::start(
        &q.hub,
        &q.d.path().join("bench"),
        opts(),
        &person("ops"),
        None,
        Some(bv),
        Some(open("hv")),
    )
    .unwrap();
    assert!(drain(&mut l).is_some());
    assert_eq!(q.state(1), QueueState::Landed);
    let why = q.entry(2).why.unwrap();
    assert_eq!((why.kind.as_str(), why.files.len()), ("conflict", 1));
    assert_eq!(q.entry(3).blocked.unwrap().kind, "needs-approval");
    for f in ["log.jsonl", "state.json"] {
        let raw = fs::read_to_string(q.hub.join(".sc/queue").join(f)).unwrap();
        for name in ["plans", "hero", "guarded", "end.txt"] {
            assert!(!raw.contains(name), "{f} names {name}");
        }
    }
}

/// T206: a check that prints a secret does not put it in the queue.
#[test]
fn t206_output_that_looks_like_a_secret_is_not_shared() {
    let d = signals();
    let token = format!("ghp_{}", &"a1B2c3D4e5F6g7H8i9J0".repeat(2)[..36]);
    assert!(!sc::scan::scan_text(&token).is_empty());
    let file = d.path().join("token");
    fs::write(&file, &token).unwrap();
    let file = file.display();
    let print = if cfg!(windows) {
        format!("check tests if exist f (type \"{file}\" & exit /b 1)")
    } else {
        format!("check tests if test -e f; then cat '{file}'; exit 1; fi")
    };
    let mut q = Q::new(&format!("branch main\n{print}\n"));
    let e = q.put("a", &[("f", "x")]);
    drain(&mut q.lander());
    let why = q.entry(e.id).why.unwrap();
    assert_eq!((why.kind.as_str(), why.output), ("check-failed", None));
    let log = fs::read_to_string(q.hub.join(".sc/queue/log.jsonl")).unwrap();
    assert!(!log.contains("ghp_"));
}

/// T207: an agent cannot take others out, jump the line, stop it, or keep
/// the machine busy with what was sent back.
#[test]
fn t207_what_an_agent_may_not_do_to_the_queue() {
    let mut q = Q::new(&rules());
    let a = q.put("a", &[("bad", "x")]);
    let (claude, codex) = (agent("claude"), agent("codex"));
    let refused = |r: Result<QueueEntry, RepoError>| {
        assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
    };
    refused(q.w.queue_remove(a.id, &codex));
    refused(q.w.queue_first(a.id, &claude));
    let r = q.w.queue_pause("main", Some("no"), &claude);
    assert!(matches!(r, Err(RepoError::Governance(_))));
    let mut l = q.lander();
    drain(&mut l);
    assert_eq!(q.state(a.id), QueueState::SentBack);
    // The very same commit again: no. Taking it in and out does not help.
    refused(q.w.queue_add("a", "main", "", &claude, None, None));
    for i in 0..2 {
        q.more("a", &[("try", &i.to_string())], &claude);
        let e = q.add("a", &claude);
        q.w.queue_remove(e.id, &claude).unwrap();
        q.more("a", &[("try", &format!("{i}b"))], &claude);
        q.add("a", &claude);
        drain(&mut l);
    }
    q.more("a", &[("try", "last")], &claude);
    refused(q.w.queue_add("a", "main", "", &claude, None, None));
    // A person can, and can do all of the above.
    let e = q.add("a", &person("ann"));
    q.w.queue_first(e.id, &person("ann")).unwrap();
    q.w.queue_remove(e.id, &person("bob")).unwrap();
}

#[test]
fn a_person_can_put_one_first() {
    let mut q = Q::new(&rules());
    let a = q.put("a", &[("f", "x")]);
    let b = q.put("b", &[("g", "x")]);
    q.w.queue_first(b.id, &person("ann")).unwrap();
    let mut l = q.one_by_one();
    for id in [b.id, a.id] {
        assert!(matches!(l.step().unwrap(), Step::Landed { entries, .. } if entries == [id]));
    }
}

/// T208: a check that hangs is a failed check, and stopping the lander ends
/// what it runs.
#[test]
fn t208_a_check_that_hangs_does_not_hold_the_line() {
    let hang = if cfg!(windows) {
        "check tests if exist hang ping -n 60 127.0.0.1 >NUL"
    } else {
        "check tests if test -e hang; then sleep 60; fi"
    };
    let mut q = Q::new(&format!("branch main\n{hang}\n"));
    let a = q.put("a", &[("hang", "x")]);
    let b = q.put("b", &[("f", "x")]);
    let opts = LanderOpts {
        check_limit: Duration::from_secs(1),
        retries: 0,
        ..opts()
    };
    let t = Instant::now();
    drain(&mut q.lander_with(opts, None).unwrap());
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    assert!(
        q.entry(a.id)
            .why
            .unwrap()
            .output
            .unwrap()
            .contains("still running")
    );
    assert_eq!(q.state(b.id), QueueState::Landed);

    let c = q.put("c", &[("hang", "y")]);
    let mut l = q.lander();
    let stop = l.stop_flag();
    let t = Instant::now();
    let h = std::thread::spawn(move || l.step());
    while q.w.queue_status("main").unwrap().trying.is_empty() {
        std::thread::sleep(Duration::from_millis(10));
    }
    stop();
    assert!(h.join().unwrap().is_err());
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    let c = q.entry(c.id);
    assert_eq!((c.state, c.failed), (QueueState::Waiting, 0));
}

/// T209: locks, freezes and paths kept for people bind the queue too.
#[test]
fn t209_locks_freezes_and_agent_rules_hold() {
    let mut q = Q::new(&format!("{}agent-deny * ci/**\n", rules()));
    let a = q.put("a", &[("start", "mine")]);
    q.w.switch("main", None, false, &person("x")).unwrap();
    q.w.lock_files(&["start".into()], "drawing", &person("zoe"))
        .unwrap();
    let mut l = q.lander();
    assert!(drain(&mut l).unwrap().contains("zoe"));
    assert_eq!(q.entry(a.id).blocked.unwrap().kind, "locked");
    q.w.unlock_files(&["start".into()], &person("zoe"), None)
        .unwrap();
    assert_eq!(drain(&mut l), None);
    assert_eq!(q.state(a.id), QueueState::Landed);
    drop(l);

    // Frozen for good: it waits, and is not sent back.
    let mut q = Q::new(&format!("{}freeze main 2020-01-01 2099-01-01\n", rules()));
    let a = q.put("a", &[("f", "x")]);
    assert!(drain(&mut q.lander()).unwrap().contains("frozen"));
    assert_eq!(q.state(a.id), QueueState::Waiting);
    assert!(!q.has("f"));
}

/// T200: the record of the queue shows edits, and a crash between its two
/// files loses nothing.
#[test]
fn t200_the_log_is_the_record() {
    let mut q = Q::new(&rules());
    q.put("a", &[("f", "x")]);
    q.put("b", &[("bad", "x")]);
    drain(&mut q.lander());
    let at = |f: &str| q.hub.join(".sc/queue").join(f);
    let (log, table) = (at("log.jsonl"), at("state.json"));
    let before = q.w.queue_status("main").unwrap();
    // The table lost, or older than the log, or the log torn at its end.
    fs::remove_file(&table).unwrap();
    assert_eq!(q.w.queue_status("main").unwrap().recent, before.recent);
    let whole = fs::read(&log).unwrap();
    let torn = [&whole[..], b"{\"time\":1,\"act"].concat();
    fs::write(&log, torn).unwrap();
    assert_eq!(q.w.queue_status("main").unwrap().recent, before.recent);
    let c = q.put("c", &[("g", "x")]);
    assert_eq!(c.id, 3);
    assert_eq!(q.w.queue_events().unwrap().last().unwrap().action, "added");
    // Edited, or cut short.
    let whole = fs::read_to_string(&log).unwrap();
    let edited = whole.replacen("sent-back", "landed", 1);
    fs::write(&log, &edited).unwrap();
    assert!(matches!(q.w.queue_events(), Err(RepoError::Corrupt(_))));
    let short: String = whole.lines().take(2).map(|l| format!("{l}\n")).collect();
    fs::write(&log, short).unwrap();
    assert!(matches!(
        q.w.queue_status("main"),
        Err(RepoError::Corrupt(_))
    ));
}

#[test]
fn what_cannot_land_is_refused_at_the_door() {
    let mut q = Q::new(&rules());
    let by = agent("claude");
    let add = |q: &Q, b: &str, onto: &str| {
        q.w.queue_add(b, onto, "", &by, None, None)
            .unwrap_err()
            .to_string()
    };
    assert!(add(&q, "main", "main").contains("itself"));
    q.branch("a", &[("f", "x")], &by);
    assert!(add(&q, "a", "release").contains("release"));
    assert!(add(&q, "nope", "main").contains("nope"));
    q.add("a", &by);
    assert_eq!(q.add("a", &by).id, 1, "twice is once");
    drain(&mut q.lander());
    assert!(add(&q, "a", "main").contains("already has"));
    // No checks: nothing would be proven.
    let mut q = Q::new("branch main\n");
    q.branch("a", &[("f", "x")], &by);
    assert!(add(&q, "a", "main").contains("check"));
    // No shared repository.
    let d = signals();
    let alone = Repo::init(d.path()).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    fs::write(d.path().join(".sc-governance"), rules()).unwrap();
    let opts = CommitOpts {
        message: "x".into(),
        by: person("x"),
        ..Default::default()
    };
    alone.commit(&opts, None).unwrap();
    alone.switch("b", None, true, &person("x")).unwrap();
    alone.switch("main", None, false, &person("x")).unwrap();
    let e = alone.queue_add("b", "main", "", &by, None, None);
    assert!(e.unwrap_err().to_string().contains("sc init --bare"));
}

/// Many at once from many clones, some broken, some colliding: each either
/// lands or comes back with a reason, and `main` works at every step.
#[test]
fn many_agents_at_once() {
    let q = Q::new(&rules());
    let n = 12;
    std::thread::scope(|s| {
        for i in 0..n {
            let (hub, dir) = (&q.hub, q.d.path().join(format!("c{i}")));
            s.spawn(move || {
                let by = agent(&format!("a{i}"));
                let (r, _) = Repo::clone_from(hub, &dir, &by, None, None).unwrap();
                let name = format!("b{i}");
                r.switch(&name, None, true, &by).unwrap();
                let (file, text) = match i % 6 {
                    0 => ("bad".to_string(), "x".to_string()),
                    1 => ("start".to_string(), format!("{i}\n")),
                    2 => (["left", "right"][i / 6].to_string(), "x".to_string()),
                    _ => (format!("f{i}"), "x".to_string()),
                };
                fs::write(dir.join(file), text).unwrap();
                let opts = CommitOpts {
                    message: name.clone(),
                    by: by.clone(),
                    ..Default::default()
                };
                r.commit(&opts, None).unwrap();
                r.queue_add(&name, "main", "", &by, None, None).unwrap();
            });
        }
    });
    let opts = LanderOpts {
        retries: 0,
        ..opts()
    };
    assert_eq!(drain(&mut q.lander_with(opts, None).unwrap()), None);
    let done = q.w.queue_status("main").unwrap().recent;
    assert_eq!(done.len(), n);
    let count = |k: &str| {
        let is = |e: &&QueueEntry| e.why.as_ref().is_some_and(|w| w.kind == k);
        done.iter().filter(is).count()
    };
    // Two broken, one of the two that clash, one of the two that collide.
    assert_eq!((count("check-failed"), count("conflict")), (3, 1));
    let landed = done.iter().filter(|e| e.state == QueueState::Landed);
    assert_eq!(landed.count(), n - 4);
    q.main_always_worked();
}

fn sc(dir: &Path, home: &Path, args: &[&str]) -> (i32, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(args)
        .current_dir(dir)
        .env("SC_HOME", home)
        .env_remove("SC_AGENT")
        .env_remove("SC_VAULT_DIR")
        .output()
        .unwrap();
    let text = [o.stdout, o.stderr].concat();
    (o.status.code().unwrap(), String::from_utf8(text).unwrap())
}

/// The whole way with the real program, as an agent would use it.
#[test]
fn the_commands_from_adding_to_landing() {
    let mut q = Q::new(&rules());
    q.branch("a", &[("f", "x")], &agent("claude"));
    q.branch("b", &[("bad", "x")], &agent("claude"));
    let (w, home) = (q.w.root().to_path_buf(), q.d.path().join("home"));
    let go = |args: &[&str]| sc(&w, &home, args);
    let (code, out) = go(&["queue", "add", "a", "--note", "the first", "--json"]);
    let e: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (code, &e["id"], &e["state"]),
        (0, &1.into(), &"waiting".into())
    );
    let (code, out) = go(&["queue", "add", "b"]);
    assert_eq!(code, 0);
    assert!(
        out.contains("1 ahead of it") && out.contains("sc queue run"),
        "{out}"
    );
    let more = run_args();
    let run = ["queue", "run", "--once", "--batch", "1"].into_iter();
    let (code, out) = go(&run
        .chain(more.iter().map(String::as_str))
        .collect::<Vec<_>>());
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("landed #1") && out.contains("sent back #2"),
        "{out}"
    );
    assert_eq!(go(&["queue", "wait", "1"]).0, 0);
    let (code, out) = go(&["queue", "wait", "2"]);
    assert_eq!(code, 1);
    assert!(out.contains("bad is here"), "{out}");
    let (_, out) = go(&["queue", "--json"]);
    let s: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (&s["schema"], &s["health"]),
        (&"sc.queue/1".into(), &"works".into())
    );
    assert_eq!(s["recent"].as_array().unwrap().len(), 2);
    assert_eq!(s["recent"][0]["title"], "b");
    let (_, out) = go(&["queue"]);
    assert!(out.contains("works") && out.contains("no lander"), "{out}");
    // Both added; one tried and landed; one tried, failed, tried again, sent
    // back, looked into and explained.
    assert_eq!(go(&["queue", "log"]).1.lines().count(), 10);
    assert_eq!(go(&["queue", "pause", "--reason", "demo"]).0, 0);
    assert!(go(&["queue"]).1.contains("STOPPED"));
    let (_, out) = go(&["queue", "resume", "--json"]);
    let s: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(s["paused"].is_null(), "{out}");
    assert_eq!(go(&["queue", "show", "9"]).0, 2);
}

/// `github/...` moves with GitHub alone, wherever the link is kept: in the
/// shared repository or in the clone somebody works in.
#[test]
fn t209_nothing_lands_on_a_branch_that_follows_github() {
    for shared in [true, false] {
        let mut q = Q::new(&format!("branch main\nbranch github/main\n{}\n", check()));
        q.w.create_branch("github/main", None, &person("ann"))
            .unwrap();
        q.w.push(&q.hub, "github/main", &person("ann"), None, None)
            .unwrap();
        q.branch("a", &[("a", "a")], &agent("x"));
        q.branch("b", &[("b", "b")], &agent("x"));
        let add = |b: &str| q.w.queue_add(b, "github/main", "", &agent("x"), None, None);
        let before = q.hub().branches().unwrap()["github/main"].clone();
        // In line before it follows, and after.
        let early = add("a").unwrap();
        let opts = || LanderOpts {
            onto: "github/main".into(),
            ..opts()
        };
        // One that is at work already ends too, and blames nobody.
        let at_work = q.lander_with(opts(), None).unwrap();
        let root = if shared { &q.hub } else { q.w.root() };
        let link = root.join(".sc/local/github.json");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        fs::write(link, r#"{"repo":"o/n","branches":["main"]}"#).unwrap();
        let e = add("b").unwrap_err();
        assert!(e.to_string().contains("only follows GitHub"), "{e}");
        if shared {
            let mut at_work = at_work;
            let e = at_work.step().unwrap_err();
            assert!(e.to_string().contains("only follows GitHub"), "{e}");
            drop(at_work);
            let e = q.lander_with(opts(), None).err().unwrap();
            assert!(e.to_string().contains("only follows GitHub"), "{e}");
            assert_eq!(q.state(early.id), QueueState::Waiting);
            assert_eq!(q.hub().branches().unwrap()["github/main"], before);
        }
    }
}

/// A shared repository with files of its own, as `sc init` makes it: private
/// text was given out there (`sc vault get`), and a merge makes that text of
/// two halves nobody was asked about. Gives the entry for the second half.
fn given_out() -> (Q, u64) {
    let mut q = Q::new(&format!("{}\n", check()));
    let by = person("ann");
    let half = |a: &str, b: &str| format!("{a}\na\nb\nc\nd\n{b}\n");
    q.branch("b0", &[("open", &half("x", "y"))], &by);
    q.w.switch("main", None, false, &by).unwrap();
    q.w.merge("b0", &by, None).unwrap();
    for (name, text) in [
        ("b1", half("the first half", "y")),
        ("b2", half("x", "the second half")),
    ] {
        q.branch(name, &[("open", &text)], &by);
    }
    q.w.switch("work", None, true, &by).unwrap();
    fs::remove_file(q.w.root().join(".sc/local/remote")).unwrap();
    q.hub = q.w.root().to_path_buf();
    let add = |b: &str| q.w.queue_add(b, "main", "", &by, None, None).unwrap().id;
    let (first, second) = (add("b1"), add("b2"));
    let mut l = q.one_by_one();
    assert!(matches!(l.step().unwrap(), Step::Landed { .. }));
    assert_eq!(q.state(first), QueueState::Landed);
    drop(l);
    let private = half("the first half", "the second half");
    q.w.shown_from_vault(None, private.as_bytes()).unwrap();
    (q, second)
}

/// T45: `sc merge` there asks a person; so the queue does not land it.
#[test]
fn t45_the_queue_knows_what_was_given_out_in_the_shared_repository() {
    let (q, id) = given_out();
    let tip = q.tip();
    drain(&mut q.lander());
    assert_eq!(q.state(id), QueueState::SentBack);
    let why = q.entry(id).why.unwrap().summary;
    assert!(why.contains("open") && why.contains("public"), "{why}");
    assert_eq!(q.tip(), tip);
}

/// The same in the middle of several that are tested as one: the others land.
#[test]
fn t45_what_was_given_out_is_known_among_several() {
    let (mut q, id) = given_out();
    let by = person("ann");
    let mut others = vec![];
    for b in ["b3", "b4"] {
        q.branch(b, &[(b, "new")], &by);
        others.push(q.w.queue_add(b, "main", "", &by, None, None).unwrap().id);
    }
    q.w.queue_first(others[0], &by).unwrap();
    drain(&mut q.lander());
    assert_eq!(q.state(id), QueueState::SentBack);
    for o in others {
        assert_eq!(q.state(o), QueueState::Landed);
    }
    let open = q.hub().read_file(&q.tip(), "open", None).unwrap();
    assert!(!String::from_utf8(open).unwrap().contains("the second half"));
}

/// When that list is damaged, nobody can say, for one that only moves `main`
/// neither. That is no fault of what is in line: it waits.
#[test]
fn t45_a_damaged_list_of_what_was_given_out_stops_the_queue() {
    let (mut q, id) = given_out();
    let tip = q.tip();
    fs::write(q.hub.join(".sc/local/held.json"), "{broken").unwrap();
    let stopped = |q: &Q, id: u64| {
        let err = q.lander().step().unwrap_err().to_string();
        assert!(err.contains("held.json is damaged"), "{err}");
        assert_eq!(q.state(id), QueueState::Waiting);
        assert_eq!(q.tip(), tip);
    };
    stopped(&q, id);
    let by = person("ann");
    fs::remove_file(q.hub.join(".sc/local/held.json")).unwrap();
    q.w.queue_remove(id, &by).unwrap();
    q.branch("b3", &[("new", "new")], &by);
    let next = q.w.queue_add("b3", "main", "", &by, None, None).unwrap();
    fs::write(q.hub.join(".sc/local/held.json"), "{broken").unwrap();
    stopped(&q, next.id);
}

/// The same when it is damaged while a test runs.
#[test]
#[cfg(unix)]
fn t45_the_list_is_damaged_while_a_test_runs() {
    let d = signals();
    let (mark, go) = (d.path().join("mark"), d.path().join("go"));
    let rules = format!(
        "branch main\ncheck tests : > '{}'; while ! test -e '{}'; do sleep 0.05; done\n",
        mark.display(),
        go.display()
    );
    let mut q = Q::new(&rules);
    let by = person("ann");
    q.branch("b1", &[("x", "x")], &by);
    q.w.switch("work", None, true, &by).unwrap();
    fs::remove_file(q.w.root().join(".sc/local/remote")).unwrap();
    q.hub = q.w.root().to_path_buf();
    let held = q.hub.join(".sc/local/held.json");
    let id = q.w.queue_add("b1", "main", "", &by, None, None).unwrap().id;
    let meanwhile = std::thread::spawn(move || {
        while !mark.exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::write(held, "broken").unwrap();
        fs::write(go, "").unwrap();
    });
    let err = match q.lander().step() {
        Err(e) => e.to_string(),
        Ok(s) => panic!("{s:?}"),
    };
    meanwhile.join().unwrap();
    assert!(err.contains("held.json is damaged"), "{err}");
    assert_eq!(q.state(id), QueueState::Waiting);
}

#[cfg(unix)]
fn files_in(dir: &std::path::Path) -> usize {
    let all = fs::read_dir(dir).into_iter().flatten().flatten();
    let one = |e: fs::DirEntry| match e.path().is_dir() {
        true => files_in(&e.path()),
        false => 1,
    };
    all.map(one).sum()
}

/// What is given out while a test runs, or while what passed arrives in the
/// shared repository, counts for what lands after it, on a protected branch and
/// on another.
#[test]
#[cfg(unix)]
fn t45_what_is_given_out_during_a_test_is_seen_before_it_lands() {
    let by = person("ann");
    let half = |a: &str, b: &str| format!("{a}\na\nb\nc\nd\n{b}\n");
    let (one, two) = ("the first half", "the second half");
    let rules = ["branch main\n", ""];
    for (rule, late) in rules.into_iter().flat_map(|r| [(r, false), (r, true)]) {
        let d = signals();
        let (mark, go) = (d.path().join("mark"), d.path().join("go"));
        let mut q = Q::new(&format!(
            "{rule}check tests if test -e last; then : > '{}'; while ! test -e '{}'; do sleep 0.05; done; fi\n",
            mark.display(),
            go.display()
        ));
        q.branch("b0", &[("open", &half("x", "y"))], &by);
        q.w.switch("main", None, false, &by).unwrap();
        q.w.verify("b0", "main", None, &by, None).unwrap();
        q.w.merge("b0", &by, None).unwrap();
        q.branch("b1", &[("open", &half(one, "y"))], &by);
        q.branch("b2", &[("open", &half("x", two)), ("last", "x")], &by);
        q.w.switch("work", None, true, &by).unwrap();
        fs::remove_file(q.w.root().join(".sc/local/remote")).unwrap();
        q.hub = q.w.root().to_path_buf();
        let add = |b: &str| q.w.queue_add(b, "main", "", &by, None, None).unwrap().id;
        let ids = ["b1", "b2"].map(add);
        let objects = q.w.root().join(".sc/objects");
        let stored = || files_in(&objects);
        let mut l = q.lander();
        // Whether main had already moved: then the text was public first.
        let after = std::thread::scope(|s| {
            let work = s.spawn(|| drain(&mut l));
            let t = Instant::now();
            while !mark.exists() {
                assert!(t.elapsed() < Duration::from_secs(60), "never tested");
                std::thread::sleep(Duration::from_millis(5));
            }
            let (tip, was) = (q.tip(), stored());
            if late {
                fs::write(&go, "").unwrap();
                while stored() == was && t.elapsed() < Duration::from_secs(120) {}
            }
            q.w.shown_from_vault(None, half(one, two).as_bytes())
                .unwrap();
            let after = q.tip() != tip;
            fs::write(&go, "").unwrap();
            work.join().unwrap();
            after
        });
        if after {
            continue;
        }
        let open = q.hub().read_file(&q.tip(), "open", None).unwrap();
        let open = String::from_utf8(open).unwrap();
        let both = open.contains(one) && open.contains(two);
        assert!(!both, "{rule:?}, late: {late}");
        let states = ids.map(|id| q.state(id));
        assert_eq!(states, [QueueState::Landed, QueueState::SentBack]);
    }
}

/// Only its owner may read it, and the lander can run as somebody else.
#[test]
#[cfg(unix)]
fn t45_a_list_the_lander_may_not_read_is_named() {
    use std::os::unix::fs::PermissionsExt;
    let (q, id) = given_out();
    let list = q.hub.join(".sc/local/held.json");
    let mut l = q.lander();
    fs::set_permissions(&list, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&list).is_ok() {
        return; // root reads everything
    }
    let err = l.step().unwrap_err().to_string();
    assert!(err.contains("held.json") && err.contains("denied"), "{err}");
    assert_eq!(q.state(id), QueueState::Waiting);
}
