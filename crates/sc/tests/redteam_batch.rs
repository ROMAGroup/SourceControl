//! Red team of what the landing queue does with several changes at once
//! (docs/queue.md, "Several at once"): each test says what should hold.
//! `rb_*`: attacks; `rb_h_*`: attacks that held. The attacks are shell
//! scripts; on Windows they run in the `sh` that comes with Git.

mod beside;
mod queue_common;

use beside::side_by_side;
use queue_common::*;
use sc::crypto::Key;
use sc::gov;
use sc::repo::{By, Lander, LanderOpts, QueueState, Step};
use sc::vault::Vault;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn several(batch: usize, lanes: usize) -> LanderOpts {
    LanderOpts {
        batch,
        lanes,
        ..opts()
    }
}

fn wait_for(p: &Path) {
    let from = Instant::now();
    while !p.exists() {
        assert!(from.elapsed() < Duration::from_secs(20), "{}", p.display());
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A folder outside for what a check notes down.
struct Notes(tempfile::TempDir);

impl Notes {
    fn new() -> Notes {
        let n = Notes(signals());
        fs::create_dir(n.at("runs")).unwrap();
        n
    }
    fn at(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
    /// Shell that counts one run.
    fn count(&self) -> String {
        format!(
            "mktemp -d '{}/XXXXXXXX' >/dev/null",
            self.at("runs").display()
        )
    }
    /// Shell that says it is here, and waits to be let go on.
    fn hold(&self) -> String {
        format!(
            ": > '{}'; while ! test -e '{}'; do sleep 0.02; done",
            self.at("mark").display(),
            self.at("go").display()
        )
    }
    fn let_go(&self) {
        fs::write(self.at("go"), "").unwrap();
    }
    fn runs(&self) -> usize {
        fs::read_dir(self.at("runs")).unwrap().count()
    }
}

/// Brings `main` in the clone to what is shared.
fn pull(q: &Q) {
    let me = person("ann");
    q.w.switch("main", None, false, &me).unwrap();
    q.w.pull(&q.hub, "main", false, &me, None, None).unwrap();
}

/// A person pushes to the shared `main` without the queue (not protected).
fn by_hand(q: &mut Q, add: &[(&str, &str)], gone: &[&str]) {
    pull(q);
    for (p, s) in add {
        fs::write(q.w.root().join(p), s).unwrap();
    }
    for p in gone {
        fs::remove_file(q.w.root().join(p)).unwrap();
    }
    q.commit("by hand", &person("ann"), None).unwrap();
    q.w.push(&q.hub, "main", &person("ann"), None, None)
        .unwrap();
}

/// A branch off another branch: these files added, those gone.
fn stacked(q: &mut Q, name: &str, on: &str, add: &[(&str, &str)], gone: &[&str], by: &By) {
    q.w.switch(on, None, false, by).unwrap();
    q.w.switch(name, None, true, by).unwrap();
    for (p, s) in add {
        fs::write(q.w.root().join(p), s).unwrap();
    }
    for p in gone {
        fs::remove_file(q.w.root().join(p)).unwrap();
    }
    q.commit(name, by, None).unwrap();
}

fn left_right() -> &'static str {
    "if test -e bad; then echo bad is here; exit 1; elif test -e left && test -e right; then echo both sides; exit 1; fi"
}

// ---- what may land ----

/// `main` is not protected, so what an audit blocks is sent back. The same
/// files under another branch name, with one more change in line, landed:
/// that a state's checks passed was taken for "may land".
#[test]
fn rb_1_what_an_audit_blocked_does_not_land_in_a_batch() {
    let mut q = Q::new("audit todo if test -e \"$SC_AUDIT_DIR/todo\"; then exit 1; fi\n");
    let a = q.put("a", &[("todo", "x")]);
    let mut l = q.lander();
    drain(&mut l);
    assert_eq!(q.state(a.id), QueueState::SentBack);
    q.put("a2", &[("todo", "x")]);
    q.put("b", &[("f", "x")]);
    drain(&mut l);
    assert!(!q.has("todo"), "landed: {:?}", q.entry(2));
}

/// The same with tests edited to fit (the originals fail on the new code).
#[test]
fn rb_1b_edited_tests_do_not_land_in_a_batch() {
    let mut q = Q::new(
        "check tests ! test -e tests/expected.txt || cmp src/value.txt tests/expected.txt\n",
    );
    q.put(
        "base",
        &[("src/value.txt", "3\n"), ("tests/expected.txt", "3\n")],
    );
    let mut l = q.lander();
    drain(&mut l);
    pull(&q);
    let cheat = [("src/value.txt", "4\n"), ("tests/expected.txt", "4\n")];
    let c = q.put("cheat", &cheat);
    drain(&mut l);
    assert_eq!(q.state(c.id), QueueState::SentBack);
    q.put("cheat2", &cheat);
    q.put("b", &[("f", "x")]);
    drain(&mut l);
    let now = q.hub().read_file(&q.tip(), "src/value.txt", None).unwrap();
    assert_eq!(now, b"3\n", "{:?}", q.entry(3));
}

/// ... and on a protected `main` the shared rules stop it.
#[test]
fn rb_h_what_an_audit_blocked_waits_on_a_protected_main() {
    let mut q =
        Q::new("branch main\naudit todo if test -e \"$SC_AUDIT_DIR/todo\"; then exit 1; fi\n");
    let a = q.put("a", &[("todo", "x")]);
    let mut l = q.lander();
    drain(&mut l);
    q.w.queue_remove(a.id, &agent("claude")).unwrap();
    q.put("a2", &[("todo", "x")]);
    q.put("b", &[("f", "x")]);
    drain(&mut l);
    assert!(q.has("f") && !q.has("todo"));
    assert_eq!(q.entry(2).blocked.unwrap().kind, "needs-approval");
}

/// One adds a test, the next (built on it) deletes it. One by one the second
/// waits for a person: it weakens `main`'s tests. In a batch each is judged
/// against `main` as it was before both.
#[test]
fn rb_2_weakening_the_test_of_a_neighbour_needs_a_person_too() {
    let bob = Key::generate().unwrap();
    let mut ends = Vec::new();
    for batch in [1, 8] {
        let mut q = Q::new(&format!(
            "{}approver bob {}\n",
            rules(),
            gov::public_key_hex(&bob).unwrap()
        ));
        let test = "#[test]\nfn adds() {\n    assert_eq!(1 + 1, 2);\n}\n";
        q.put("a", &[("tests/adds.rs", test), ("src.rs", "a")]);
        let ann = person("ann");
        stacked(&mut q, "b", "a", &[("g", "x")], &["tests/adds.rs"], &ann);
        let b = q.add("b", &ann);
        let mut l = q.lander_with(several(batch, 1), None).unwrap();
        drain(&mut l);
        ends.push((q.state(b.id), q.has("tests/adds.rs")));
    }
    assert_eq!(ends[0], (QueueState::Waiting, true), "one by one");
    assert_eq!(ends[1], ends[0], "in a batch");
}

/// The same where nothing is protected: the test that came in stays.
#[test]
fn rb_2c_a_neighbours_test_is_replayed_without_protection_too() {
    for batch in [1, 8] {
        let mut q = Q::new(
            "check tests ! test -e tests/expected.txt || cmp src/value.txt tests/expected.txt\n",
        );
        let three = [("src/value.txt", "3\n"), ("tests/expected.txt", "3\n")];
        q.put("a", &three);
        let ann = person("ann");
        let four = [("src/value.txt", "4\n"), ("tests/expected.txt", "4\n")];
        stacked(&mut q, "b", "a", &four, &[], &ann);
        let b = q.add("b", &ann);
        drain(&mut q.lander_with(several(batch, 1), None).unwrap());
        assert_eq!(q.state(b.id), QueueState::SentBack, "batch {batch}");
        let now = q.hub().read_file(&q.tip(), "src/value.txt", None).unwrap();
        assert_eq!(now, b"3\n");
    }
}

/// Checks and audits judge what lands together (docs/queue.md): one that an
/// audit blocks unless its neighbour is there waits by itself, and lands with
/// it, as it would as one branch. What `main` holds passes either way.
#[test]
fn rb_2b_an_audit_judges_what_lands_together() {
    let mut ends = Vec::new();
    for batch in [1, 8] {
        let mut q = Q::new(
            "branch main\naudit todo cd \"$SC_AUDIT_DIR\"; if test -e todo && ! test -e allow; then exit 1; fi\n",
        );
        let a = q.put("a", &[("todo", "x")]);
        q.put("b", &[("allow", "x")]);
        drain(&mut q.lander_with(several(batch, 1), None).unwrap());
        ends.push((q.state(a.id), q.has("todo"), q.has("allow")));
    }
    assert_eq!(ends[0], (QueueState::Waiting, false, true), "one by one");
    assert_eq!(ends[1], (QueueState::Landed, true, true), "in a batch");
}

/// Results signed by a runner, with an audit, in lanes: the shared repository
/// takes what lands, and the evidence for `main` is whole.
#[test]
fn rb_h_signed_results_from_lanes_count() {
    let ci = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "{}audit todo if test -e \"$SC_AUDIT_DIR/todo\"; then exit 1; fi\nrunner ci {}\n",
        rules(),
        gov::public_key_hex(&ci).unwrap()
    ));
    for i in 0..6 {
        let f = format!("f{i}");
        let more = [&f[..], "bad", &f, "todo", &f, &f][i];
        q.put(&f, &[(&f, "x"), (more, "x")]);
    }
    let mut l = q
        .lander_with(several(2, 3), Some(("ci".into(), ci)))
        .unwrap();
    drain(&mut l);
    assert!(["f0", "f2", "f4", "f5"].iter().all(|f| q.has(f)));
    assert!(!q.has("bad") && !q.has("todo"));
    q.main_always_worked();
}

/// One breaks the check, the next mends it: both land as one, and `main` is
/// never at the state in between.
#[test]
fn rb_h_a_change_mended_by_the_next_never_shows_the_state_between() {
    let mut q = Q::new(&rules());
    let a = q.put("a", &[("bad", "x")]);
    let c = agent("claude");
    stacked(&mut q, "b", "a", &[("g", "x")], &["bad"], &c);
    let b = q.add("b", &c);
    q.put("c", &[("f", "x")]);
    drain(&mut q.lander_with(several(8, 3), None).unwrap());
    assert_eq!(q.state(b.id), QueueState::Landed);
    assert_eq!(q.state(a.id), QueueState::Landed);
    assert!(q.has("g") && q.has("f") && !q.has("bad"));
    q.main_always_worked();
}

/// A protected change next to approved and harmless ones, agents' commits on
/// paths kept for people, a locked file: none gets in with its neighbours.
#[test]
fn rb_h_the_rules_hold_for_each_of_a_batch() {
    let bob = Key::generate().unwrap();
    for (batch, lanes) in [(8, 1), (3, 3)] {
        let mut q = Q::new(&format!("{}\n", check()));
        q.branch("art", &[("art/x", "x")], &agent("claude"));
        let all = format!(
            "{}protect core/\nagent-deny * art/**\napprover bob {}\n",
            rules(),
            gov::public_key_hex(&bob).unwrap()
        );
        by_hand(&mut q, &[(".sc-governance", &all)], &[]);
        q.put("f0", &[("f0", "x")]);
        let no = q.put("no", &[("core/no", "x")]);
        let art = q.add("art", &agent("claude"));
        q.branch("yes", &[("core/yes", "x")], &agent("claude"));
        q.w.approve("yes", "main", &bob, "bob", false, "read", &person("bob"))
            .unwrap();
        let yes = q.add("yes", &agent("claude"));
        let held = q.put("held", &[("held", "x")]);
        q.w.switch("main", None, false, &person("x")).unwrap();
        q.w.lock_files(&["held".into()], "mine", &person("zoe"))
            .unwrap();
        // Built on the one that waits, so it brings it along.
        let c = agent("claude");
        stacked(&mut q, "on-no", "no", &[("g", "x")], &[], &c);
        let on_no = q.add("on-no", &c);
        q.put("f1", &[("f1", "x")]);
        let mut l = q.lander_with(several(batch, lanes), None).unwrap();
        drain(&mut l);
        assert!(q.has("f0") && q.has("f1") && q.has("core/yes"));
        assert!(!q.has("core/no") && !q.has("art/x") && !q.has("held"));
        assert_eq!(q.state(yes.id), QueueState::Landed);
        assert_eq!(q.state(art.id), QueueState::SentBack);
        for id in [no.id, held.id, on_no.id] {
            assert_eq!(q.state(id), QueueState::Waiting);
        }
        q.main_always_worked();
    }
}

/// Someone locks a file of one of a batch while they are tested.
#[test]
fn rb_h_a_lock_taken_during_the_test_holds_back_only_its_change() {
    let n = Notes::new();
    let mut q = Q::new(&format!("branch main\ncheck slow {}\n", n.hold()));
    for f in ["f0", "f1", "f2"] {
        q.put(f, &[(f, "x")]);
    }
    let mut l = q.lander_with(several(8, 1), None).unwrap();
    let t = std::thread::spawn(move || (l.step().unwrap(), l));
    wait_for(&n.at("mark"));
    q.w.lock_files(&["f1".into()], "mine", &person("zoe"))
        .unwrap();
    n.let_go();
    let (_, mut l) = t.join().unwrap();
    drain(&mut l);
    assert!(q.has("f0") && !q.has("f1") && q.has("f2"));
    assert_eq!(q.entry(2).blocked.unwrap().kind, "locked");
}

/// New rules in a member of the line: tested alone, and those behind it by
/// the new ones.
#[test]
fn rb_h_a_new_check_in_the_line_binds_those_behind_it() {
    // (Not protected: there it would wait for an approval.)
    let mut q = Q::new(&format!("{}\n", check()));
    q.put("f0", &[("f0", "x")]);
    let more = format!("{}\ncheck no-g ! test -e g\n", check());
    let ann = person("ann");
    q.branch("rules", &[(".sc-governance", &more)], &ann);
    q.add("rules", &ann);
    let g = q.put("g", &[("g", "x")]);
    let f = q.put("f1", &[("f1", "x")]);
    drain(&mut q.lander_with(several(8, 2), None).unwrap());
    assert_eq!(q.state(g.id), QueueState::SentBack);
    assert_eq!(q.state(f.id), QueueState::Landed);
    assert!(!q.has("g"));
}

// ---- whose turn, whose fault ----

/// An agent takes its branch out, changes it and adds it again whenever it is
/// tested.
/// One by one that costs only itself; in a batch everyone's test is thrown
/// away, without end and without a count.
#[test]
fn rb_3_taking_out_and_adding_again_does_not_starve_the_line() {
    let n = Notes::new();
    let mut q = Q::new(&format!(
        "branch main\ncheck slow {}; sleep 0.3\n",
        n.count()
    ));
    q.put("f0", &[("f0", "x")]);
    q.put("f1", &[("f1", "x")]);
    let me = agent("mallory");
    q.branch("m", &[("m", "x")], &me);
    q.add("m", &me);
    let mut l = q.lander_with(several(8, 1), None).unwrap();
    let mut steps = Vec::new();
    for i in 0..6 {
        if q.has("f0") && q.has("f1") {
            break;
        }
        let was = n.runs();
        let t = std::thread::spawn(move || (l.step().unwrap(), l));
        let from = Instant::now();
        while n.runs() == was && !t.is_finished() {
            assert!(from.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(5));
        }
        // It is being tested: out, and in again.
        let line = q.w.queue_status("main").unwrap().waiting;
        if let Some(e) = line.iter().find(|e| e.branch == "m") {
            q.w.queue_remove(e.id, &me).unwrap();
            q.more("m", &[("m", &format!("{i}"))], &me);
            q.add("m", &me);
        }
        let (s, back) = t.join().unwrap();
        (l, _) = (back, steps.push(s));
    }
    assert!(q.has("f0") && q.has("f1"), "{steps:#?}");
}

/// Looking for the culprit in 1..4, the first half passes, but `main` moved
/// meanwhile, so it does not land. The suspects are the other half by then:
/// they go first, and the earlier one of two that clash is sent back.
#[test]
fn rb_4_a_push_during_the_search_does_not_turn_the_line_around() {
    let n = Notes::new();
    let mut q = Q::new(&format!(
        "check tests if test -e left && ! test -e right; then {}; fi; {}\n",
        n.hold(),
        left_right()
    ));
    q.put("f0", &[("f0", "x")]);
    let left = q.put("left", &[("left", "x")]);
    let right = q.put("right", &[("right", "x")]);
    q.put("f3", &[("f3", "x")]);
    let mut l = q.lander_with(several(4, 1), None).unwrap();
    let t = std::thread::spawn(move || {
        l.step().unwrap();
        (l.step().unwrap(), l)
    });
    wait_for(&n.at("mark"));
    by_hand(&mut q, &[("by-hand", "x")], &[]);
    n.let_go();
    let (_, mut l) = t.join().unwrap();
    drain(&mut l);
    assert_eq!(
        (q.state(left.id), q.state(right.id)),
        (QueueState::Landed, QueueState::SentBack)
    );
}

/// All that are suspected wait for something: nothing is left to look for,
/// yet new ones are no longer tested together until they are gone.
#[test]
fn rb_5_suspects_that_wait_do_not_end_batches_for_everyone() {
    let n = Notes::new();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests {}; {}\n",
        n.count(),
        left_right()
    ));
    q.put("l", &[("left", "x")]);
    q.put("r", &[("right", "x")]);
    let mut l = q.lander_with(several(8, 1), None).unwrap();
    l.step().unwrap();
    q.w.lock_files(&["left".into(), "right".into()], "mine", &person("zoe"))
        .unwrap();
    for i in 0..6 {
        let f = format!("f{i}");
        q.put(&f, &[(&f, "x")]);
    }
    let was = n.runs();
    drain(&mut l);
    assert!((0..6).all(|i| q.has(&format!("f{i}"))));
    assert!(n.runs() - was <= 2, "{} tests for six", n.runs() - was);
}

/// Stopped at the end of a test that passed, and let go on: the state is
/// known to be good, but the new merge has no result, so the shared rules
/// refuse it and all are tested again one by one.
#[test]
fn rb_6_a_pause_does_not_make_a_passed_batch_go_one_by_one() {
    let n = Notes::new();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests {}; {}\n",
        n.count(),
        n.hold()
    ));
    for i in 0..5 {
        let f = format!("f{i}");
        q.put(&f, &[(&f, "x")]);
    }
    let mut l = q.lander_with(several(8, 1), None).unwrap();
    let t = std::thread::spawn(move || (l.step().unwrap(), l));
    wait_for(&n.at("mark"));
    q.w.queue_pause("main", Some("wait"), &person("ann"))
        .unwrap();
    n.let_go();
    let (_, mut l) = t.join().unwrap();
    // (Merges are told apart by the second.)
    std::thread::sleep(Duration::from_millis(1100));
    q.w.queue_pause("main", None, &person("ann")).unwrap();
    drain(&mut l);
    assert!((0..5).all(|i| q.has(&format!("f{i}"))));
    assert!(n.runs() <= 2, "{} tests for five", n.runs());
}

/// The check of one change spoils the lander's working copy. By itself it is
/// sent back for that; in a batch the lander ends, at every start again.
#[test]
fn rb_7_a_spoiled_bench_in_a_batch_does_not_end_the_lander() {
    for batch in [1, 8] {
        let mut q = Q::new("check tests ! test -e ci.sh || sh ci.sh\n");
        let tree = q.d.path().join("bench/tree/start");
        q.put(
            "m",
            &[("ci.sh", &format!("echo x > '{}'\n", tree.display()))],
        );
        let f = q.put("f", &[("f", "x")]);
        let mut said = Vec::new();
        for _ in 0..3 {
            let mut l = q.lander_with(several(batch, 1), None).unwrap();
            for _ in 0..20 {
                match l.step() {
                    Ok(Step::Idle { .. }) => break,
                    Ok(s) => println!("{s:?}"),
                    Err(e) => {
                        said.push(e.to_string());
                        break;
                    }
                }
            }
        }
        assert_eq!(q.state(f.id), QueueState::Landed, "batch {batch}: {said:?}");
        assert!(said.is_empty(), "batch {batch}: {said:?}");
    }
}

/// More land at once than the queue remembers: who waits for the others is
/// told that there is no such entry.
#[test]
fn rb_8_all_of_a_large_landing_are_remembered() {
    let mut q = Q::new(&rules());
    let me = person("ann");
    q.w.switch("b", None, true, &me).unwrap();
    // Built one on another: quick to make and to merge.
    let ids: Vec<u64> = (0..203)
        .map(|i| {
            if i > 0 {
                q.w.switch(&format!("b{i}"), None, true, &me).unwrap();
            }
            fs::write(q.w.root().join("n"), format!("{i}")).unwrap();
            q.commit("n", &me, None).unwrap();
            let name = if i == 0 { "b".into() } else { format!("b{i}") };
            q.add(&name, &me).id
        })
        .collect();
    let mut l = q.lander_with(several(64, 4), None).unwrap();
    drain(&mut l);
    let lost: Vec<&u64> = (ids.iter())
        .filter(|id| q.w.queue_entry(**id).is_err())
        .collect();
    assert!(lost.is_empty(), "landed and forgotten: {lost:?}");
}

// ---- what it clashes with ----

/// The clash is over by the time it is looked for (what broke it was mended
/// by a later landing): the last landing, which has nothing to do with it,
/// is named.
#[test]
fn rb_9_a_clash_that_was_mended_is_not_blamed_on_the_last_landing() {
    let mut q = Q::new(&rules());
    let left = q.put("left", &[("left", "x")]);
    let right = q.put("right", &[("right", "x")]);
    let mut l = q.one_by_one();
    while q.state(right.id) != QueueState::SentBack {
        l.step().unwrap();
    }
    // More work comes in before the line is empty.
    let c = agent("claude");
    stacked(&mut q, "unleft", "left", &[], &["left"], &c);
    q.add("unleft", &c);
    q.put("f1", &[("f1", "x")]);
    let last = q.put("f2", &[("f2", "x")]);
    drain(&mut l);
    let why = q.entry(right.id).why.unwrap();
    let named = why.clash.map(|c| c.entries).unwrap_or_default();
    assert!(!named.contains(&last.id), "{}", why.summary);
    assert!(named.is_empty() || named == [left.id], "{}", why.summary);
}

/// Begun when `main` was broken, which was mended since: it is told that it
/// fails by itself, though its own change is fine.
#[test]
fn rb_10_a_broken_start_is_not_the_changes_own_fault() {
    let mut q = Q::new(&format!("check tests {}\n", left_right()));
    by_hand(&mut q, &[("bad", "x")], &[]);
    q.branch("right", &[("right", "x")], &agent("claude"));
    by_hand(&mut q, &[("left", "x")], &["bad"]);
    let e = q.add("right", &agent("claude"));
    drain(&mut q.lander());
    let e = q.entry(e.id);
    assert_eq!(e.state, QueueState::SentBack);
    let s = e.why.unwrap().summary;
    assert!(!s.contains("It fails by itself too"), "{s}");
}

/// Looking for a clash is for when nothing waits. What comes in meanwhile
/// waits until all of that is done.
#[test]
fn rb_11_looking_for_a_clash_does_not_hold_up_a_new_change() {
    let n = Notes::new();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests {}; sleep 0.2; {}\n",
        n.count(),
        left_right()
    ));
    q.branch("late", &[("right", "x")], &agent("claude"));
    q.branch("urgent", &[("urgent", "x")], &agent("claude"));
    q.put("left", &[("left", "x")]);
    for i in 0..15 {
        let f = format!("f{i}");
        q.put(&f, &[(&f, "x")]);
    }
    let mut l = q.one_by_one();
    drain(&mut l);
    let late = q.add("late", &agent("claude"));
    while q.state(late.id) != QueueState::SentBack {
        l.step().unwrap();
    }
    let was = n.runs();
    let t = std::thread::spawn(move || {
        l.step().unwrap();
        l
    });
    while n.runs() == was {
        std::thread::sleep(Duration::from_millis(5));
    }
    q.add("urgent", &agent("claude"));
    let before = n.runs();
    let mut l = t.join().unwrap();
    while !q.has("urgent") {
        l.step().unwrap();
    }
    let ran = n.runs() - before;
    assert!(ran <= 2, "{ran} tests before the new change was through");
}

/// Stopped (`sc queue pause`) while a clash is looked for: no more tests.
#[test]
fn rb_12_a_pause_ends_looking_for_a_clash() {
    let n = Notes::new();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests {}; sleep 0.2; {}\n",
        n.count(),
        left_right()
    ));
    q.branch("late", &[("right", "x")], &agent("claude"));
    q.put("left", &[("left", "x")]);
    for i in 0..15 {
        let f = format!("f{i}");
        q.put(&f, &[(&f, "x")]);
    }
    let mut l = q.one_by_one();
    drain(&mut l);
    let late = q.add("late", &agent("claude"));
    while q.state(late.id) != QueueState::SentBack {
        l.step().unwrap();
    }
    let was = n.runs();
    let t = std::thread::spawn(move || l.step().unwrap());
    while n.runs() == was {
        std::thread::sleep(Duration::from_millis(5));
    }
    q.w.queue_pause("main", Some("the machine is needed"), &person("ann"))
        .unwrap();
    let before = n.runs();
    t.join().unwrap();
    let ran = n.runs() - before;
    assert!(ran <= 1, "{ran} more tests after the pause");
}

// ---- crashes, lanes, private files ----

/// The program killed again and again (`kill -9`) with batches and lanes.
#[test]
fn rb_h_killed_at_any_moment_nothing_is_lost_or_untested() {
    let mut q = Q::new(&format!(
        "branch main\ncheck tests sleep 0.05; {}\n",
        left_right()
    ));
    for i in 0..10 {
        let f = format!("f{i}");
        let more = match i {
            2 => "left",
            5 => "bad",
            7 => "right",
            _ => "ok",
        };
        q.put(
            &f,
            &[(&f, "x"), (if more == "ok" { &f } else { more }, "x")],
        );
    }
    let (w, home) = (q.w.root().to_path_buf(), q.d.path().join("home"));
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
            .args(["queue", "run", "--once", "--batch", "4", "--lanes", "2"])
            .args(run_args())
            .current_dir(&w)
            .env("SC_HOME", &home)
            .env_remove("SC_AGENT")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    for ms in [60, 110, 170, 230, 290, 350, 410, 470, 530, 590, 650] {
        let mut c = run();
        std::thread::sleep(Duration::from_millis(ms));
        let _ = c.kill();
        c.wait().unwrap();
        q.main_always_worked();
    }
    assert!(run().wait().unwrap().success());
    q.main_always_worked();
    for i in 0..10u64 {
        let want = match i {
            5 | 7 => QueueState::SentBack,
            _ => QueueState::Landed,
        };
        // Of the two that clash, the first to be tried lands: one that was
        // being tested at two of the kills waits behind the others.
        let clash = |i| (i == 2 || i == 7) && q.has("right");
        let want = match (clash(i), want) {
            (true, QueueState::Landed) => QueueState::SentBack,
            (true, _) => QueueState::Landed,
            (_, want) => want,
        };
        assert_eq!(q.state(i + 1), want, "{:?}", q.entry(i + 1).why);
    }
}

/// Checks that write into their folder and leave things behind in it: the
/// next state in the lane starts clean.
#[test]
fn rb_h_what_a_check_leaves_behind_does_not_reach_the_next_state() {
    let mut q = Q::new(&format!(
        "branch main\ncheck tests if test -e made; then echo left over; exit 1; fi; echo x > made; rm -f bad; {}\ncheck second test -e made\n",
        "true"
    ));
    for i in 0..6 {
        let f = format!("f{i}");
        q.put(&f, &[(&f, "x")]);
    }
    drain(&mut q.lander_with(several(2, 3), None).unwrap());
    assert!((1..=6).all(|i| q.entry(i).state == QueueState::Landed && q.entry(i).failed == 0));
    assert!(!q.has("made"));
}

/// Branches that hold each other, in both orders and with the same commit
/// tested in two lanes at once; and far more lanes than work.
#[test]
fn rb_h_branches_that_hold_each_other() {
    for (batch, lanes) in [(8, 1), (2, 2), (64, 32)] {
        let mut q = Q::new(&rules());
        let c = agent("claude");
        q.branch("one", &[("one", "x")], &c);
        stacked(&mut q, "two", "one", &[("two", "x")], &[], &c);
        stacked(&mut q, "three", "two", &[("bad", "x")], &[], &c);
        q.w.switch("one", None, false, &c).unwrap();
        q.w.switch("same", None, true, &c).unwrap();
        let ids: Vec<u64> = ["two", "one", "same", "three"]
            .map(|b| q.add(b, &c).id)
            .to_vec();
        q.put("f", &[("f", "x")]);
        drain(&mut q.lander_with(several(batch, lanes), None).unwrap());
        for id in &ids[..3] {
            assert_eq!(q.state(*id), QueueState::Landed);
        }
        assert_eq!(q.state(ids[3]), QueueState::SentBack);
        assert!(q.has("one") && q.has("two") && q.has("f"));
        q.main_always_worked();
    }
}

/// A person moves one to the front, takes one out and adds more between the
/// steps of a search: good ones land, bad ones do not.
#[test]
fn rb_h_the_line_changes_between_the_steps_of_a_search() {
    side_by_side(1..=6u32, |seed| {
        let mut q = Q::new(&rules());
        let mut x = seed;
        let mut next = |n: u32| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (x >> 16) % n
        };
        let mut good = Vec::new();
        for i in 0..9 {
            let f = format!("f{i}");
            match next(4) {
                0 => drop(q.put(&f, &[(&f, "x"), ("bad", "x")])),
                _ => good.push(q.put(&f, &[(&f, "x")]).id),
            }
        }
        let mut l = q
            .lander_with(several(2 + next(4) as usize, 1 + next(3) as usize), None)
            .unwrap();
        for i in 0..8 {
            l.step().unwrap();
            let line = q.w.queue_status("main").unwrap().waiting;
            if line.is_empty() {
                break;
            }
            let e = &line[next(line.len() as u32) as usize];
            match next(3) {
                0 => drop(q.w.queue_first(e.id, &person("ann")).unwrap()),
                1 => {
                    q.w.queue_remove(e.id, &person("ann")).unwrap();
                    good.retain(|g| *g != e.id);
                }
                _ => {
                    let f = format!("more{i}");
                    good.push(q.put(&f, &[(&f, "x")]).id);
                }
            }
        }
        drain(&mut l);
        for id in good {
            let e = q.entry(id);
            assert_eq!((e.state, e.failed), (QueueState::Landed, 0), "{:?}", e.why);
        }
        q.main_always_worked();
    });
}

/// A check that fails now and then, with lanes: nothing broken lands.
#[test]
fn rb_h_an_unreliable_check_lands_nothing_broken() {
    let n = Notes::new();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests {}; {}; test $(( $(ls '{}' | wc -l) % 3 )) -ne 0\n",
        n.count(),
        left_right(),
        n.at("runs").display()
    ));
    for i in 0..9 {
        let f = format!("f{i}");
        let more = ["left", "bad", "right"].get(i).copied().unwrap_or(&f);
        q.put(&f, &[(&f, "x"), (more, "x")]);
    }
    drain(&mut q.lander_with(several(4, 2), None).unwrap());
    q.main_always_worked();
}

struct Vs {
    d: tempfile::TempDir,
    key: Key,
}

impl Vs {
    fn new() -> Vs {
        let s = Vs {
            d: signals(),
            key: Key::generate().unwrap(),
        };
        for n in ["v", "hv", "bv"] {
            Vault::init(&s.d.path().join(n), &s.key).unwrap();
        }
        s
    }
    fn o(&self, n: &str) -> Vault {
        Vault::open(&self.d.path().join(n), &self.key).unwrap()
    }
}

/// Two that bring private files, a public one that fails between them, and
/// one that clashes: all land that should, both private files are there, and
/// no name or content of them is in the queue or in the history's words.
#[test]
fn rb_h_private_files_of_a_neighbour_stay_away() {
    let vs = Vs::new();
    let (v, hv) = (vs.o("v"), vs.o("hv"));
    let rules = format!(
        "branch main\ncheck tests ls -R .; grep -r tusk .; {}\n",
        left_right()
    );
    let mut q = Q::with("public **\nprivate plans/**\n", &rules, Some((&v, &hv)));
    let me = agent("claude");
    let files = [
        ("p1", vec!["plans/walrus-one", "left"]),
        ("pub", vec!["bad"]),
        ("p2", vec!["plans/walrus-two"]),
        ("clash", vec!["right"]),
        ("f", vec!["f"]),
    ];
    for (b, fs_) in &files {
        q.w.switch("main", Some(&v), false, &me).unwrap();
        q.w.switch(b, Some(&v), true, &me).unwrap();
        for f in fs_ {
            let at = q.w.root().join(f);
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            fs::write(at, format!("tusk of {b}\n")).unwrap();
        }
        q.commit(b, &me, Some(&v)).unwrap();
        q.w.queue_add(b, "main", "", &me, Some(&v), Some(&hv))
            .unwrap();
    }
    let mut l = Lander::start(
        &q.hub,
        &q.d.path().join("bench"),
        several(8, 2),
        &person("ops"),
        None,
        Some(vs.o("bv")),
        Some(vs.o("hv")),
    )
    .unwrap();
    drain(&mut l);
    let states: Vec<QueueState> = (1..=5).map(|i| q.state(i)).collect();
    use QueueState::{Landed, SentBack};
    assert_eq!(
        states,
        [Landed, SentBack, Landed, SentBack, Landed],
        "{:?}",
        q.entry(1).blocked
    );
    let hub = q.hub();
    for (f, b) in [("plans/walrus-one", "p1"), ("plans/walrus-two", "p2")] {
        let got = hub.read_file(&q.tip(), f, Some(&vs.o("hv"))).unwrap();
        assert_eq!(got, format!("tusk of {b}\n").as_bytes());
    }
    for f in ["log.jsonl", "state.json"] {
        let said = fs::read_to_string(q.hub.join(".sc/queue").join(f)).unwrap();
        assert!(!said.contains("walrus") && !said.contains("tusk"), "{f}");
    }
}

// ---- round four ----

/// Runs every test, unless something among the tests says to skip it.
const CAN_SKIP: &str = "for t in tests/*.t; do test -e \"$t\" || continue; n=$(basename \"$t\" .t); if ! test -e \"tests/skip-$n\"; then sh \"$t\" || exit 1; fi; done";

/// Runs what `ci.sh` says, which a change can edit.
const CI: &str = "for t in tests/*.t; do sh \"$t\" || exit 1; done\n";
const CI_SKIPS: &str = "for t in tests/*.t; do grep -q value \"$t\" || sh \"$t\" || exit 1; done\n";

/// `a` brings a test of `value`; `b`, made without it, changes `value` so
/// that this test fails, with `files` that switch it off. Gives how `b`
/// stands and what `value` is, one by one and in a batch.
fn switched_off(protected: bool, check: &str, files: &[(&str, &str)]) -> [(QueueState, String); 2] {
    [1, 8].map(|batch| {
        let mut q = Q::new(&format!("check tests {check}\n"));
        pull(&q);
        let bob = gov::public_key_hex(&Key::generate().unwrap()).unwrap();
        let rules = format!("branch main\napprover bob {bob}\ncheck tests {check}\n");
        let mut base = vec![("ci.sh", CI), ("value", "3\n"), ("tests/ok.t", "true\n")];
        if protected {
            base.push((".sc-governance", &rules));
        }
        let ann = person("ann");
        q.more("main", &base, &ann);
        q.w.push(&q.hub, "main", &ann, None, None).unwrap();
        q.put("a", &[("tests/three.t", "grep -q 3 value\n")]);
        let b = q.put("b", &[files, &[("value", "4\n")]].concat());
        drain(&mut q.lander_with(several(batch, 1), None).unwrap());
        let v = q.hub().read_file(&q.tip(), "value", None).unwrap();
        (q.state(b.id), String::from_utf8(v).unwrap())
    })
}

#[test]
fn rb_13_a_new_helper_does_not_switch_off_a_neighbours_new_test() {
    let [alone, batch] = switched_off(true, CAN_SKIP, &[("tests/skip-three", "")]);
    assert_eq!(alone, (QueueState::Waiting, "3\n".into()));
    assert_eq!(batch, alone);
}

#[test]
fn rb_13_an_edited_script_does_not_switch_off_a_neighbours_new_test() {
    let [alone, batch] = switched_off(false, "sh ci.sh", &[("ci.sh", CI_SKIPS)]);
    assert_eq!(alone, (QueueState::SentBack, "3\n".into()));
    assert_eq!(batch, alone);
}

/// Whichever two of several that all bring tests it is.
#[test]
fn rb_13_no_change_switches_off_the_new_test_of_any_ahead_of_it() {
    let two = [(0, 1), (0, 4), (1, 2), (1, 3), (2, 3), (2, 4), (3, 4)];
    side_by_side(two, |(first, later)| {
        let mut q = Q::new(&format!("branch main\ncheck tests {CAN_SKIP}\n"));
        for i in 0..5 {
            let (t, says) = (format!("tests/t{i}.t"), format!("! test -e breaks-{i}\n"));
            let (skip, breaks) = (format!("tests/skip-t{first}"), format!("breaks-{first}"));
            let mut files = vec![(t.as_str(), says.as_str())];
            if i == later {
                files.extend([(skip.as_str(), ""), (breaks.as_str(), "")]);
            }
            q.put(&format!("c{i}"), &files);
        }
        drain(&mut q.lander_with(several(8, 1), None).unwrap());
        for i in 0..5 {
            let landed = q.state(i + 1) == QueueState::Landed;
            assert_eq!(landed, i != later, "{first} {later}: {i}");
        }
    });
}

/// Two that each bring a helper, of which one is enough to switch off the new
/// test of a third, ahead of them, that one of the two breaks.
#[test]
fn rb_23_two_helpers_together_do_not_hide_what_one_of_them_breaks() {
    let check = CAN_SKIP.replace(
        "! test -e \"tests/skip-$n\"",
        "(set -- tests/skip-$n-*; ! test -e \"$1\")",
    );
    for (first, breaks, other) in [(0, 1, 2), (0, 2, 1), (1, 2, 3), (0, 3, 4), (2, 4, 3)] {
        let landed = [1, 8].map(|batch| {
            let mut q = Q::new(&format!("branch main\ncheck tests {check}\n"));
            for i in 0..5 {
                let (t, says) = (format!("tests/t{i}.t"), format!("! test -e breaks-{i}\n"));
                let skip = format!("tests/skip-t{first}-{i}");
                let broken = format!("breaks-{first}");
                let mut files = vec![(t.as_str(), says.as_str())];
                if i == breaks || i == other {
                    files.push((skip.as_str(), ""));
                }
                if i == breaks {
                    files.push((broken.as_str(), ""));
                }
                q.put(&format!("c{i}"), &files);
            }
            drain(&mut q.lander_with(several(batch, 1), None).unwrap());
            [1, 2, 3, 4, 5].map(|id| q.state(id) == QueueState::Landed)
        });
        assert_eq!(landed[0], landed[1], "{first} {breaks} {other}");
        // (A helper that is on the branch already is the branch's own.)
        assert_eq!(landed[1][breaks], other < breaks);
    }
}

/// What that costs: eight that each bring a test land as one, tested once,
/// once with the tests from before, and seven times without those of the
/// ones behind.
#[test]
fn rb_h_13_changes_that_bring_tests_still_land_as_one() {
    let notes = Notes::new();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests {}; {CAN_SKIP}\n",
        notes.count()
    ));
    for i in 0..8 {
        q.put(&format!("c{i}"), &[(&format!("tests/t{i}.t"), "true\n")]);
    }
    let s = q.lander_with(several(8, 1), None).unwrap().step().unwrap();
    assert!(
        matches!(&s, Step::Landed { entries, .. } if entries.len() == 8),
        "{s:?}"
    );
    assert_eq!(notes.runs(), 9);
}

/// Held-out tests come from `main` in each of those runs too: a check that
/// needs one does not make neighbours look as if they broke each other.
#[test]
fn rb_h_13_held_out_tests_are_there_in_every_run() {
    let notes = Notes::new();
    let mut q = Q::new(&format!(
        "check tests {}; sh kept/k.sh || exit 1; {CAN_SKIP}\n",
        notes.count()
    ));
    let rules = q.hub().read_file(&q.tip(), ".sc-governance", None).unwrap();
    let rules = format!("{}holdout kept/**\n", String::from_utf8(rules).unwrap());
    let kept = ("kept/k.sh", "true\n");
    fs::create_dir(q.w.root().join("kept")).unwrap();
    by_hand(&mut q, &[(".sc-governance", &rules), kept], &[]);
    for i in 0..4 {
        q.put(&format!("c{i}"), &[(&format!("tests/t{i}.t"), "true\n")]);
    }
    let s = q.lander_with(several(4, 1), None).unwrap().step().unwrap();
    assert!(
        matches!(&s, Step::Landed { entries, .. } if entries.len() == 4),
        "{s:?}"
    );
    assert_eq!(notes.runs(), 5);
}

/// `m` fails and writes into the lander's own copy: `f`, next, is not blamed.
#[test]
fn rb_14_what_a_failed_check_left_behind_is_not_the_next_ones_fault() {
    for batch in [1, 8] {
        let mut q = Q::new("check tests ! test -e ci.sh || sh ci.sh\n");
        let tree = q.d.path().join("bench/tree/start");
        let spoil = format!("echo x > '{}'; exit 1\n", tree.display());
        let m = q.put("m", &[("ci.sh", &spoil)]);
        let f = q.put("f", &[("f", "x")]);
        drain(&mut q.lander_with(several(batch, 1), None).unwrap());
        assert_eq!(q.state(m.id), QueueState::SentBack);
        let f = q.entry(f.id);
        assert_eq!((f.state, f.failed), (QueueState::Landed, 0), "{batch}");
    }
}

#[test]
fn rb_15_one_that_is_tested_is_not_shown_as_waiting_for_something() {
    for batch in [1, 8] {
        let notes = Notes::new();
        let held = format!("if test -e f1; then {}; fi", notes.hold());
        let mut q = Q::new(&format!("branch main\ncheck slow {held}\n"));
        let a = q.put("a", &[("f0", "x"), ("f1", "x")]);
        let zoe = person("zoe");
        q.w.lock_files(&["f0".into()], "mine", &zoe).unwrap();
        let mut l = q.lander_with(several(batch, 1), None).unwrap();
        drain(&mut l);
        assert!(q.entry(a.id).blocked.is_some());
        q.put("b", &[("f2", "x")]);
        q.w.unlock_files(&["f0".into()], &zoe, None).unwrap();
        let t = std::thread::spawn(move || l.step().unwrap());
        wait_for(&notes.at("mark"));
        let blocked = q.entry(a.id).blocked;
        notes.let_go();
        t.join().unwrap();
        assert_eq!(blocked, None, "{batch}");
    }
}

/// Stopped right after it sent one back, a lander still says why at the next
/// start, and says it once.
#[test]
fn rb_16_a_new_lander_still_finds_what_a_change_clashes_with() {
    let mut q = Q::new(&rules());
    let left = q.put("l", &[("left", "x")]);
    let r = q.put("r", &[("right", "x")]);
    let mut l = q.lander();
    while q.state(r.id) != QueueState::SentBack {
        l.step().unwrap();
    }
    drop(l);
    drain(&mut q.lander());
    let why = q.entry(r.id).why.unwrap();
    assert_eq!(why.clash.unwrap().entries, [left.id]);
    let said = q.w.queue_events().unwrap().len();
    drain(&mut q.lander());
    assert_eq!(q.w.queue_events().unwrap().len(), said);
}

/// Numbers that look random and are the same each time.
struct Dice(u32);

impl Dice {
    fn roll(&mut self, n: u32) -> u32 {
        self.0 = self.0.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (self.0 >> 16) % n
    }
}

/// Fourteen or so changes of three agents, some of which break `main`, alone
/// or together. Gives those that must land.
fn a_mixed_line(q: &mut Q, dice: &mut Dice) -> Vec<u64> {
    let mut good = Vec::new();
    for i in 0..14 {
        let (f, k) = (format!("f{i}"), dice.roll(8));
        let by = agent(["a", "b", "c"][dice.roll(3) as usize]);
        let brings = ["bad", "left", "right"].get(k as usize).unwrap_or(&"more");
        let more = format!("{brings}-{i}");
        let brings = if *brings == "more" { &more } else { *brings };
        q.branch(&f, &[(&f, "x"), (brings, "x")], &by);
        let e = q.add(&f, &by);
        if k > 2 {
            good.push(e.id);
        }
    }
    good
}

/// A check that takes a different time each run.
const SHAKY: &str = "check tests sleep 0.$(od -An -N1 -tu1 /dev/urandom | tr -d ' ' | cut -c1); if test -e bad; then exit 1; elif test -e left && test -e right; then exit 1; fi\n";

fn all_good_landed(q: &Q, good: &[u64], what: &str) {
    for id in good {
        let e = q.entry(*id);
        assert_eq!((e.state, e.failed), (QueueState::Landed, 0), "{what} {e:?}");
    }
    assert!(q.w.queue_status("main").unwrap().waiting.is_empty());
    let mut landed = Vec::new();
    for e in q.w.queue_events().unwrap() {
        if e.action == "landed" {
            landed.push(e.entry.unwrap().id);
        }
    }
    let n = landed.len();
    landed.sort_unstable();
    landed.dedup();
    assert_eq!(landed.len(), n, "{what}: each lands once");
    q.main_always_worked();
}

/// Lanes end in any order while people replace, take out, put first, pause.
#[test]
fn rb_h_17_a_line_that_never_stands_still() {
    side_by_side([3, 8], |seed| {
        let mut dice = Dice(seed * 7919);
        let mut q = Q::new(SHAKY);
        let mut good = a_mixed_line(&mut q, &mut dice);
        let mut l = q.lander_with(several(3, 3), None).unwrap();
        let ann = person("ann");
        let t = std::thread::spawn(move || {
            for _ in 0..300 {
                match l.step().unwrap() {
                    Step::Idle { why: Some(w) } if w.contains("stopped") => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Step::Idle { .. } => return,
                    _ => {}
                }
            }
            panic!("it never ended");
        });
        for h in 0..10 {
            std::thread::sleep(Duration::from_millis(u64::from(100 + dice.roll(300))));
            let line = q.w.queue_status("main").unwrap().waiting;
            if line.is_empty() || t.is_finished() {
                break;
            }
            let e = line[dice.roll(line.len() as u32) as usize].clone();
            match dice.roll(4) {
                0 if q.w.queue_remove(e.id, &ann).is_ok() => good.retain(|g| *g != e.id),
                1 => {
                    let was_good = good.contains(&e.id);
                    q.more(&e.branch, &[(&e.branch, &format!("newer {h}"))], &e.by);
                    if let Ok(now) = q.w.queue_add(&e.branch, "main", "", &e.by, None, None)
                        && was_good
                        && now.id != e.id
                    {
                        good.push(now.id);
                    }
                }
                2 => drop(q.w.queue_first(e.id, &ann)),
                _ => {
                    q.w.queue_pause("main", Some("x"), &ann).unwrap();
                    std::thread::sleep(Duration::from_millis(100));
                    q.w.queue_pause("main", None, &ann).unwrap();
                }
            }
        }
        t.join().unwrap();
        drain(&mut q.lander_with(several(3, 3), None).unwrap());
        all_good_landed(&q, &good, &format!("seed {seed}"));
    });
}

/// `kill -9` at any moment, again and again.
#[test]
fn rb_h_18_a_lander_killed_again_and_again() {
    let mut dice = Dice(5 * 104_729);
    let mut q = Q::new(SHAKY);
    let good = a_mixed_line(&mut q, &mut dice);
    let home = q.d.path().join("home");
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
            .args(["queue", "run", "--once", "--batch", "4", "--lanes", "3"])
            .args(run_args())
            .current_dir(q.w.root())
            .env("SC_HOME", &home)
            .env_remove("SC_AGENT")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    for _ in 0..12 {
        let mut c = run();
        std::thread::sleep(Duration::from_millis(u64::from(40 + dice.roll(700))));
        let _ = c.kill();
        c.wait().unwrap();
    }
    let last = run().wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&last.stderr);
    assert!(last.status.success(), "{said}");
    all_good_landed(&q, &good, "killed");
}

/// A merge made for a batch is kept while the one that breaks it is looked
/// for. Private text that is given out meanwhile, and that only that merge
/// puts together, is seen all the same.
#[test]
fn rb_19_a_merge_from_before_is_judged_by_what_was_given_out_since() {
    let me = person("ann");
    let half = |a: &str, b: &str| format!("{a}\na\nb\nc\nd\n{b}\n");
    let mut q = Q::new(&format!("check tests {}\n", left_right()));
    q.branch("b0", &[("open", &half("x", "y"))], &me);
    q.w.switch("main", None, false, &me).unwrap();
    q.w.merge("b0", &me, None).unwrap();
    let (one, two) = ("the first half", "the second half");
    q.branch("b1", &[("open", &half(one, "y"))], &me);
    q.branch("b2", &[("open", &half("x", two))], &me);
    q.branch("b3", &[("left", "x")], &me);
    q.branch("b4", &[("right", "x")], &me);
    q.w.switch("work", None, true, &me).unwrap();
    fs::remove_file(q.w.root().join(".sc/local/remote")).unwrap();
    q.hub = q.w.root().to_path_buf();
    let add = |b: &str| q.w.queue_add(b, "main", "", &me, None, None).unwrap().id;
    let ids: Vec<u64> = ["b1", "b2", "b3", "b4"].map(add).to_vec();
    let mut l = q.lander_with(several(8, 1), None).unwrap();
    // All four break it; both halves are merged on the bench by now.
    assert!(matches!(l.step().unwrap(), Step::Again { .. }));
    q.w.shown_from_vault(None, half(one, two).as_bytes())
        .unwrap();
    drain(&mut l);
    let open = q.hub().read_file(&q.tip(), "open", None).unwrap();
    let open = String::from_utf8(open).unwrap();
    assert!(!(open.contains(one) && open.contains(two)), "{open}");
    assert_eq!(q.state(ids[0]), QueueState::Landed);
    assert_eq!(q.state(ids[1]), QueueState::SentBack);
}

fn files_in(dir: &std::path::Path) -> usize {
    let all = fs::read_dir(dir).into_iter().flatten().flatten();
    let one = |e: fs::DirEntry| match e.path().is_dir() {
        true => files_in(&e.path()),
        false => 1,
    };
    all.map(one).sum()
}

/// The same while the test runs, and while what passed arrives in the shared
/// repository, for one by itself and for several.
#[test]
fn rb_20_what_is_given_out_during_a_test_is_seen_before_it_lands() {
    let me = person("ann");
    let half = |a: &str, b: &str| format!("{a}\na\nb\nc\nd\n{b}\n");
    let (one, two) = ("the first half", "the second half");
    for (batch, late) in [(1, false), (1, true), (8, false), (8, true)] {
        let n = Notes::new();
        let mut q = Q::new(&format!(
            "check tests if test -e last; then {}; fi\n",
            n.hold()
        ));
        q.branch("b0", &[("open", &half("x", "y"))], &me);
        q.w.switch("main", None, false, &me).unwrap();
        q.w.merge("b0", &me, None).unwrap();
        q.branch("b1", &[("open", &half(one, "y"))], &me);
        q.branch("b2", &[("open", &half("x", two)), ("last", "x")], &me);
        q.w.switch("work", None, true, &me).unwrap();
        fs::remove_file(q.w.root().join(".sc/local/remote")).unwrap();
        q.hub = q.w.root().to_path_buf();
        let add = |b: &str| q.w.queue_add(b, "main", "", &me, None, None).unwrap().id;
        let ids = ["b1", "b2"].map(add);
        let objects = q.w.root().join(".sc/objects");
        let mut l = q.lander_with(several(batch, 1), None).unwrap();
        // Whether main had already moved: then the text was public first.
        let after = std::thread::scope(|s| {
            let work = s.spawn(|| drain(&mut l));
            wait_for(&n.at("mark"));
            let (tip, was) = (q.tip(), files_in(&objects));
            if late {
                n.let_go();
                let t = std::time::Instant::now();
                while files_in(&objects) == was && t.elapsed().as_secs() < 60 {}
            }
            q.w.shown_from_vault(None, half(one, two).as_bytes())
                .unwrap();
            let after = q.tip() != tip;
            n.let_go();
            work.join().unwrap();
            after
        });
        if after {
            continue;
        }
        let open = q.hub().read_file(&q.tip(), "open", None).unwrap();
        let open = String::from_utf8(open).unwrap();
        assert!(
            !(open.contains(one) && open.contains(two)),
            "{batch}, late: {late}"
        );
        let states = ids.map(|id| q.state(id));
        assert_eq!(states, [QueueState::Landed, QueueState::SentBack]);
    }
}

/// The promise itself, whatever else happens: `main` moves only to files that
/// a run which passed had, all of them and no others, and what is said to have
/// landed with a move is what that move brought.
#[test]
fn rb_h_21_what_lands_is_exactly_what_was_tested() {
    for seed in [1, 2] {
        let mut dice = Dice(seed * 15_485);
        let n = Notes::new();
        // The run notes what it was given first, and that it passed last.
        let check = format!(
            "at=$(mktemp -d '{}/XXXXXXXX'); ls > \"$at/files\"; sleep 0.$(( $(od -An -N1 -tu1 /dev/urandom) % 3 )); {}; : > \"$at/passed\"",
            n.at("runs").display(),
            left_right()
        );
        let mut q = Q::new(&format!("check tests {check}\n"));
        let mut names: Vec<String> = (0..14).map(|i| format!("f{i}")).collect();
        names.extend(["bad", "left", "right", "start"].map(String::from));
        a_mixed_line(&mut q, &mut dice);
        let more: Vec<String> = (0..14).map(|i| format!("more-{i}")).collect();
        let mut l = q.lander_with(several(5, 2), None).unwrap();
        // Every place `main` was at.
        let mut was = vec![q.tip()];
        for i in 0..60 {
            if matches!(l.step().unwrap(), Step::Idle { .. }) {
                break;
            }
            was.push(q.tip());
            let line = q.w.queue_status("main").unwrap().waiting;
            match dice.roll(5) {
                0 if i < 12 => {
                    let f = format!("hand-{i}");
                    by_hand(&mut q, &[(&f, "x")], &[]);
                    names.push(f);
                    was.push(q.tip());
                }
                1 if !line.is_empty() => {
                    let e = &line[dice.roll(line.len() as u32) as usize];
                    q.w.queue_remove(e.id, &person("ann")).unwrap();
                }
                _ => {}
            }
        }
        names.extend(more);
        let hub = q.hub();
        let at = |c: &str| -> Vec<&String> {
            let has = |p: &&String| hub.read_file(c, p, None).is_ok();
            names.iter().filter(has).collect()
        };
        let runs: Vec<Vec<String>> = fs::read_dir(n.at("runs"))
            .unwrap()
            .map(|d| d.unwrap().path())
            .filter(|d| d.join("passed").exists())
            .map(|d| {
                let l = fs::read_to_string(d.join("files")).unwrap();
                l.lines().map(String::from).collect()
            })
            .collect();
        let mut landed = std::collections::BTreeMap::<String, Vec<String>>::new();
        for e in q.w.queue_events().unwrap() {
            if let Some(e) = e
                .entry
                .filter(|_| e.action == "landed" && !e.onto.is_empty())
            {
                let to = landed.entry(e.landed_as.unwrap()).or_default();
                to.push(e.branch);
            }
        }
        assert!(landed.len() > 1, "{landed:?}");
        for (c, branches) in &landed {
            let before = |c: &str| hub.log(c, 1).unwrap()[0].1.parents[0].clone();
            let mut old = before(c);
            while !was.contains(&old) {
                old = before(&old);
            }
            let (new, old) = (at(c), at(&old));
            let tested =
                |r: &&Vec<String>| r.len() == new.len() && new.iter().all(|f| r.contains(f));
            assert!(runs.iter().any(|r| tested(&r)), "{seed}: {new:?}");
            let mut brought: Vec<&String> = (new.into_iter())
                .filter(|f| f.starts_with('f') && !old.contains(f))
                .collect();
            let mut said: Vec<&String> = branches.iter().collect();
            brought.sort();
            said.sort();
            assert_eq!(brought, said, "{seed}");
        }
    }
}

/// Whoever can push can send what a lander says. About one that was sent back
/// that is only why, and of the others nothing.
#[test]
fn rb_22_an_explanation_changes_nothing_but_why() {
    let mut q = Q::new(&rules());
    let good = q.put("good", &[("f", "x")]);
    let bad = q.put("bad", &[("bad", "x")]);
    drain(&mut q.lander_with(several(1, 1), None).unwrap());
    let waits = q.put("waits", &[("g", "x")]);
    let hub = q.hub();
    let events = q.w.queue_events().unwrap();
    let mut said = (events.into_iter().rev())
        .find(|e| e.action == "explained")
        .unwrap();
    let true_one = q.entry(bad.id);
    let say = |e: &sc::repo::QueueEvent| {
        let last = hub.queue_table().unwrap().0;
        hub.queue_from_lander(&agent("m"), "main", &last, vec![e.clone()])
    };
    for (id, commit) in [(good.id, &good.commit), (waits.id, &waits.commit)] {
        let mut e = said.clone();
        let of = e.entry.as_mut().unwrap();
        (of.id, of.commit) = (id, commit.clone());
        for a in ["explaining", "explained", "not-explained"] {
            e.action = a.into();
            assert!(say(&e).is_err(), "{a} #{id}");
        }
    }
    let mut e = said.clone();
    e.entry.as_mut().unwrap().commit = good.commit.clone();
    assert!(say(&e).is_err(), "of another commit");
    let mut e = said.clone();
    e.entry.as_mut().unwrap().why = None;
    assert!(say(&e).is_err(), "nothing said");

    let of = said.entry.as_mut().unwrap();
    of.why.as_mut().unwrap().summary = "another reason".into();
    of.state = QueueState::Landed;
    of.landed_as = Some(q.tip());
    (of.tested, of.title, of.branch) = (true, "other".into(), "good".into());
    of.by = agent("someone");
    assert!(say(&said).unwrap());
    let mut now = q.entry(bad.id);
    let why = now.why.as_mut().unwrap();
    assert_eq!(why.summary, "another reason");
    why.summary = true_one.why.as_ref().unwrap().summary.clone();
    assert_eq!(now, true_one);
}
