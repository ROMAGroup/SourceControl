//! Red team of the landing queue (docs/security/redteam/2026-12-23-queue.md):
//! each test says what should hold. The attacks are shell scripts; on Windows
//! they run in the `sh` that comes with Git.

mod beside;
mod queue_common;
#[path = "queue_common/round2.rs"]
mod round2;

use beside::side_by_side;
use queue_common::*;
use sc::crypto::Key;
use sc::gov;
use sc::repo::{By, CommitOpts, Lander, LanderOpts, QueueEntry, QueueState, Repo, RepoError, Step};
use sc::vault::Vault;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

fn start(q: &Q, by: &By, bench: &str, v: Option<Vault>, hv: Option<Vault>) -> Lander {
    Lander::start(
        &q.hub,
        &q.d.path().join(bench),
        opts_of(by),
        by,
        None,
        v,
        hv,
    )
    .unwrap()
}

/// Commits files on main by hand and pushes.
fn by_hand(q: &mut Q, files: &[(&str, &str)]) {
    q.w.switch("main", None, false, &person("x")).unwrap();
    q.w.pull(&q.hub, "main", false, &person("x"), None, None)
        .unwrap();
    q.more("main", files, &person("x"));
    q.w.push(&q.hub, "main", &person("x"), None, None).unwrap();
}

fn queue_text(q: &Q) -> String {
    ["log.jsonl", "state.json"]
        .iter()
        .map(|f| fs::read_to_string(q.hub.join(".sc/queue").join(f)).unwrap())
        .collect()
}

/// Held-out tests are taken from main for the test, so what an entry does to
/// them lands untested.
#[test]
fn rt_q2_an_edited_held_out_test_does_not_land_untested() {
    let c = "check tests ! test -e hidden/t || grep -q good hidden/t\nholdout hidden/**\n";
    let mut q = Q::new(c);
    q.put("a", &[("hidden/t", "broken\n")]);
    q.put("b", &[("f", "x")]);
    let mut l = q.lander();
    drain(&mut l);
    assert!(
        !q.has("hidden/t"),
        "main now fails its own check, said to be {}",
        q.w.queue_status("main").unwrap().health
    );
}

fn wait_for_file(p: &Path) {
    let t = Instant::now();
    while !p.exists() {
        assert!(t.elapsed() < Duration::from_secs(30), "never");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// An approved change beside something that landed since: tested a second
/// time inside `land`. Replaced, removed or paused then?
fn second_test(how: &str) {
    let d = signals();
    let (mark, go) = (d.path().join("mark"), d.path().join("go"));
    let bob = Key::generate().unwrap();
    // Slow only on the merged files.
    let c = format!(
        "branch main\ncheck slow if test -e core/x && test -e other; then : > '{}'; while ! test -e '{}'; do sleep 0.05; done; fi\nprotect core/\napprover bob {}\n",
        mark.display(),
        go.display(),
        gov::public_key_hex(&bob).unwrap()
    );
    let mut q = Q::new(&c);
    let a = q.put("a", &[("core/x", "one")]);
    let o = q.put("o", &[("other", "x")]);
    let mut l = q.lander();
    drain(&mut l);
    assert_eq!(q.state(o.id), QueueState::Landed);
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.w.push(&q.hub, "a", &person("bob"), None, None).unwrap();
    let t = std::thread::spawn(move || {
        let r = l.step();
        (r, l)
    });
    wait_for_file(&mark);
    let mut newer = String::new();
    match how {
        "replace" => {
            newer = q.more("a", &[("core/x", "two")], &agent("claude"));
            q.add("a", &agent("claude"));
        }
        "remove" => drop(q.w.queue_remove(a.id, &agent("claude")).unwrap()),
        _ => q.w.queue_pause("main", Some("stop"), &person("x")).unwrap(),
    }
    fs::write(&go, "").unwrap();
    let (_step, _l) = t.join().unwrap();
    let e = q.entry(a.id);
    if how == "replace" {
        assert!(
            !(e.state == QueueState::Landed && e.commit == newer),
            "the newer commit is said to have landed; main has {:?}",
            String::from_utf8(q.hub().read_file(&q.tip(), "core/x", None).unwrap())
        );
    }
    assert!(!q.has("core/x"), "{how}: landed all the same");
}
#[test]
fn rt_q3a_replaced_during_the_second_test_is_not_lost() {
    second_test("replace")
}
#[test]
fn rt_q3b_removed_during_the_second_test_does_not_land() {
    second_test("remove")
}
#[test]
fn rt_q3c_paused_during_the_second_test_does_not_land() {
    second_test("pause")
}

/// A test change a person approved, with anything landed meanwhile.
#[test]
fn rt_q4_an_approved_test_change_lands_when_others_landed_since() {
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests ! test -e tests/expected.txt || cmp src/value.txt tests/expected.txt\napprover bob {}\n",
        gov::public_key_hex(&bob).unwrap()
    ));
    q.w.switch("base", None, true, &person("x")).unwrap();
    q.more(
        "base",
        &[("src/value.txt", "3\n"), ("tests/expected.txt", "3\n")],
        &person("x"),
    );
    q.add("base", &person("x"));
    let mut l = q.lander();
    drain(&mut l);
    q.w.pull(&q.hub, "main", false, &person("x"), None, None)
        .unwrap();
    let e = q.put(
        "change",
        &[("src/value.txt", "4\n"), ("tests/expected.txt", "4\n")],
    );
    drain(&mut l);
    let o = q.put("other", &[("f", "x")]);
    drain(&mut l);
    assert_eq!(q.state(o.id), QueueState::Landed);
    q.w.approve(
        "change",
        "main",
        &bob,
        "bob",
        false,
        "meant",
        &person("bob"),
    )
    .unwrap();
    q.w.push(&q.hub, "change", &person("bob"), None, None)
        .unwrap();
    drain(&mut l);
    let e = q.entry(e.id);
    // By hand it is allowed: same merge, same push.
    assert_eq!(e.state, QueueState::Landed, "{:?} {:?}", e.why, e.blocked);
}

/// Revert and bring back a protected change, one lander all along.
#[test]
fn rt_q6_a_protected_change_brought_back_lands() {
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "{}protect core/\napprover bob {}\n",
        rules(),
        gov::public_key_hex(&bob).unwrap()
    ));
    let mut l = q.lander();
    for (name, there) in [("a", true), ("back", false), ("again", true)] {
        q.w.switch("main", None, false, &person("x")).unwrap();
        q.w.pull(&q.hub, "main", false, &person("x"), None, None)
            .unwrap();
        q.w.switch(name, None, true, &person("x")).unwrap();
        let f = q.w.root().join("core/x");
        if there {
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(&f, "x").unwrap();
        } else {
            fs::remove_file(&f).unwrap();
        }
        q.commit(name, &person("x"), None).unwrap();
        q.w.approve(name, "main", &bob, "bob", false, "read", &person("bob"))
            .unwrap();
        let e = q.add(name, &person("x"));
        drain(&mut l);
        let e = q.entry(e.id);
        assert_eq!(e.state, QueueState::Landed, "{name}: {:?}", e.why);
    }
}

/// `main` is broken; the fix, fixed itself, keeps its number and is never tried.
#[test]
fn rt_q7_a_mended_mend_is_tried() {
    let mut q = Q::new(&format!("{}\n", check()));
    by_hand(&mut q, &[("bad", "x")]);
    q.w.switch("mend", None, true, &person("x")).unwrap();
    q.more("mend", &[("try", "1")], &person("x"));
    q.add("mend", &person("x"));
    let mut l = q.lander();
    assert!(drain(&mut l).unwrap().contains("fails its own"));
    fs::remove_file(q.w.root().join("bad")).unwrap();
    q.commit("really", &person("x"), None).unwrap();
    let e = q.add("mend", &person("x"));
    let why = drain(&mut l);
    assert_eq!(q.state(e.id), QueueState::Landed, "{why:?}");
}

/// A queue for another branch judges by main's rules as they are now.
#[test]
fn rt_q8_onto_another_branch_follows_mains_new_rules() {
    let mut q = Q::new(&format!("{}\n", check()));
    q.w.switch("release", None, true, &person("x")).unwrap();
    q.w.push(&q.hub, "release", &person("x"), None, None)
        .unwrap();
    let opts = || LanderOpts {
        onto: "release".into(),
        ..opts()
    };
    let mut l = q.lander_with(opts(), None).unwrap();
    drain(&mut l);
    by_hand(
        &mut q,
        &[(
            ".sc-governance",
            &format!("branch release\n{}\ncheck more true\n", check()),
        )],
    );
    q.w.switch("release", None, false, &person("x")).unwrap();
    q.w.switch("a", None, true, &person("x")).unwrap();
    q.more("a", &[("f", "x")], &person("x"));
    let e =
        q.w.queue_add("a", "release", "", &person("x"), None, None)
            .unwrap();
    drain(&mut l);
    drop(l);
    let r = q.entry(e.id);
    assert_eq!(r.state, QueueState::Landed, "{:?}", r.why);
}

/// One entry the merge cannot take must not end the lander for everyone.
fn survives(q: &Q, l: &mut Lander, good: u64) {
    let mut last = None;
    for _ in 0..12 {
        match l.step() {
            Ok(Step::Idle { .. }) => break,
            Ok(_) => {}
            Err(e) => last = Some(e.to_string()),
        }
    }
    assert_eq!(
        q.state(good),
        QueueState::Landed,
        "the lander stops at: {last:?}"
    );
}
#[test]
fn rt_q9a_names_that_differ_in_case() {
    let mut q = Q::new(&rules());
    q.put("a", &[("docs/readme.md", "a")]);
    q.put("b", &[("docs/README.md", "b")]);
    let c = q.put("c", &[("f", "x")]);
    let mut l = q.lander();
    survives(&q, &mut l, c.id);
}
#[test]
fn rt_q9c_a_first_private_file_and_a_lander_without_the_vault() {
    let d = signals();
    let key = Key::generate().unwrap();
    let (v, hv) = (
        Vault::init(&d.path().join("v"), &key).unwrap(),
        Vault::init(&d.path().join("hv"), &key).unwrap(),
    );
    let mut q = Q::new(&rules());
    q.w.switch("a", None, true, &agent("claude")).unwrap();
    fs::write(
        q.w.root().join(".sc-visibility"),
        "public **\nprivate mine/**\n",
    )
    .unwrap();
    fs::create_dir_all(q.w.root().join("mine")).unwrap();
    fs::write(q.w.root().join("mine/x"), "x").unwrap();
    q.commit("a", &agent("claude"), Some(&v)).unwrap();
    q.w.queue_add("a", "main", "", &agent("claude"), Some(&v), Some(&hv))
        .unwrap();
    q.w.switch("main", Some(&v), false, &person("x")).unwrap();
    let c = q.put("c", &[("f", "x")]);
    let mut l = q.lander();
    survives(&q, &mut l, c.id);
}

/// What a check printed on the merged files, in the reason.
#[test]
fn rt_q10_a_checks_output_does_not_reach_the_queue_through_the_reason() {
    let d = signals();
    let token = format!("ghp_{}", &"a1B2c3D4e5F6g7H8i9J0".repeat(2)[..36]);
    let file = d.path().join("token");
    fs::write(&file, &token).unwrap();
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests if test -e core/x && test -e other; then cat '{}'; exit 1; fi\nprotect core/\napprover bob {}\n",
        file.display(),
        gov::public_key_hex(&bob).unwrap()
    ));
    q.put("a", &[("core/x", "x")]);
    q.put("o", &[("other", "x")]);
    let mut l = q.lander();
    drain(&mut l);
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.w.push(&q.hub, "a", &person("bob"), None, None).unwrap();
    drain(&mut l);
    assert!(
        !queue_text(&q).contains("ghp_"),
        "the token is in the queue"
    );
}

/// The end of a long key: its first line, which names it, is cut off.
#[test]
fn rt_q11a_a_long_private_key_is_not_shared() {
    let d = signals();
    let body: String = (0..48)
        .map(|i| {
            format!(
                "{}\n",
                &format!(
                    "MIIJ{i:02}Qw7RtYuIoPaSdFgHjKlZxCvBnM1234567890abcdefGHIJKLMNOPqrstuvwxyz"
                )[..64]
            )
        })
        .collect();
    let pem = format!(
        "-----BEGIN {0}-----\n{body}-----END {0}-----\n",
        "RSA PRIVATE KEY"
    );
    assert!(!sc::scan::scan_text(&pem).is_empty());
    let file = d.path().join("k");
    fs::write(&file, &pem).unwrap();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests if test -e f; then cat '{}'; exit 1; fi\n",
        file.display()
    ));
    let e = q.put("a", &[("f", "x")]);
    drain(&mut q.lander());
    let out = q.entry(e.id).why.unwrap().output;
    assert!(
        out.is_none(),
        "{} characters of the key are in the queue",
        out.unwrap().len()
    );
}
#[test]
fn rt_q11b_a_token_with_an_invisible_character_is_not_shared() {
    let d = signals();
    let token = format!("ghp_{}", &"a1B2c3D4e5F6g7H8i9J0".repeat(2)[..36]);
    let file = d.path().join("k");
    fs::write(&file, token.replacen("ghp_a1", "ghp_a\u{200b}1", 1)).unwrap();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests if test -e f; then cat '{}'; exit 1; fi\n",
        file.display()
    ));
    q.put("a", &[("f", "x")]);
    drain(&mut q.lander());
    assert!(
        !queue_text(&q).contains(&token),
        "the whole token, cleaned, is in the queue"
    );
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

/// An approved change is tested as itself, with main's private held-out
/// tests put in: it holds no private file, so what is printed is shared.
#[test]
fn rt_q12_private_held_out_tests_do_not_leak_through_an_approved_change() {
    let vs = Vs::new();
    let (v, hv) = (vs.o("v"), vs.o("hv"));
    let bob = Key::generate().unwrap();
    let rules = format!(
        "branch main\ncheck tests if test -e core/x && test -e hidden/t; then cat hidden/t; exit 1; fi\nholdout hidden/**\nprotect core/\napprover bob {}\n",
        gov::public_key_hex(&bob).unwrap()
    );
    let mut q = Q::with("public **\nprivate hidden/**\n", &rules, Some((&v, &hv)));
    q.branch("a", &[("core/x", "x")], &agent("claude"));
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    // The held-out test comes to main (approved, tested by hand).
    q.w.switch("main", Some(&v), false, &person("x")).unwrap();
    q.w.switch("h", Some(&v), true, &person("x")).unwrap();
    fs::create_dir_all(q.w.root().join("hidden")).unwrap();
    fs::write(q.w.root().join("hidden/t"), "the duck is the boss\n").unwrap();
    q.commit("h", &person("x"), Some(&v)).unwrap();
    q.w.approve("h", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    let h =
        q.w.queue_add("h", "main", "", &person("x"), Some(&v), Some(&hv))
            .unwrap();
    let mut l = start(
        &q,
        &person("ops"),
        "bench",
        Some(vs.o("bv")),
        Some(vs.o("hv")),
    );
    drain(&mut l);
    assert_eq!(q.state(h.id), QueueState::Landed, "{:?}", q.entry(h.id));
    let _a =
        q.w.queue_add("a", "main", "", &agent("claude"), Some(&v), Some(&hv))
            .unwrap();
    drain(&mut l);
    assert!(
        !queue_text(&q).contains("duck"),
        "private contents in the queue"
    );
}

/// A lander an agent started, and a person's change to what agents may not.
#[test]
fn rt_q14_a_lander_started_by_an_agent_does_not_blame_a_persons_change() {
    if !boxed() {
        return; // An agent starts none without a sandbox.
    }
    let mut q = Q::new(&format!("{}agent-deny * art/**\n", rules()));
    q.branch("a", &[("art/x", "x")], &person("ann"));
    let e = q.add("a", &person("ann"));
    let mut l = start(&q, &agent("claude"), "bench", None, None);
    // Its merges would be an agent's: it says so and decides nothing.
    let r = l.step();
    assert!(matches!(r, Err(RepoError::Usage(_))), "{r:?}");
    assert_eq!(
        (q.state(e.id), q.entry(e.id).failed),
        (QueueState::Waiting, 0)
    );
}

/// A check whose left-behind process goes on printing. (Unix: it finds its own
/// output by `/proc`; the next test is for every system.)
#[cfg(unix)]
#[test]
fn rt_q16_a_left_behind_writer_does_not_hold_the_lander() {
    // Its file grows faster than anyone can read it, for 12 seconds. Sparse:
    // nearly nothing is written.
    let w = "i=0; while [ $i -lt 600 ]; do i=$((i+1)); truncate -s +100M /proc/self/fd/1; sleep 0.02; done";
    let mut q = Q::new("check tests if test -e f; then setsid sh w.sh & sleep 1; fi\n");
    q.put("a", &[("f", "x"), ("w.sh", w)]);
    let mut l = q.lander();
    let t0 = Instant::now();
    l.step().unwrap();
    assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
}

/// Main failed for a while for a reason outside it.
#[test]
fn rt_q17_main_that_failed_by_outside_cause_is_looked_at_again() {
    let d = signals();
    let down = d.path().join("down");
    fs::write(&down, "").unwrap();
    let mut q = Q::new(&format!(
        "branch main\ncheck net ! test -e '{}' && ! test -e bad\n",
        down.display()
    ));
    let e = q.put("a", &[("f", "x")]);
    q.put("b", &[("bad", "x")]);
    let opts = LanderOpts {
        recheck: Duration::ZERO,
        ..opts()
    };
    let mut l = q.lander_with(opts, None).unwrap();
    drain(&mut l);
    fs::remove_file(&down).unwrap();
    let why = drain(&mut l);
    assert_eq!(q.state(e.id), QueueState::Landed, "{why:?}");
}

/// An agent that replaces its commit while it is tested never counts.
#[test]
fn rt_q18_replacing_during_the_test_does_not_starve_the_line() {
    let mut q = Q::new(&format!(
        "branch main\ncheck slow if test -e bad; then {}; exit 1; fi\n",
        sleep(1)
    ));
    q.put("a", &[("bad", "0")]);
    let b = q.put("b", &[("f", "x")]);
    let mut l = q.lander();
    for n in 1..6 {
        let t = std::thread::spawn(move || {
            let r = l.step().unwrap();
            (r, l)
        });
        std::thread::sleep(Duration::from_millis(500));
        q.more("a", &[("bad", &n.to_string())], &agent("claude"));
        q.add("a", &agent("claude"));
        let (_r, back) = t.join().unwrap();
        l = back;
    }
    assert_eq!(
        q.state(b.id),
        QueueState::Landed,
        "five failing tests, and b never had its turn"
    );
}

/// The change to the rules that makes the approved one's result stale.
#[test]
fn rt_q19_an_approved_change_is_tested_again_when_the_checks_change() {
    let bob = Key::generate().unwrap();
    let key = gov::public_key_hex(&bob).unwrap();
    let r = |more: &str| {
        format!(
            "branch main\n{}\n{more}protect core/\napprover bob {key}\n",
            check()
        )
    };
    let mut q = Q::new(&r(""));
    let a = q.put("a", &[("core/x", "x")]);
    q.branch(
        "r",
        &[(".sc-governance", &r("check more true\n"))],
        &person("x"),
    );
    q.w.approve("r", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.w.push(&q.hub, "a", &person("bob"), None, None).unwrap();
    // a is tested, but locked at the push: it passes and stays in line.
    let mut l = q.lander();
    q.w.queue_pause("main", Some("x"), &person("x")).unwrap();
    q.w.queue_pause("main", None, &person("x")).unwrap();
    let _ = (&mut l, a);
    let e = q.add("r", &person("x"));
    q.w.queue_first(e.id, &person("x")).unwrap();
    drain(&mut l);
    assert_eq!(
        (q.state(e.id), q.state(1)),
        (QueueState::Landed, QueueState::Landed),
        "{:?}",
        q.entry(1).why
    );
}

impl Q {
    fn put_by(&mut self, name: &str, files: &[(&str, &str)], by: &By) -> QueueEntry {
        self.branch(name, files, by);
        self.add(name, by)
    }
}

/// A change that adds a check line is tested by the old rules. Afterwards
/// main fails its own new check, and the next one is blamed for that.
#[test]
fn rt_q1_a_new_check_main_fails_is_not_blamed_on_the_next_change() {
    let mut q = Q::new(&format!("{}\n", check()));
    q.put_by(
        "a",
        &[(
            ".sc-governance",
            &format!("{}\ncheck new test -e never-there\n", check()),
        )],
        &person("x"),
    );
    let b = q.put("b", &[("f", "x")]);
    drain(&mut q.lander());
    assert_ne!(
        q.state(b.id),
        QueueState::SentBack,
        "blamed: {:?}",
        q.entry(b.id).why
    );
}
/// Main landed with a new check nobody ran: is it said to "work"?
#[test]
fn rt_q1b_health_does_not_say_works_when_a_new_check_never_ran() {
    let mut q = Q::new(&format!("{}\n", check()));
    q.put_by(
        "a",
        &[(
            ".sc-governance",
            &format!("{}\ncheck new test -e never-there\n", check()),
        )],
        &person("x"),
    );
    drain(&mut q.lander());
    assert_ne!(q.w.queue_status("main").unwrap().health, "works");
}
/// The same as rt_q2 on a protected main, where bob approved the edit.
#[test]
fn rt_q2b_an_approved_edit_of_a_held_out_test_is_tested_as_it_lands() {
    let bob = Key::generate().unwrap();
    let c = format!(
        "branch main\ncheck tests ! test -e hidden/t || grep -q good hidden/t\nholdout hidden/**\napprover bob {}\n",
        gov::public_key_hex(&bob).unwrap()
    );
    let mut q = Q::new(&c);
    q.branch("a", &[("hidden/t", "broken\n")], &person("x"));
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.add("a", &person("x"));
    let b = q.put("b", &[("f", "x")]);
    let mut l = q.lander();
    drain(&mut l);
    assert!(
        !q.has("hidden/t"),
        "main fails its own check, said to be {}; b is {:?}",
        q.w.queue_status("main").unwrap().health,
        q.state(b.id)
    );
}
#[test]
fn rt_q5_an_approved_audit_finding_lands_with_a_new_lander() {
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "branch main\naudit todo if test -e \"$SC_AUDIT_DIR/todo\"; then exit 1; fi\napprover bob {}\n",
        gov::public_key_hex(&bob).unwrap()
    ));
    let e = q.put("a", &[("todo", "x\n")]);
    drain(&mut q.lander());
    for _n in 0..3 {
        std::thread::sleep(Duration::from_millis(1100));
        q.w.approve("a", "main", &bob, "bob", false, "meant", &person("bob"))
            .unwrap();
        q.w.push(&q.hub, "a", &person("bob"), None, None).unwrap();
        // The next lander starts a moment later (`--once` from a timer).
        std::thread::sleep(Duration::from_millis(1100));
        drain(&mut q.lander());
    }
    assert_eq!(q.state(e.id), QueueState::Landed);
}
/// ... and the same with one lander all along, as a control.
#[test]
fn rt_q5b_control_one_lander() {
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "branch main\naudit todo if test -e \"$SC_AUDIT_DIR/todo\"; then exit 1; fi\napprover bob {}\n",
        gov::public_key_hex(&bob).unwrap()
    ));
    let e = q.put("a", &[("todo", "x\n")]);
    let mut l = q.lander();
    drain(&mut l);
    std::thread::sleep(Duration::from_millis(1100));
    q.w.approve("a", "main", &bob, "bob", false, "meant", &person("bob"))
        .unwrap();
    q.w.push(&q.hub, "a", &person("bob"), None, None).unwrap();
    let w = drain(&mut l);
    assert_eq!(
        q.state(e.id),
        QueueState::Landed,
        "{w:?} {:?}",
        q.entry(e.id)
    );
}
#[test]
fn rt_q9b_rules_that_do_not_merge() {
    let base = format!("{}\n# 1\n# 2\n# 3\n# 4\n# 5\n# 6\n# 7\n", check());
    let mut q = Q::new(&base);
    q.put_by(
        "a",
        &[(".sc-governance", &format!("check more true\n{base}"))],
        &person("x"),
    );
    q.put_by(
        "b",
        &[(".sc-governance", &format!("{base}check more false\n"))],
        &person("x"),
    );
    let c = q.put("c", &[("f", "x")]);
    let mut l = q.lander();
    survives(&q, &mut l, c.id);
}
/// A client that skips its own check (T55) makes a branch named like the
/// commit another one waits with.
#[test]
fn rt_q9d_a_branch_named_like_the_commit() {
    let mut q = Q::new(&rules());
    let good = q.branch("g", &[("fine", "x")], &agent("claude"));
    q.w.push(&q.hub, "g", &agent("claude"), None, None).unwrap();
    let bad = q.branch("a", &[("other", "x")], &agent("claude"));
    q.add("a", &agent("claude"));
    let c = q.put("c", &[("f", "x")]);
    let r = q.w.root().join(".sc/refs.json");
    let s = fs::read_to_string(&r).unwrap();
    let t = s.replacen("\"g\"", &format!("\"{bad}\": \"{good}\", \"g\""), 1);
    assert_ne!(s, t);
    fs::write(&r, t).unwrap();
    let _ = q.w.push(&q.hub, &bad, &agent("claude"), None, None);
    let mut l = q.lander();
    survives(&q, &mut l, c.id);
}
#[test]
fn rt_q9e_a_check_that_leaves_a_folder_where_a_test_was() {
    let mut q = Q::new("check tests f=run; if test -e $f; then sh $f; fi\n");
    by_hand(&mut q, &[("tests/t", "1\n"), ("run", "exit 0\n")]);
    q.put(
        "a",
        &[
            ("run", "rm -rf tests; mkdir -p tests/t; exit 0\n"),
            ("tests/t", "2\n"),
        ],
    );
    let c = q.put("c", &[("f", "x")]);
    let mut l = q.lander();
    survives(&q, &mut l, c.id);
}
/// A file and a folder of one name.
#[test]
fn rt_q9f_a_file_and_a_folder_of_one_name() {
    let mut q = Q::new(&rules());
    q.put("a", &[("x", "a")]);
    q.put("b", &[("x/y", "b")]);
    // (the clone's own tree)
    let c = q.put("c", &[("f", "x")]);
    let mut l = q.lander();
    survives(&q, &mut l, c.id);
}
/// A file becomes `never`, then comes back with other contents: the bench
/// still has the old one lying there.
#[test]
fn rt_q9g_a_file_that_was_never_for_a_while() {
    let mut q = Q::new(&format!("{}\n", check()));
    let me = person("x");
    q.w.switch("a", None, true, &me).unwrap();
    fs::write(
        q.w.root().join(".sc-visibility"),
        "public **\nnever start\n",
    )
    .unwrap();
    q.commit("a", &me, None).unwrap();
    q.add("a", &me);
    let mut l = q.lander();
    drain(&mut l);
    assert_eq!(q.state(1), QueueState::Landed, "{:?}", q.entry(1));
    fs::write(q.w.root().join(".sc-visibility"), "public **\n").unwrap();
    fs::write(q.w.root().join("start"), "other\n").unwrap();
    let opts = CommitOpts {
        message: "back".into(),
        by: me.clone(),
        allow_exposure: true,
        ..Default::default()
    };
    q.w.switch("back", None, true, &me).unwrap();
    q.w.commit(&opts, None).unwrap();
    q.add("back", &me);
    let c = q.put("c", &[("f", "x")]);
    survives(&q, &mut l, c.id);
}
#[test]
fn rt_q13_a_private_name_from_an_earlier_commit_does_not_leak() {
    let vs = Vs::new();
    let (v, hv) = (vs.o("v"), vs.o("hv"));
    let mut q = Q::with(
        "public **\nprivate plans/**\n",
        &format!("{}\n", check()),
        Some((&v, &hv)),
    );
    q.w.switch("a", Some(&v), true, &person("x")).unwrap();
    let ag = agent("claude");
    fs::create_dir_all(q.w.root().join("plans")).unwrap();
    fs::write(q.w.root().join("plans/merger-with-acme.txt"), "x").unwrap();
    q.commit("add", &ag, Some(&v)).unwrap();
    fs::remove_file(q.w.root().join("plans/merger-with-acme.txt")).unwrap();
    fs::write(q.w.root().join("f"), "something else").unwrap();
    q.commit("take out", &ag, Some(&v)).unwrap();
    // The rule comes to main meanwhile.
    q.w.switch("main", Some(&v), false, &person("x")).unwrap();
    fs::write(
        q.w.root().join(".sc-governance"),
        format!("{}\nagent-deny * plans/**\n", check()),
    )
    .unwrap();
    q.commit("rule", &person("x"), Some(&v)).unwrap();
    q.w.push(&q.hub, "main", &person("x"), Some(&v), Some(&hv))
        .unwrap();
    let _e =
        q.w.queue_add("a", "main", "", &ag, Some(&v), Some(&hv))
            .unwrap();
    let mut l = start(
        &q,
        &person("ops"),
        "bench",
        Some(vs.o("bv")),
        Some(vs.o("hv")),
    );
    drain(&mut l);
    assert!(
        !queue_text(&q).contains("acme"),
        "the name of a private file is in the queue"
    );
}
/// Told to stop while only an audit runs.
#[test]
fn rt_q15_stop_during_an_audit_lands_nothing() {
    let mut q = Q::new("branch main\naudit slow sleep 5\n");
    q.put("a", &[("f", "x")]);
    let mut l = q.lander();
    let stop = l.stop_flag();
    let t = std::thread::spawn(move || {
        let r = l.step();
        (r, l)
    });
    std::thread::sleep(Duration::from_millis(1500));
    let t0 = Instant::now();
    stop();
    let (_r, _l) = t.join().unwrap();
    assert!(
        !q.has("f"),
        "landed {:?} after it was told to stop",
        t0.elapsed()
    );
}
/// Ctrl-C during the second test of an approved change.
#[test]
fn rt_q21_stopping_the_lander_blames_nobody() {
    let d = signals();
    let mark = d.path().join("mark");
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "branch main\ncheck slow if test -e core/x && test -e other; then : > '{}'; sleep 5; fi\nprotect core/\napprover bob {}\n",
        mark.display(),
        gov::public_key_hex(&bob).unwrap()
    ));
    let a = q.put("a", &[("core/x", "x")]);
    q.put("o", &[("other", "x")]);
    drain(&mut q.lander());
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.w.push(&q.hub, "a", &person("bob"), None, None).unwrap();
    for _n in 0..2 {
        let _ = fs::remove_file(&mark);
        let mut l = q.lander();
        let stop = l.stop_flag();
        let t = std::thread::spawn(move || {
            let r = l.step();
            (r, l)
        });
        wait_for_file(&mark);
        stop();
        let (_r, _l) = t.join().unwrap();
    }
    let e = q.entry(a.id);
    assert_eq!((e.state, e.failed), (QueueState::Waiting, 0), "{:?}", e.why);
}
/// A bench in a directory that was there already, with a vault. (Unix: about
/// file modes. A person's own folder on Windows is closed to others.)
#[cfg(unix)]
#[test]
fn rt_q22_a_bench_in_an_empty_directory_is_closed_to_others() {
    use std::os::unix::fs::PermissionsExt;
    let vs = Vs::new();
    let (v, hv) = (vs.o("v"), vs.o("hv"));
    let q = Q::with("public **\nprivate start\n", &rules(), Some((&v, &hv)));
    let b = q.d.path().join("bench");
    fs::create_dir(&b).unwrap();
    fs::set_permissions(&b, fs::Permissions::from_mode(0o755)).unwrap();
    let mut l = start(
        &q,
        &person("ops"),
        "bench",
        Some(vs.o("bv")),
        Some(vs.o("hv")),
    );
    drain(&mut l);
    let m = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let open = [b.clone(), b.join("tree"), b.join("tree/start")]
        .iter()
        .all(|p| m(p) & 0o004 != 0);
    assert!(
        !open,
        "anyone can read the private file {:o} {:o} {:o}",
        m(&b),
        m(&b.join("tree")),
        m(&b.join("tree/start"))
    );
}
/// `sc undo`-like: nothing shared with main at all.
#[test]
fn rt_q23_unrelated_history_does_not_end_the_lander() {
    let mut q = Q::new(&rules());
    let c = q.put("c", &[("f", "x")]);
    let o = q.d.path().join("o");
    fs::create_dir(&o).unwrap();
    let r = Repo::init(&o).unwrap();
    fs::write(o.join(".sc-visibility"), "public **\n").unwrap();
    fs::write(o.join("z"), "z").unwrap();
    r.commit(
        &CommitOpts {
            message: "z".into(),
            by: person("x"),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    drop(r);
    // Same repository id, own root.
    let cfg = |p: &Path| p.join(".sc/config.json");
    let mine: serde_json::Value = serde_json::from_slice(&fs::read(cfg(&o)).unwrap()).unwrap();
    let id = mine["id"].as_str().unwrap().to_string();
    let hub: serde_json::Value =
        serde_json::from_slice(&fs::read(q.hub.join(".sc/config.json")).unwrap()).unwrap();
    let t = fs::read_to_string(cfg(&o))
        .unwrap()
        .replace(&id, hub["id"].as_str().unwrap());
    fs::write(cfg(&o), t).unwrap();
    let r = Repo::open(&o).unwrap();
    r.create_branch("z", None, &person("x")).unwrap();
    r.set_remote(&q.hub).unwrap();
    r.queue_add("z", "main", "", &person("x"), None, None)
        .unwrap();
    let mut l = q.lander();
    survives(&q, &mut l, c.id);
}
/// `queue_first` and hostile files where the queue keeps its own.
#[test]
fn rt_q24_a_huge_wait_is_no_overflow() {
    let mut q = Q::new(&rules());
    q.put("a", &[("f", "x")]);
    let w = q.w.root().to_path_buf();
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(["queue", "wait", "1", "--minutes", "307445734561825861"])
        .current_dir(&w)
        .env("SC_HOME", q.d.path().join("h"))
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    let r = c.try_wait().unwrap();
    let _ = c.kill();
    assert!(r.is_none(), "it gave up at once: {r:?}");
}

/// The program itself, started again and again.
#[test]
fn rt_q9h_the_program_does_not_end_on_one_bad_entry() {
    let mut q = Q::new(&rules());
    q.put("a", &[("x", "a")]);
    q.put("b", &[("x/y", "b")]);
    let c = q.put("c", &[("f", "x")]);
    let (w, home) = (q.w.root().to_path_buf(), q.d.path().join("home"));
    for _ in 0..3 {
        std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
            .args(["queue", "run", "--once"])
            .args(run_args())
            .current_dir(&w)
            .env("SC_HOME", &home)
            .env_remove("SC_AGENT")
            .output()
            .unwrap();
    }
    assert_eq!(q.state(c.id), QueueState::Landed);
}
/// Held: relative paths.
#[test]
fn rt_h1_relative_paths_work() {
    let mut q = Q::new(&rules());
    let c = q.put("c", &[("f", "x")]);
    std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(["queue", "run", "--once", "--at", "hub", "--bench", "b"])
        .args(run_args())
        .current_dir(q.d.path())
        .env("SC_HOME", q.d.path().join("home"))
        .env_remove("SC_AGENT")
        .output()
        .unwrap();
    assert_eq!(q.state(c.id), QueueState::Landed);
}
/// Held: a bench inside the hub.
#[test]
fn rt_h2_a_bench_inside_the_shared_repository() {
    let mut q = Q::new(&rules());
    let c = q.put("c", &[("f", "x")]);
    let mut l = start(&q, &person("ops"), "hub/.sc/queue/bench", None, None);
    drain(&mut l);
    assert_eq!(q.state(c.id), QueueState::Landed);
}
/// Held: a bench that is a link, someone's own folder. (Unix: on Windows only
/// an administrator makes links.)
#[cfg(unix)]
#[test]
fn rt_h2_odd_benches() {
    let q = Q::new(&rules());
    let mine = q.d.path().join("mine");
    fs::create_dir(&mine).unwrap();
    fs::write(mine.join("tree"), "my own").unwrap();
    std::os::unix::fs::symlink(&mine, q.d.path().join("bench")).unwrap();
    assert!(q.lander_with(opts(), None).is_err());
    assert_eq!(fs::read_to_string(mine.join("tree")).unwrap(), "my own");
    fs::remove_file(q.d.path().join("bench")).unwrap();
    // The tree of a real bench swapped for a link to someone's folder.
    drop(q.lander());
    let tree = q.d.path().join("bench/tree");
    fs::remove_dir_all(&tree).unwrap();
    std::os::unix::fs::symlink(&mine, &tree).unwrap();
    drop(q.lander());
    assert_eq!(fs::read_to_string(mine.join("tree")).unwrap(), "my own");
}
/// Held: checks that wreck where they run, print binary, print a lot, or
/// ignore signals.
#[test]
fn rt_h3_rough_checks() {
    let mut q = Q::new("branch main\ncheck wreck rm -rf -- \"$PWD\"\ncheck two true\n");
    q.put("a", &[("f", "x")]);
    drain(&mut q.lander());
    let mut q = Q::new(
        "branch main\ncheck big if test -e f; then head -c 30000000 /dev/urandom; exit 1; fi\n",
    );
    q.put("a", &[("f", "x")]);
    drain(&mut q.lander());
    assert_eq!(q.state(1), QueueState::SentBack);
    let mut q = Q::new(
        "branch main\ncheck deaf if test -e f; then trap '' TERM INT HUP; while :; do sleep 1; done; fi\n",
    );
    q.put("a", &[("f", "x")]);
    let t0 = Instant::now();
    drain(
        &mut q
            .lander_with(
                LanderOpts {
                    check_limit: Duration::from_secs(1),
                    retries: 0,
                    ..opts()
                },
                None,
            )
            .unwrap(),
    );
    assert_eq!(q.state(1), QueueState::SentBack);
    assert!(t0.elapsed() < Duration::from_secs(15));
}
/// Held: hostile files in the queue's folder stop it with an error.
#[test]
fn rt_h4_hostile_files() {
    for (f, text) in [
        ("state.json", "[]"),
        ("state.json", "{"),
        ("log.jsonl", "{}\n"),
        ("log.jsonl", "\n\n\n"),
    ] {
        let mut q = Q::new(&rules());
        q.put("a", &[("f", "x")]);
        fs::write(q.hub.join(".sc/queue").join(f), text).unwrap();
        let r = q.lander_with(opts(), None).and_then(|mut l| l.step());
        assert!(r.is_err());
    }
    let mut q = Q::new(&rules());
    q.put("a", &[("f", "x")]);
    fs::write(q.hub.join(".sc/queue/live.json"), "nonsense").unwrap();
    assert!(q.w.queue_status("main").is_ok());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/hostname", q.hub.join(".sc/queue/lander.lock")).unwrap();
        assert!(q.lander_with(opts(), None).is_err());
    }
}
/// Held: the entry's branch is gone from the shared repository, or `onto` is.
#[test]
fn rt_h5_branches_that_go_away() {
    let mut q = Q::new(&rules());
    let e = q.put("a", &[("f", "x")]);
    let refs = q.hub.join(".sc/refs.json");
    let mut j: serde_json::Value = serde_json::from_slice(&fs::read(&refs).unwrap()).unwrap();
    j["branches"].as_object_mut().unwrap().remove("a");
    fs::write(&refs, j.to_string()).unwrap();
    let mut l = q.lander();
    drain(&mut l);
    assert_eq!(q.state(e.id), QueueState::Landed);
    j["branches"].as_object_mut().unwrap().remove("main");
    fs::write(&refs, j.to_string()).unwrap();
    let r = l.step();
    assert!(matches!(r, Err(RepoError::Usage(_))), "{r:?}");
}

// ---- from the review of #114 ----

/// A failure of `c` that says it was found `ahead` seconds from now, pushed
/// by someone else.
fn failure_from_elsewhere(q: &mut Q, c: &str, ahead: u64) {
    let evil = agent("codex");
    q.w.verify(c, "main", None, &evil, None).unwrap();
    let p = q.w.root().join(".sc/checks").join(format!("{c}.jsonl"));
    let mut r: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&p).unwrap().trim()).unwrap();
    r["time"] = (r["time"].as_u64().unwrap() + ahead).into();
    r["checks"][0]["ok"] = false.into();
    fs::write(&p, format!("{r}\n")).unwrap();
    q.w.create_branch("mine", Some(c), &evil).unwrap();
    q.w.push(&q.hub, "mine", &evil, None, None).unwrap();
}

/// Dated as far ahead as still counts, too.
#[test]
fn rv114_a_made_up_failure_a_little_ahead_on_a_plain_change() {
    for ahead in [0, 50, 60] {
        let mut q = Q::new(&rules());
        let c = q.branch("a", &[("f", "x")], &agent("ann-bot"));
        let e = q.add("a", &agent("ann-bot"));
        failure_from_elsewhere(&mut q, &c, ahead);
        drain(&mut q.lander());
        let e = q.entry(e.id);
        assert_eq!((e.state, e.failed), (QueueState::Landed, 0), "{:?}", e.why);
    }
}

#[test]
fn rv114_a_made_up_failure_a_little_ahead_on_an_approved_change() {
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "{}protect core/\napprover bob {}\n",
        rules(),
        gov::public_key_hex(&bob).unwrap()
    ));
    let c = q.branch("a", &[("core/x", "x")], &person("ann"));
    let by = person("bob");
    q.w.approve("a", "main", &bob, "bob", false, "read", &by)
        .unwrap();
    let e = q.add("a", &person("ann"));
    failure_from_elsewhere(&mut q, &c, 50);
    drain(&mut q.lander());
    let e = q.entry(e.id);
    assert_eq!(e.state, QueueState::Landed, "{:?}", e.why);
}

/// Who approves tried it first where the check cannot work.
#[test]
fn rv114_the_approvers_own_failed_try_does_not_send_it_back() {
    let bob = Key::generate().unwrap();
    let ann = person("ann");
    let d = signals();
    let t = d.path().join("tool").display().to_string();
    fs::write(&t, "").unwrap();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests test -e '{t}' && {{ ! test -e tests/expected.txt || cmp src/value.txt tests/expected.txt; }}\napprover bob {}\n",
        gov::public_key_hex(&bob).unwrap()
    ));
    let files = |v| [("src/value.txt", v), ("tests/expected.txt", v)];
    q.branch("base", &files("3\n"), &ann);
    q.add("base", &ann);
    let mut l = q.lander();
    drain(&mut l);
    q.w.switch("main", None, false, &ann).unwrap();
    q.w.pull(&q.hub, "main", false, &ann, None, None).unwrap();
    let c = q.branch("a", &files("4\n"), &ann);
    let e = q.add("a", &ann);
    drain(&mut l);
    assert!(q.entry(e.id).blocked.is_some());
    std::thread::sleep(Duration::from_millis(1100));
    let by = person("bob");
    fs::rename(&t, format!("{t}.away")).unwrap();
    q.w.verify(&c, "main", None, &by, None).unwrap();
    fs::rename(format!("{t}.away"), &t).unwrap();
    q.w.approve("a", "main", &bob, "bob", false, "read", &by)
        .unwrap();
    q.w.push(&q.hub, "a", &by, None, None).unwrap();
    drain(&mut l);
    let e = q.entry(e.id);
    assert_eq!(e.state, QueueState::Landed, "{:?}", e.why);
}

/// A branch with the name of a commit does not stand in for it.
#[test]
fn rv114_a_whole_commit_id_is_that_commit() {
    let mut q = Q::new(&rules());
    let me = agent("claude");
    let other = q.branch("g", &[("fine", "x")], &me);
    let meant = q.branch("a", &[("other", "x")], &me);
    let r = q.w.root().join(".sc/refs.json");
    let s = fs::read_to_string(&r).unwrap();
    let with = format!("\"{meant}\": \"{other}\", \"g\"");
    fs::write(&r, s.replacen("\"g\"", &with, 1)).unwrap();
    assert_eq!(q.w.branches().unwrap()[&meant], other);
    let v = q.w.verify(&meant, "main", None, &me, None).unwrap();
    assert_eq!(v.record.commit, meant);
}

/// Stopped between the two lines that put a person's newer commit in the
/// place of someone else's, the branch is still in line.
#[test]
fn rv114_a_crash_while_one_is_replaced_leaves_the_branch_in_line() {
    let mut q = Q::new(&rules());
    q.put("a", &[("f", "x")]);
    q.more("a", &[("f", "y")], &person("ann"));
    let new = q.add("a", &person("ann"));
    assert_eq!(q.w.queue_status("main").unwrap().waiting.len(), 1);
    let log = q.hub.join(".sc/queue/log.jsonl");
    let s = fs::read_to_string(&log).unwrap();
    let cut = s.trim_end().rfind('\n').unwrap() + 1;
    fs::write(&log, &s[..cut + 20]).unwrap();
    fs::remove_file(q.hub.join(".sc/queue/state.json")).unwrap();
    let line = q.w.queue_status("main").unwrap().waiting;
    assert!(line.iter().any(|e| e.commit == new.commit), "{line:?}");
    drain(&mut q.lander());
    assert_eq!(q.state(new.id), QueueState::Landed);
}

/// A check that never stops printing does not fill the disk.
#[test]
fn rv114_a_check_that_prints_for_ever_is_stopped() {
    let mut q = Q::new("check tests ! test -e loud || yes\n");
    let e = q.put("a", &[("loud", "x")]);
    let from = Instant::now();
    let opts = LanderOpts {
        retries: 0,
        ..opts()
    };
    drain(&mut q.lander_with(opts, None).unwrap());
    assert!(from.elapsed() < Duration::from_secs(60));
    let why = q.entry(e.id).why.unwrap();
    assert!(why.output.unwrap().contains("printed more than 64 MiB"));
}

/// A check that shuts its copy does not keep the next one from starting:
/// that would be taken for a fault of this computer, and stop the line.
/// (Root goes into any folder, so there this shows nothing.)
#[test]
#[cfg(unix)]
fn rv138_a_check_that_shuts_its_copy_does_not_stop_the_line() {
    let mut q = Q::new("check tests if test -e shut; then chmod 0 .; fi\ncheck second true\n");
    let a = q.put("a", &[("shut", "x")]);
    let b = q.put("b", &[("f", "x")]);
    // Nor does it fail the next one when a person tests the branch.
    let v = q.w.verify("a", "main", None, &person("x"), None).unwrap();
    assert!(v.record.passed(), "{:?}", v.output);
    assert_eq!(drain(&mut q.lander()), None);
    assert_eq!(q.state(a.id), QueueState::Landed);
    assert_eq!(q.state(b.id), QueueState::Landed);
}

/// A name whose upper and lower case changes lands, and what comes after it.
#[test]
fn i141_a_name_in_another_case_does_not_stop_the_line() {
    let mut q = Q::new(&rules());
    let one = q.put("one", &[("Read.me", "1"), ("Docs/a", "1")]);
    q.w.switch("two", None, true, &person("x")).unwrap();
    fs::remove_file(q.w.root().join("Read.me")).unwrap();
    fs::remove_dir_all(q.w.root().join("Docs")).unwrap();
    q.more(
        "two",
        &[("read.me", "2"), ("docs/a", "1")],
        &agent("claude"),
    );
    let two = q.add("two", &agent("claude"));
    let three = q.put("three", &[("f", "x")]);
    drain(&mut q.lander());
    for id in [one.id, two.id, three.id] {
        assert_eq!(q.state(id), QueueState::Landed, "{:?}", q.entry(id).why);
        assert_eq!(q.entry(id).tries, 1);
    }
    assert!(q.has("read.me") && q.has("docs/a") && !q.has("Read.me"));
    q.main_always_worked();
}

/// Nor does one that leaves something printing behind.
#[test]
fn rv114_what_a_check_left_printing_ends_with_it() {
    let notes = signals();
    let beat = notes.path().join("beat");
    let left = format!(
        "while echo x; do echo x > '{}'; sleep 0.1; done 2>&1",
        beat.display()
    );
    let mut q = Q::new("check tests if test -e left; then sh left & sleep 0.5; fi\n");
    let e = q.put("a", &[("left", &left)]);
    drain(&mut q.lander());
    assert_eq!(q.state(e.id), QueueState::Landed);
    assert!(beat.exists());
    std::thread::sleep(Duration::from_millis(1500));
    fs::remove_file(&beat).unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    assert!(!beat.exists(), "it still runs");
}

/// Nor does what it left running without a word, whether it passed, failed or
/// was stopped (T131).
#[test]
fn t131_what_a_check_left_running_ends_with_it() {
    // (The limit is for the last one alone: it is waited for.)
    let ends = [
        ("exit 0", 30, QueueState::Landed),
        ("exit 1", 30, QueueState::SentBack),
        ("sleep 60", 3, QueueState::SentBack),
    ];
    side_by_side(ends, |(end, limit, state)| {
        let notes = signals();
        let beat = notes.path().join("beat");
        let left = format!("while :; do echo x > '{}'; sleep 0.1; done", beat.display());
        let mut q = Q::new(&format!(
            "check tests if test -e left; then sh left </dev/null >/dev/null 2>&1 & sleep 1; {end}; fi\n"
        ));
        let e = q.put("a", &[("left", &left)]);
        let how = LanderOpts {
            check_limit: Duration::from_secs(limit),
            retries: 0,
            ..opts()
        };
        drain(&mut q.lander_with(how, None).unwrap());
        assert_eq!(q.state(e.id), state, "{end}");
        assert!(beat.exists(), "{end}: it never ran");
        std::thread::sleep(Duration::from_millis(500));
        fs::remove_file(&beat).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!beat.exists(), "{end}: it still runs");
    });
}

/// A lander that was killed leaves the copy it tested, with what is private
/// in it: the next one clears it.
#[test]
fn rv114_the_next_lander_clears_the_copies_of_one_that_was_killed() {
    let q = Q::new(&rules());
    drop(q.lander());
    let left = q.d.path().join("bench/copies/sc-verify-0123/plans");
    fs::create_dir_all(&left).unwrap();
    fs::write(left.join("a"), "private").unwrap();
    drop(q.lander());
    assert_eq!(
        fs::read_dir(q.d.path().join("bench/copies"))
            .unwrap()
            .count(),
        0
    );
}

/// `m` fails and writes into the lander's own copy: `f`, next, is not blamed.
#[test]
fn rt_q25_what_a_failed_check_left_behind_is_not_the_next_ones_fault() {
    let mut q = Q::new("check tests ! test -e ci.sh || sh ci.sh\n");
    let tree = q.d.path().join("bench/tree/start");
    let spoil = format!("echo x > '{}'; exit 1\n", tree.display());
    let m = q.put("m", &[("ci.sh", &spoil)]);
    let f = q.put("f", &[("f", "x")]);
    drain(&mut q.lander());
    assert_eq!(q.state(m.id), QueueState::SentBack);
    let f = q.entry(f.id);
    assert_eq!((f.state, f.failed), (QueueState::Landed, 0), "{:?}", f.why);
}

/// A check that was killed, as the system does when memory runs out: when
/// the branch by itself is killed too, it is the computer, and nobody is
/// blamed. When it is not, the change can be put in line again as it is.
#[test]
#[cfg(unix)] // Windows ends no program for its memory.
fn rv114_a_killed_check_is_not_a_failed_one() {
    let d = signals();
    let all = d.path().join("all");
    let mut q = Q::new(&format!(
        "check tests if test -e big || test -e '{}'; then kill -9 $$; fi\n",
        all.display()
    ));
    let big = q.put("big", &[("big", "x")]);
    let mut l = q.lander();
    drain(&mut l);
    let why = q.entry(big.id).why.unwrap();
    assert_eq!(why.kind, "check-killed", "{}", why.summary);
    let again = q.add("big", &agent("claude"));
    q.w.queue_remove(again.id, &agent("claude")).unwrap();
    // Now everything is.
    let e = q.put("a", &[("f", "x")]);
    fs::write(&all, "").unwrap();
    for _ in 0..3 {
        let err = l.step().err().unwrap();
        assert!(err.to_string().contains("by itself too"), "{err}");
    }
    drop(l);
    assert_eq!(
        (q.state(e.id), q.entry(e.id).failed),
        (QueueState::Waiting, 0)
    );
    let s = q.w.queue_status("main").unwrap();
    assert!(s.stopped.unwrap().contains("killed"));
    fs::remove_file(&all).unwrap();
    drain(&mut q.lander());
    assert_eq!(q.state(e.id), QueueState::Landed);
    assert_eq!(q.w.queue_status("main").unwrap().stopped, None);
}

/// A program the checks need is gone from this computer after `main` passed.
#[test]
fn rv114_a_missing_tool_is_nobodys_fault() {
    let d = signals();
    let tool = d.path().join("tool");
    fs::write(&tool, "exit 0\n").unwrap();
    let mut q = Q::new(&format!("check tests sh '{}'\n", tool.display()));
    let a = q.put("a", &[("f", "x")]);
    let mut l = q.lander();
    drain(&mut l);
    assert_eq!(q.state(a.id), QueueState::Landed);
    fs::remove_file(&tool).unwrap();
    let b = q.put("b", &[("g", "x")]);
    let c = q.put("c", &[("h", "x")]);
    drain(&mut l);
    assert_eq!(q.w.queue_status("main").unwrap().health, "broken");
    for e in [b.id, c.id] {
        assert_eq!(q.state(e), QueueState::Waiting);
    }
    drop(l);
    fs::write(&tool, "exit 0\n").unwrap();
    drain(&mut q.lander());
    for e in [b.id, c.id] {
        assert_eq!(q.state(e), QueueState::Landed);
    }
}

/// Nor is a shell that cannot be started, and `sc queue` says why nothing
/// lands. The shell is started by its full path, so an empty PATH does not
/// stop it; too full an environment does: Linux gives a program's words and
/// variables a quarter of the stack's size, here 512 KiB.
#[test]
#[cfg(target_os = "linux")]
fn rv114_a_check_that_cannot_start_is_nobodys_fault() {
    a_line_that_cannot_start_is_nobodys_fault("check");
}

/// #142: nor is an audit's.
#[test]
#[cfg(target_os = "linux")]
fn i142_an_audit_that_cannot_start_is_nobodys_fault() {
    a_line_that_cannot_start_is_nobodys_fault("audit");
}

#[cfg(target_os = "linux")]
fn a_line_that_cannot_start_is_nobodys_fault(kind: &str) {
    let long = "x".repeat(60_000);
    let mut q = Q::new(&format!("branch main\n{kind} t : {long}\n"));
    let e = q.put("a", &[("f", "x")]);
    let run = |full: bool| {
        let mut c = std::process::Command::new("sh");
        c.args(["-c", "ulimit -s 2048 && exec \"$0\" \"$@\""])
            .arg(env!("CARGO_BIN_EXE_sc"))
            .args(["queue", "run", "--once", "--retries", "0"])
            .args(run_args())
            .current_dir(q.w.root())
            .env_clear()
            .env("SC_HOME", q.d.path().join("home"))
            .env("PATH", std::env::var_os("PATH").unwrap());
        for n in 0..if full { 4 } else { 0 } {
            c.env(format!("FULL_{n}"), "x".repeat(120_000));
        }
        c.output().unwrap()
    };
    let o = run(true);
    let said = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(
        !o.status.success() && said.contains("could not be started"),
        "{said}"
    );
    assert_eq!(q.state(e.id), QueueState::Waiting);
    let s = q.w.queue_status("main").unwrap();
    assert!(s.stopped.unwrap().contains("could not be started"));
    assert!(run(false).status.success());
    assert_eq!(q.state(e.id), QueueState::Landed);
}

/// T220: what the queue keeps in the shared repository is written there, also
/// when its folder was swapped for a link that leads out.
#[test]
#[cfg(unix)]
fn t220_the_queues_folder_does_not_lead_out() {
    let mut q = Q::new(&rules());
    let e = q.put("a", &[("f", "x")]);
    let (own, out) = (q.hub.join(".sc/queue"), q.d.path().join("out"));
    fs::rename(&own, &out).unwrap();
    let all = || {
        let files = fs::read_dir(&out).unwrap().flatten();
        let mut v: Vec<_> = files
            .map(|f| (f.file_name(), fs::read(f.path()).unwrap()))
            .collect();
        v.sort();
        v
    };
    let before = all();
    std::os::unix::fs::symlink(&out, &own).unwrap();
    assert!(q.w.queue_remove(e.id, &person("ann")).is_err());
    let home = q.d.path().join("home");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(["queue", "run", "--once"])
        .current_dir(q.w.root())
        .env("SC_HOME", home)
        .env_remove("SC_AGENT")
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(before == all(), "it wrote outside");
}

/// Why a change could not be merged is said, where nothing is private.
#[test]
fn rv114_the_reason_is_said_when_nothing_is_private() {
    let mut q = Q::new(&rules());
    q.put("a", &[("x", "a")]);
    let b = q.put("b", &[("x/y", "b")]);
    drain(&mut q.lander());
    let why = q.entry(b.id).why.unwrap().summary;
    assert!(!why.contains("names a private file"), "{why}");
}
