//! The second round, on the version that round one's fixes gave. Part of
//! `redteam_queue.rs`.

use super::queue_common::*;
use sc::crypto::Key;
use sc::gov;
use sc::repo::{By, Lander, LanderOpts, QueueState, RepoError, Step};
use sc::vault::Vault;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

fn try_start(q: &Q, by: &By, v: Option<Vault>, hv: Option<Vault>) -> Result<Lander, RepoError> {
    let bench = q.d.path().join("bench");
    Lander::start(&q.hub, &bench, LanderOpts::default(), by, None, v, hv)
}
fn start(q: &Q, by: &By, v: Option<Vault>, hv: Option<Vault>) -> Lander {
    try_start(q, by, v, hv).unwrap()
}

fn queue_text(q: &Q) -> String {
    ["log.jsonl", "state.json"]
        .iter()
        .map(|f| fs::read_to_string(q.hub.join(".sc/queue").join(f)).unwrap())
        .collect()
}

struct Vs {
    d: tempfile::TempDir,
    key: Key,
}
impl Vs {
    fn new() -> Vs {
        let s = Vs {
            d: tempfile::tempdir().unwrap(),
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

/// Steps until idle; errors are what `sc queue run` would end with, and it
/// is started again. Gives the last error.
fn restarts(mk: &dyn Fn() -> Result<Lander, RepoError>) -> Option<String> {
    let mut last = None;
    for _ in 0..4 {
        let mut l = match mk() {
            Ok(l) => l,
            Err(e) => {
                last = Some(format!("cannot even start: {e}"));
                continue;
            }
        };
        loop {
            match l.step() {
                Ok(Step::Idle { .. }) => return last,
                Ok(_) => {}
                Err(e) => {
                    last = Some(e.to_string());
                    break;
                }
            }
        }
    }
    last
}

/// A branch whose private files never reached the shared vault (pushed from
/// a shell without SC_VAULT_DIR): everyone else's change should still land.
#[test]
fn rq2_a_branch_with_missing_private_files_does_not_stop_the_line() {
    let vs = Vs::new();
    let (v, hv) = (vs.o("v"), vs.o("hv"));
    let mut q = Q::with("public **\nprivate plans/**\n", &rules(), Some((&v, &hv)));
    q.w.switch("a", Some(&v), true, &agent("claude")).unwrap();
    fs::create_dir_all(q.w.root().join("plans")).unwrap();
    fs::write(q.w.root().join("plans/x"), "x").unwrap();
    q.commit("a", &agent("claude"), Some(&v)).unwrap();
    // No shared vault given: the push says "skipped" and goes through.
    q.w.queue_add("a", "main", "", &agent("claude"), None, None)
        .unwrap();
    q.w.switch("main", Some(&v), false, &person("x")).unwrap();
    let c = q.put("c", &[("f", "x")]);
    let ops = person("ops");
    let e = restarts(&|| try_start(&q, &ops, Some(vs.o("bv")), Some(vs.o("hv"))));
    assert_eq!(q.state(c.id), QueueState::Landed, "the lander ends: {e:?}");
}

/// The same when that branch is not even in line, and something else needs
/// a new bench.
#[test]
fn rq2_a_branch_not_in_line_does_not_stop_the_line() {
    let vs = Vs::new();
    let (v, hv) = (vs.o("v"), vs.o("hv"));
    let mut q = Q::with("public **\nprivate plans/**\n", &rules(), Some((&v, &hv)));
    let ops = person("ops");
    drop(start(&q, &ops, Some(vs.o("bv")), Some(vs.o("hv"))));
    q.w.switch("a", Some(&v), true, &agent("claude")).unwrap();
    fs::create_dir_all(q.w.root().join("plans")).unwrap();
    fs::write(q.w.root().join("plans/x"), "x").unwrap();
    q.commit("a", &agent("claude"), Some(&v)).unwrap();
    q.w.push(&q.hub, "a", &agent("claude"), None, None).unwrap();
    q.w.switch("main", Some(&v), false, &person("x")).unwrap();
    q.put("r1", &[("docs/readme.md", "a")]);
    q.put("r2", &[("docs/README.md", "b")]);
    let c = q.put("c", &[("f", "x")]);
    let e = restarts(&|| try_start(&q, &ops, Some(vs.o("bv")), Some(vs.o("hv"))));
    assert_eq!(q.state(c.id), QueueState::Landed, "the lander ends: {e:?}");
}

/// One damaged object that only the entry's branch has.
#[test]
fn rq2_a_damaged_file_of_one_branch_does_not_stop_the_line() {
    let mut q = Q::new(&rules());
    q.put("a", &[("only-in-a", "some contents")]);
    let c = q.put("c", &[("f", "x")]);
    // Find a's blob in the hub: the object the hub has and that holds it.
    let objs = q.hub.join(".sc/objects");
    let before: Vec<_> = walk(&objs);
    let mut hit = 0;
    for p in before {
        let raw = fs::read(&p).unwrap();
        if raw.windows(13).any(|w| w == b"some contents") {
            fs::remove_file(&p).unwrap();
            hit += 1;
        }
    }
    assert_eq!(hit, 1);
    let ops = person("ops");
    let e = restarts(&|| try_start(&q, &ops, None, None));
    assert_eq!(q.state(c.id), QueueState::Landed, "the lander ends: {e:?}");
}
fn walk(p: &Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    for e in fs::read_dir(p).unwrap() {
        let e = e.unwrap().path();
        if e.is_dir() {
            out.extend(walk(&e));
        } else {
            out.push(e);
        }
    }
    out
}

/// A protected change with many files waits for its approval: written down
/// once, not at every look.
#[test]
fn rq2_a_waiting_entry_does_not_grow_the_log_at_every_look() {
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "{}protect core/\napprover bob {}\n",
        rules(),
        gov::public_key_hex(&bob).unwrap()
    ));
    let names: Vec<String> = (0..60)
        .map(|i| format!("core/levels/world-{i:03}/layout-of-the-map.txt"))
        .collect();
    let files: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "x")).collect();
    q.put("a", &files);
    let mut l = q.lander();
    let size = || {
        fs::metadata(q.hub.join(".sc/queue/log.jsonl"))
            .unwrap()
            .len()
    };
    drain(&mut l);
    let (a, n) = (size(), q.w.queue_events().unwrap().len());
    for _ in 0..20 {
        assert!(matches!(l.step().unwrap(), Step::Idle { .. }));
    }
    let (b, m) = (size(), q.w.queue_events().unwrap().len());
    assert_eq!(
        (n, a),
        (m, b),
        "20 idle looks wrote {} lines, {} bytes",
        m - n,
        b - a
    );
}

/// The very same commit, taken out after its first failure and added again:
/// "the same commit is not tried again", and it does not land by luck.
#[test]
fn rq2_taking_out_and_adding_again_gives_no_new_tries() {
    let d = tempfile::tempdir().unwrap();
    let count = d.path().join("n");
    fs::write(&count, "").unwrap();
    // The change fails 5 times of 6; main by itself always passes.
    let mut q = Q::new(&format!(
        "branch main\ncheck tests if test -e shaky; then echo >> '{0}'; test $(wc -l < '{0}') -ge 6; fi\n",
        count.display()
    ));
    let me = agent("claude");
    q.branch("a", &[("shaky", "x")], &me);
    let mut l = q.lander();
    for _ in 0..8 {
        let Ok(e) = q.w.queue_add("a", "main", "", &me, None, None) else {
            break;
        };
        l.step().unwrap();
        if q.state(e.id) != QueueState::Waiting {
            break;
        }
        q.w.queue_remove(e.id, &me).unwrap();
    }
    let runs = fs::read_to_string(&count).unwrap().lines().count();
    assert!(
        !q.has("shaky"),
        "the same commit was tested {runs} times until it passed"
    );
}

/// New commits put in place before the second failure never count as sent
/// back: an agent keeps the machine busy without a person.
#[test]
fn rq2_replacing_after_each_failure_counts() {
    let mut q = Q::new(&rules());
    let me = agent("claude");
    q.branch("a", &[("bad", "0")], &me);
    let mut l = q.lander();
    let mut tests = 0;
    for i in 1..12 {
        if q.w.queue_add("a", "main", "", &me, None, None).is_err() {
            break;
        }
        l.step().unwrap();
        tests += 1;
        q.more("a", &[("bad", &i.to_string())], &me);
    }
    assert!(
        tests < 11,
        "{tests} failing commits in a row and no person asked"
    );
}

/// "An agent takes out only its own": by adding a commit to someone's
/// branch and putting that in line.
#[test]
fn rq2_an_agent_does_not_take_a_persons_entry_out_by_adding() {
    let mut q = Q::new(&rules());
    q.branch("a", &[("f", "x")], &person("ann"));
    let e = q.add("a", &person("ann"));
    q.w.queue_first(e.id, &person("ann")).unwrap();
    let codex = agent("codex");
    q.more("a", &[("bad", "x")], &codex);
    let r = q.w.queue_add("a", "main", "", &codex, None, None);
    assert_eq!(q.state(e.id), QueueState::Waiting, "{r:?}");
}

/// A private name as macOS writes it (NFD), in an error that quotes names.
#[test]
fn rq2_a_private_name_with_a_combining_mark_does_not_leak() {
    let vs = Vs::new();
    let (v, hv) = (vs.o("v"), vs.o("hv"));
    // (Beside a public file, so the folder's name is no secret.)
    let policy = "public **\nprivate plans/secret*\n";
    let mut q = Q::with(policy, &rules(), Some((&v, &hv)));
    for (b, n) in [
        ("a", "plans/secret-Boss-Mu\u{308}ller.txt"),
        ("b", "plans/secret-boss-mu\u{308}ller.txt"),
    ] {
        q.w.switch("main", Some(&v), false, &person("x")).unwrap();
        q.w.switch(b, Some(&v), true, &person("x")).unwrap();
        fs::create_dir_all(q.w.root().join("plans")).unwrap();
        fs::write(q.w.root().join(n), b).unwrap();
        fs::write(q.w.root().join("plans/readme"), "x").unwrap();
        q.commit(b, &person("x"), Some(&v)).unwrap();
        q.w.queue_add(b, "main", "", &person("x"), Some(&v), Some(&hv))
            .unwrap();
    }
    let mut l = start(&q, &person("ops"), Some(vs.o("bv")), Some(vs.o("hv")));
    drain(&mut l);
    let e = q.entry(2);
    assert!(
        !queue_text(&q).to_lowercase().contains("boss-mu"),
        "{:?} {:?}",
        e.state,
        e.why
    );
}

/// A token printed in colour, as `grep --color` and most test runners do.
#[test]
fn rq2_a_coloured_token_is_not_shared() {
    let d = tempfile::tempdir().unwrap();
    let token = format!("ghp_{}", &"a1B2c3D4e5F6g7H8i9J0".repeat(2)[..36]);
    let file = d.path().join("k");
    for (n, text) in [
        ("sgr", format!("token \u{1b}[31m{token}\u{1b}[0m\n")),
        (
            "grep",
            format!("k:\u{1b}[01;31m\u{1b}[K{token}\u{1b}[m\u{1b}[K\n"),
        ),
    ] {
        assert!(!sc::scan::scan_text(&token).is_empty());
        fs::write(&file, &text).unwrap();
        let mut q = Q::new(&format!(
            "branch main\ncheck tests if test -e f; then cat '{}'; exit 1; fi\n",
            file.display()
        ));
        q.put("a", &[("f", "x")]);
        drain(&mut q.lander());
        assert_eq!(q.state(1), QueueState::SentBack);
        assert!(
            !queue_text(&q).contains(&token),
            "{n}: the token is in the queue"
        );
    }
}

fn record_path(r: &Path, c: &str) -> std::path::PathBuf {
    r.join(".sc/checks").join(format!("{c}.jsonl"))
}

/// A person approved a protected change; its author wrote a result for it
/// by hand that says the audit found nothing. The lander should run it.
#[test]
fn rq2_a_made_up_result_does_not_stand_in_for_the_audit() {
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "branch main\n{}\naudit todo if test -e \"$SC_AUDIT_DIR/todo\"; then exit 1; fi\nprotect core/\napprover bob {}\n",
        check(),
        gov::public_key_hex(&bob).unwrap()
    ));
    // A harmless commit gives a result that passes: it is made to fit.
    let me = agent("claude");
    let ok = q.branch("ok", &[("f", "x")], &me);
    q.w.verify(&ok, "main", None, &me, None).unwrap();
    let c = q.branch("a", &[("core/x", "x"), ("todo", "x")], &me);
    let good = fs::read_to_string(record_path(q.w.root(), &ok)).unwrap();
    fs::write(record_path(q.w.root(), &c), good.replace(&ok, &c)).unwrap();
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    let e = q.add("a", &me);
    // (An approval of the same second as what the audit found counts.)
    std::thread::sleep(Duration::from_millis(1100));
    drain(&mut q.lander());
    let e = q.entry(e.id);
    assert!(
        !q.has("todo"),
        "landed, tested={}; the audit never ran",
        e.tested
    );
}

/// Someone else pushes a made-up failure for a good change, dated far ahead.
#[test]
fn rq2_a_made_up_failure_does_not_send_a_good_change_back() {
    let mut q = Q::new(&rules());
    let ann = person("ann");
    let c = q.branch("a", &[("f", "x")], &ann);
    q.add("a", &ann);
    // Another clone: a branch at the same commit, with a result.
    let me = agent("codex");
    q.w.verify(&c, "main", None, &me, None).unwrap();
    let p = record_path(q.w.root(), &c);
    let mut r: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&p).unwrap().trim()).unwrap();
    r["time"] = 9_999_999_999u64.into();
    r["checks"][0]["ok"] = false.into();
    fs::write(&p, format!("{r}\n")).unwrap();
    q.w.create_branch("mine", Some(&c), &me).unwrap();
    q.w.push(&q.hub, "mine", &me, None, None).unwrap();
    drain(&mut q.lander());
    let e = q.entry(1);
    assert_eq!(e.state, QueueState::Landed, "{:?}", e.why);
}

/// `main` with an audit but without a `branch main` line.
#[test]
fn rq2_a_failing_audit_binds_an_unprotected_main() {
    let mut q = Q::new("audit todo if test -e \"$SC_AUDIT_DIR/todo\"; then exit 1; fi\n");
    q.put("a", &[("todo", "x")]);
    drain(&mut q.lander());
    assert!(
        !q.has("todo"),
        "landed; main is said to be: {}",
        q.w.queue_status("main").unwrap().health
    );
}

/// The queue for `release`; `main` gets a new check while a change is tested.
#[test]
fn rq2_new_rules_on_main_during_a_test_blame_nobody() {
    let d = tempfile::tempdir().unwrap();
    let (mark, go) = (d.path().join("mark"), d.path().join("go"));
    let r = |more: &str| {
        format!(
            "branch release\ncheck slow if test -e f; then : > '{}'; while ! test -e '{}'; do sleep 0.05; done; fi\n{more}",
            mark.display(),
            go.display()
        )
    };
    let mut q = Q::new("check slow true\n");
    q.w.switch("release", None, true, &person("x")).unwrap();
    q.w.push(&q.hub, "release", &person("x"), None, None)
        .unwrap();
    q.w.switch("main", None, false, &person("x")).unwrap();
    q.more("main", &[(".sc-governance", &r(""))], &person("x"));
    q.w.push(&q.hub, "main", &person("x"), None, None).unwrap();
    q.w.switch("release", None, false, &person("x")).unwrap();
    q.w.switch("a", None, true, &person("x")).unwrap();
    q.more("a", &[("f", "x")], &person("x"));
    let e =
        q.w.queue_add("a", "release", "", &person("x"), None, None)
            .unwrap();
    let opts = LanderOpts {
        onto: "release".into(),
        ..Default::default()
    };
    let mut l = q.lander_with(opts, None).unwrap();
    let t = std::thread::spawn(move || (l.step(), l));
    let t0 = Instant::now();
    while !mark.exists() {
        assert!(t0.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(5));
    }
    q.w.switch("main", None, false, &person("x")).unwrap();
    q.more(
        "main",
        &[(".sc-governance", &r("check more true\n"))],
        &person("x"),
    );
    q.w.push(&q.hub, "main", &person("x"), None, None).unwrap();
    fs::write(&go, "").unwrap();
    let (_s, mut l) = t.join().unwrap();
    drain(&mut l);
    let e = q.entry(e.id);
    assert_eq!(e.state, QueueState::Landed, "{:?}", e.why);
}

/// The same with `release` not protected: does anything land that `main`'s
/// new check fails?
#[test]
fn rq2_new_rules_on_main_during_a_test_are_run_before_it_lands() {
    let d = tempfile::tempdir().unwrap();
    let (mark, go) = (d.path().join("mark"), d.path().join("go"));
    let r = |more: &str| {
        format!(
            "check slow if test -e f; then : > '{}'; while ! test -e '{}'; do sleep 0.05; done; fi\n{more}",
            mark.display(),
            go.display()
        )
    };
    let mut q = Q::new(&r(""));
    q.w.switch("release", None, true, &person("x")).unwrap();
    q.w.push(&q.hub, "release", &person("x"), None, None)
        .unwrap();
    q.w.switch("a", None, true, &person("x")).unwrap();
    q.more("a", &[("f", "x")], &person("x"));
    let e =
        q.w.queue_add("a", "release", "", &person("x"), None, None)
            .unwrap();
    let opts = LanderOpts {
        onto: "release".into(),
        ..Default::default()
    };
    let mut l = q.lander_with(opts, None).unwrap();
    let t = std::thread::spawn(move || (l.step(), l));
    let t0 = Instant::now();
    while !mark.exists() {
        assert!(t0.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(5));
    }
    q.w.switch("main", None, false, &person("x")).unwrap();
    q.more(
        "main",
        &[(".sc-governance", &r("check no-f ! test -e f\n"))],
        &person("x"),
    );
    q.w.push(&q.hub, "main", &person("x"), None, None).unwrap();
    fs::write(&go, "").unwrap();
    let (s, _l) = t.join().unwrap();
    assert_ne!(q.entry(e.id).state, QueueState::Landed, "{s:?}");
}

/// A lander an agent started, and two people's changes to the rules.
#[test]
fn rq2_an_agents_lander_does_not_blame_a_persons_change_to_the_rules() {
    let base = format!("{}\n# 1\n# 2\n# 3\n# 4\n# 5\n# 6\n# 7\n", check());
    let mut q = Q::new(&base);
    q.branch(
        "a",
        &[(".sc-governance", &format!("# top\n{base}"))],
        &person("x"),
    );
    q.add("a", &person("x"));
    q.branch(
        "b",
        &[(".sc-governance", &format!("{base}# end\n"))],
        &person("x"),
    );
    q.add("b", &person("x"));
    let mut l = start(&q, &agent("claude"), None, None);
    let r = (0..12)
        .map(|_| l.step())
        .find(|r| !matches!(r, Ok(Step::Again { .. } | Step::Landed { .. })));
    let e = q.entry(2);
    assert_ne!(e.state, QueueState::SentBack, "{r:?} {:?}", e.why);
}

/// An audit finding a person approved once, while others landed.
#[test]
fn rq2_an_audit_finding_is_approved_once() {
    let bob = Key::generate().unwrap();
    // (Of what the change does, not of all files: that would refuse everything
    // after it too.)
    let mut q = Q::new(&format!(
        "branch main\naudit todo if grep -q todo \"$SC_AUDIT_CHANGED\"; then exit 1; fi\napprover bob {}\n",
        gov::public_key_hex(&bob).unwrap()
    ));
    q.put("o", &[("other", "x")]);
    let e = q.put("a", &[("todo", "x\n")]);
    let mut l = q.lander();
    drain(&mut l);
    assert_eq!(q.entry(e.id).blocked.unwrap().kind, "needs-approval");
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

/// The shared repository is busy (someone holds its lock) for longer than
/// the wait: that is no fault of the change.
#[test]
fn rq2_a_busy_shared_repository_blames_nobody() {
    let d = tempfile::tempdir().unwrap();
    let (mark, go) = (d.path().join("mark"), d.path().join("go"));
    let mut q = Q::new(&format!(
        "branch main\ncheck slow if test -e f; then : > '{}'; while ! test -e '{}'; do sleep 0.05; done; fi\n",
        mark.display(),
        go.display()
    ));
    let e = q.put("a", &[("f", "x")]);
    let home = d.path().join("home");
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(["queue", "run", "--once", "--retries", "0"])
        .current_dir(q.w.root())
        .env("SC_HOME", &home)
        .env("SC_LOCK_WAIT", "1")
        .env_remove("SC_AGENT")
        .spawn()
        .unwrap();
    let t0 = Instant::now();
    while !mark.exists() {
        assert!(t0.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(5));
    }
    let f = fs::OpenOptions::new()
        .write(true)
        .open(q.hub.join(".sc/lock"))
        .unwrap();
    f.lock().unwrap();
    fs::write(&go, "").unwrap();
    std::thread::sleep(Duration::from_millis(1300));
    drop(f);
    let r = c.wait().unwrap();
    let e = q.entry(e.id);
    assert_ne!(e.state, QueueState::SentBack, "{r:?} {:?}", e.why);
}

/// An approved change that conflicts with what landed since.
#[test]
fn rq2_an_approved_changes_conflict_names_its_files() {
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "{}protect core/\napprover bob {}\n",
        rules(),
        gov::public_key_hex(&bob).unwrap()
    ));
    q.put("o", &[("start", "one\n")]);
    let e = q.put("a", &[("core/x", "x"), ("start", "two\n")]);
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.w.push(&q.hub, "a", &person("bob"), None, None).unwrap();
    drain(&mut q.lander());
    let e = q.entry(e.id);
    let w = e.why.unwrap();
    assert_eq!((w.kind.as_str(), w.files.len()), ("conflict", 1), "{w:?}");
}

/// Two hundred things added and taken out make the queue forget.
#[test]
fn rq2_the_queue_does_not_forget_what_was_sent_back() {
    let mut q = Q::new(&rules());
    let me = agent("claude");
    let a = q.put("a", &[("bad", "x")]);
    drain(&mut q.lander());
    assert_eq!(q.state(a.id), QueueState::SentBack);
    assert!(q.w.queue_add("a", "main", "", &me, None, None).is_err());
    q.branch("junk", &[("f", "x")], &me);
    for _ in 0..201 {
        let e = q.add("junk", &me);
        q.w.queue_remove(e.id, &me).unwrap();
    }
    assert!(q.w.queue_add("a", "main", "", &me, None, None).is_err());
    assert!(q.w.queue_entry(a.id).is_ok());
}

/// What a check leaves running in a session of its own.
#[test]
#[cfg(unix)]
#[ignore = "open: needs the sandbox of T131"]
fn rq2_stopping_ends_what_the_check_started() {
    let d = tempfile::tempdir().unwrap();
    let (mark, late) = (d.path().join("mark"), d.path().join("late"));
    let mut q = Q::new(&format!(
        "check tests if test -e f; then setsid sh -c 'sleep 2; echo > {1}' & : > '{0}'; sleep 5; fi\n",
        mark.display(),
        late.display()
    ));
    q.put("a", &[("f", "x")]);
    let mut l = q.lander();
    let stop = l.stop_flag();
    let t = std::thread::spawn(move || drop(l.step()));
    while !mark.exists() {
        std::thread::sleep(Duration::from_millis(5));
    }
    stop();
    t.join().unwrap();
    std::thread::sleep(Duration::from_millis(3000));
    assert!(!late.exists());
}

/// An approved change lands after others did, also where the rules have an
/// audit (which finds nothing here).
#[test]
fn rq2_an_approved_change_lands_after_another_where_there_is_an_audit() {
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "{}audit fine true\nprotect core/\napprover bob {}\n",
        rules(),
        gov::public_key_hex(&bob).unwrap()
    ));
    q.put("o", &[("other", "x")]);
    let e = q.put("a", &[("core/x", "x")]);
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.w.push(&q.hub, "a", &person("bob"), None, None).unwrap();
    drain(&mut q.lander());
    let e = q.entry(e.id);
    assert_eq!(e.state, QueueState::Landed, "{:?}", e.why);
}

/// ... and where the rules list a runner, whose key the lander has.
#[test]
fn rq2_an_approved_change_lands_after_another_where_results_are_signed() {
    let (bob, ci) = (Key::generate().unwrap(), Key::generate().unwrap());
    let mut q = Q::new(&format!(
        "{}runner ci {}\nprotect core/\napprover bob {}\n",
        rules(),
        gov::public_key_hex(&ci).unwrap(),
        gov::public_key_hex(&bob).unwrap()
    ));
    q.put("o", &[("other", "x")]);
    let e = q.put("a", &[("core/x", "x")]);
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.w.push(&q.hub, "a", &person("bob"), None, None).unwrap();
    let mut l = q
        .lander_with(LanderOpts::default(), Some(("ci".into(), ci)))
        .unwrap();
    drain(&mut l);
    let e = q.entry(e.id);
    assert_eq!(e.state, QueueState::Landed, "{:?}", e.why);
}

/// A change to the rules that adds an audit `main` then fails: "tested by
/// the new ones too before the push".
#[test]
fn rq2_a_new_audit_line_is_run_before_it_lands() {
    let mut q = Q::new(&format!("{}\n", check()));
    q.branch(
        "a",
        &[
            ("todo", "x"),
            (
                ".sc-governance",
                &format!(
                    "branch main\n{}\naudit todo if test -e \"$SC_AUDIT_DIR/todo\"; then exit 1; fi\n",
                    check()
                ),
            ),
        ],
        &person("x"),
    );
    q.add("a", &person("x"));
    drain(&mut q.lander());
    assert!(
        !q.has("todo"),
        "main is said to be: {}",
        q.w.queue_status("main").unwrap().health
    );
}

/// Tests edited to fit, where `main` has a check but no `branch main` line.
#[test]
fn rq2_edited_tests_do_not_land_on_an_unprotected_main() {
    let mut q = Q::new(
        "check tests ! test -e tests/expected.txt || cmp src/value.txt tests/expected.txt\n",
    );
    q.put(
        "base",
        &[("src/value.txt", "3\n"), ("tests/expected.txt", "3\n")],
    );
    let mut l = q.lander();
    drain(&mut l);
    q.w.pull(&q.hub, "main", false, &person("x"), None, None)
        .unwrap();
    q.put(
        "cheat",
        &[("src/value.txt", "4\n"), ("tests/expected.txt", "4\n")],
    );
    drain(&mut l);
    let now = q.hub().read_file(&q.tip(), "src/value.txt", None).unwrap();
    assert_eq!(now, b"3\n");
}

/// One change to the rules ends the lander for everyone behind it.
#[test]
fn rq2_a_change_that_takes_the_checks_out_does_not_end_the_lander() {
    let mut q = Q::new(&format!("{}\n", check()));
    q.branch("a", &[(".sc-governance", "# none\n")], &person("x"));
    q.add("a", &person("x"));
    let c = q.put("c", &[("f", "x")]);
    let ops = person("ops");
    let e = restarts(&|| try_start(&q, &ops, None, None));
    assert_eq!(q.state(c.id), QueueState::Landed, "the lander ends: {e:?}");
}

/// An agent fills the line; a person still gets in.
#[test]
fn rq2_one_agent_does_not_fill_the_line() {
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "{}protect core/\napprover bob {}\n",
        rules(),
        gov::public_key_hex(&bob).unwrap()
    ));
    let me = agent("claude");
    let c = q.branch("a", &[("core/x", "x")], &me);
    let full = (0..1000).find(|i| {
        let n = format!("n{i}");
        q.w.create_branch(&n, Some(&c), &me).unwrap();
        q.w.queue_add(&n, "main", "", &me, None, None).is_err()
    });
    assert_eq!(full, Some(100));
    q.branch("mine", &[("f", "x")], &person("ann"));
    let r =
        q.w.queue_add("mine", "main", "", &person("ann"), None, None);
    assert!(r.is_ok(), "{r:?}");
}

/// Something is wrong with the shared repository itself, so that every push
/// fails: the lander stops, it does not send everyone's work back.
#[test]
fn rq2_a_fault_of_the_shared_repository_blames_nobody() {
    let mut q = Q::new(&rules());
    let ids = [q.put("a", &[("f", "x")]).id, q.put("b", &[("g", "x")]).id];
    let mut l = q.lander();
    let j = q.hub.join(".sc/journal.jsonl");
    fs::rename(&j, q.hub.join(".sc/aside")).unwrap();
    fs::create_dir(&j).unwrap();
    let mut last = None;
    for _ in 0..12 {
        match l.step() {
            Ok(Step::Idle { .. }) => break,
            Ok(_) => {}
            Err(e) => {
                last = Some(e.to_string());
                break;
            }
        }
    }
    for id in ids {
        let e = q.entry(id);
        assert_ne!(e.state, QueueState::SentBack, "{last:?} {:?}", e.why);
    }
}

/// What a person put first and fails "goes to the back of the line".
#[test]
fn rq2_the_first_one_goes_to_the_back_when_it_fails() {
    let mut q = Q::new(&rules());
    let g = q.put("g", &[("f", "x")]);
    let a = q.put("a", &[("bad", "x")]);
    q.w.queue_first(a.id, &person("ann")).unwrap();
    let mut l = q.lander();
    l.step().unwrap();
    assert_eq!(q.entry(a.id).failed, 1);
    let s = l.step().unwrap();
    assert!(
        matches!(&s, Step::Landed { entries, .. } if *entries == [g.id]),
        "{s:?}"
    );
}

/// An approved change whose edited tests replace failing ones, with a
/// made-up failure dated far ahead: it is tested again and again, and
/// nobody behind it ever gets a turn.
#[test]
fn rq2_a_made_up_failure_does_not_hold_the_line() {
    let bob = Key::generate().unwrap();
    let mut q = Q::new(&format!(
        "branch main\ncheck tests ! test -e tests/expected.txt || cmp src/value.txt tests/expected.txt\napprover bob {}\n",
        gov::public_key_hex(&bob).unwrap()
    ));
    q.put(
        "base",
        &[("src/value.txt", "3\n"), ("tests/expected.txt", "3\n")],
    );
    drain(&mut q.lander());
    q.w.pull(&q.hub, "main", false, &person("x"), None, None)
        .unwrap();
    let me = agent("claude");
    let a = q.branch(
        "a",
        &[("src/value.txt", "4\n"), ("tests/expected.txt", "4\n")],
        &me,
    );
    q.w.verify(&a, "main", None, &me, None).unwrap();
    let p = record_path(q.w.root(), &a);
    let mut r: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&p).unwrap().trim()).unwrap();
    r["time"] = 9_999_999_999u64.into();
    r["checks"][0]["ok"] = false.into();
    fs::write(&p, format!("{r}\n")).unwrap();
    q.w.approve("a", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    q.add("a", &me);
    let c = q.put("c", &[("f", "x")]);
    let mut l = q.lander();
    for _ in 0..15 {
        if let Step::Idle { .. } = l.step().unwrap() {
            break;
        }
    }
    let e = q.entry(2);
    assert_eq!(
        q.state(c.id),
        QueueState::Landed,
        "#2 {:?}, tried {} times",
        e.state,
        e.tries
    );
}

/// (Held.) A path kept for people, changed by an agent.
#[test]
fn rq2_held_agent_deny() {
    let mut q = Q::new(&format!("{}\n", check()));
    q.branch("a", &[("ci/x", "x")], &agent("claude"));
    q.w.switch("main", None, false, &person("x")).unwrap();
    q.more(
        "main",
        &[(
            ".sc-governance",
            &format!("{}\nagent-deny * ci/**\n", check()),
        )],
        &person("x"),
    );
    q.w.push(&q.hub, "main", &person("x"), None, None).unwrap();
    let e = q.add("a", &agent("claude"));
    drain(&mut q.lander());
    assert_eq!(q.state(e.id), QueueState::SentBack);
    assert_eq!(q.entry(e.id).tries, 0, "no test was run");
    assert!(!q.has("ci/x"));
}

// ---- These hold; each fails when one guard is taken out that the tests of
// ---- the queue do not notice.

/// `by_merge`: the merge ran the old checks, not the new one.
#[test]
fn rq2_held_a_new_check_runs_when_main_moved_too() {
    let bob = Key::generate().unwrap();
    let r = |more: &str| {
        format!(
            "branch main\n{}\n{more}approver bob {}\n",
            check(),
            gov::public_key_hex(&bob).unwrap()
        )
    };
    let mut q = Q::new(&r(""));
    q.put("o", &[("other", "x")]);
    q.branch(
        "r",
        &[(".sc-governance", &r("check new test -e never\n"))],
        &person("x"),
    );
    q.w.approve("r", "main", &bob, "bob", false, "read", &person("bob"))
        .unwrap();
    let e = q.add("r", &person("x"));
    drain(&mut q.lander());
    assert_ne!(q.state(e.id), QueueState::Landed);
}

/// `trouble`: when the branch cannot be tested on a new bench, nobody is blamed.
#[test]
fn rq2_held_a_fault_of_the_computer_stops_the_lander() {
    let mut q = Q::new(&rules());
    q.put("a", &[("docs/readme.md", "a")]);
    let b = q.put("b", &[("docs/README.md", "b")]);
    let mut l = q.lander();
    l.step().unwrap();
    for p in walk(&q.hub.join(".sc/objects")) {
        if fs::read(&p).unwrap().ends_with(b"start\n") {
            fs::remove_file(&p).unwrap();
        }
    }
    let r = l.step();
    assert!(r.is_err(), "{r:?}");
    assert_eq!(
        (q.state(b.id), q.entry(b.id).failed),
        (QueueState::Waiting, 0)
    );
}

/// `blame`: an outage that began after `main` was tested.
#[test]
fn rq2_held_an_outage_sends_nobody_back() {
    let d = tempfile::tempdir().unwrap();
    let down = d.path().join("down");
    let mut q = Q::new(&format!(
        "branch main\ncheck net ! test -e '{}'\n",
        down.display()
    ));
    q.put("o", &[("o", "x")]);
    let a = q.put("a", &[("f", "x")]);
    let mut l = q.lander();
    l.step().unwrap();
    fs::write(&down, "").unwrap();
    drain(&mut l);
    assert_eq!(q.state(a.id), QueueState::Waiting);
    assert_eq!(q.w.queue_status("main").unwrap().health, "broken");
}

/// `refused_late`: locked while it was tested.
#[test]
fn rq2_held_a_lock_taken_during_the_test_makes_it_wait() {
    let mut q = Q::new(&format!("branch main\ncheck slow {}\n", sleep(1)));
    let a = q.put("a", &[("start", "mine")]);
    let mut l = q.lander();
    let t = std::thread::spawn(move || (l.step().unwrap(), l));
    std::thread::sleep(Duration::from_millis(500));
    q.w.switch("main", None, false, &person("x")).unwrap();
    q.w.lock_files(&["start".into()], "drawing", &person("zoe"))
        .unwrap();
    let (s, _l) = t.join().unwrap();
    assert_eq!(q.state(a.id), QueueState::Waiting, "{s:?}");
    assert_eq!(q.entry(a.id).blocked.unwrap().kind, "locked");
}

/// `strike`: to the back of the line.
#[test]
fn rq2_held_a_failed_one_goes_to_the_back() {
    let mut q = Q::new(&rules());
    q.put("a", &[("bad", "x")]);
    let b = q.put("b", &[("f", "x")]);
    let mut l = q.lander();
    l.step().unwrap();
    let s = l.step().unwrap();
    assert!(
        matches!(&s, Step::Landed { entries, .. } if *entries == [b.id]),
        "{s:?}"
    );
}

/// `own_bench`: a copy of the shared repository has its own lander lock, so
/// only the bench's keeps the two apart; another repository's is refused.
#[test]
fn rq2_held_a_bench_is_one_landers() {
    let q = Q::new(&rules());
    let copy = q.d.path().join("copy");
    let ok = std::process::Command::new("cp")
        .arg("-r")
        .arg(&q.hub)
        .arg(&copy)
        .status();
    assert!(ok.unwrap().success());
    let l = q.lander();
    let bench = q.d.path().join("bench");
    let other = |hub: &Path| {
        Lander::start(
            hub,
            &bench,
            LanderOpts::default(),
            &person("x"),
            None,
            None,
            None,
        )
        .is_err()
    };
    assert!(other(&copy));
    drop(l);
    assert!(other(&Q::new(&rules()).hub));
}

/// `resolve`: what lands is the commit in line, not the branch named like it.
#[test]
fn rq2_held_a_branch_named_like_the_commit() {
    let mut q = Q::new(&rules());
    let me = agent("claude");
    let good = q.branch("g", &[("fine", "x")], &me);
    let a = q.branch("a", &[("other", "x")], &me);
    q.add("a", &me);
    let r = q.w.root().join(".sc/refs.json");
    let s = fs::read_to_string(&r).unwrap();
    fs::write(
        &r,
        s.replacen("\"g\"", &format!("\"{a}\": \"{good}\", \"g\""), 1),
    )
    .unwrap();
    q.w.push(&q.hub, &a, &me, None, None).unwrap();
    drain(&mut q.lander());
    assert!(q.has("other") && !q.has("fine"), "{:?}", q.entry(1).why);
}

/// `state_of`/`rules_of`: `release` passed under `main`'s old rules.
#[test]
fn rq2_held_mains_new_rules_are_not_blamed_on_a_change_to_release() {
    let mut q = Q::new(&format!("{}\n", check()));
    let x = person("x");
    q.w.switch("release", None, true, &x).unwrap();
    q.w.push(&q.hub, "release", &x, None, None).unwrap();
    for (n, f) in [("a", "f"), ("b", "g")] {
        q.w.switch("release", None, false, &x).unwrap();
        q.w.switch(n, None, true, &x).unwrap();
        q.more(n, &[(f, "x")], &x);
        q.w.queue_add(n, "release", "", &x, None, None).unwrap();
    }
    let opts = LanderOpts {
        onto: "release".into(),
        ..Default::default()
    };
    let mut l = q.lander_with(opts, None).unwrap();
    l.step().unwrap();
    q.w.switch("main", None, false, &x).unwrap();
    q.more(
        "main",
        &[(
            ".sc-governance",
            &format!("{}\ncheck new test -e never\n", check()),
        )],
        &x,
    );
    q.w.push(&q.hub, "main", &x, None, None).unwrap();
    drain(&mut l);
    assert_eq!(
        (q.state(2), q.entry(2).failed),
        (QueueState::Waiting, 0),
        "{:?}",
        q.entry(2).why
    );
}

/// `can_judge`: `main` has private files and the lander no vault.
#[test]
fn rq2_held_no_vault_blames_nobody() {
    let vs = Vs::new();
    let (v, hv) = (vs.o("v"), vs.o("hv"));
    let mut q = Q::with("public **\nprivate start\n", &rules(), Some((&v, &hv)));
    let x = person("x");
    q.w.switch("a", Some(&v), true, &x).unwrap();
    fs::write(q.w.root().join("f"), "x").unwrap();
    q.commit("a", &x, Some(&v)).unwrap();
    q.w.queue_add("a", "main", "", &x, Some(&v), Some(&hv))
        .unwrap();
    let r = try_start(&q, &x, None, None).and_then(|mut l| l.step());
    assert!(
        matches!(&r, Err(RepoError::Usage(m)) if m.contains("SC_VAULT_DIR")),
        "{r:?}"
    );
    assert_eq!((q.state(1), q.entry(1).failed), (QueueState::Waiting, 0));
}
