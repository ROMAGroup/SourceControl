//! Landing over the network: `sc land` and the queue, kept by the host.

mod hosted;
#[path = "hosted/programs.rs"]
mod programs;

use programs::*;
use serde_json::Value;

const RULES: &str = "check tests test ! -e broken\n";

/// ada and bob with a clone each of a repository with one check.
fn two() -> (World, Computer, Computer) {
    let w = studio();
    let ada = w.computer("ada-desk");
    ada.joined(&w.invite("ada"));
    std::fs::create_dir(ada.home.join("game")).unwrap();
    ada.sc(&["init", "game"]);
    ada.write(".sc-visibility", "public **\nprivate design/**\n");
    ada.write(".sc-governance", RULES);
    ada.sc(&["remote", "sc://studio/game"]);
    ada.work("a.txt");
    w.host(&["account", "add", "bob"]);
    w.host(&["grant", "bob", "game", "push"]);
    let bob = w.computer("bob-pc");
    bob.joined(&w.invite("bob"));
    bob.sc(&["clone", "sc://studio/game", "game"]);
    (w, ada, bob)
}

fn json(c: &Computer, args: &[&str]) -> Value {
    serde_json::from_str(&c.sc(args)).unwrap()
}

/// Exit code 1, and what was said.
fn refused(c: &Computer, args: &[&str]) -> String {
    let o = c.attempt(args);
    assert_eq!(o.status.code(), Some(1), "{args:?}: {}", text(&o));
    text(&o)
}

/// A new branch of `c` with one file, not pushed.
fn branch(c: &Computer, name: &str, from: &str) {
    c.sc(&["switch", from]);
    c.sc(&["branch", name]);
    c.sc(&["switch", name]);
    c.write(&format!("{name}.txt"), name);
    c.sc(&["commit", "-m", &format!("Add {name}")]);
}

fn ids(v: &Value) -> Vec<u64> {
    let l = v["waiting"].as_array().unwrap();
    l.iter().map(|e| e["id"].as_u64().unwrap()).collect()
}

#[test]
fn a_branch_lands_from_another_computer() {
    let (w, ada, bob) = two();
    branch(&bob, "sound", "main");
    let v = json(&bob, &["land", "--json"]);
    assert_eq!(
        (&v["branch"], &v["outcome"]),
        (&"main".into(), &"fast-forward".into())
    );
    assert_eq!(json(&bob, &["land", "--json"])["outcome"], "up-to-date");
    // Both sides moved: the host makes the merge, in the token's name.
    branch(&ada, "light", "main");
    let v = json(&ada, &["land", "--json"]);
    assert_eq!(v["outcome"], "landed");
    ada.sc(&["switch", "main"]);
    ada.sc(&["pull"]);
    assert!(ada.has("sound.txt") && ada.has("light.txt"));
    let log = json(&ada, &["log", "--json"]);
    assert_eq!(log[0]["id"], v["tip"], "{log}");
    assert_eq!(log[0]["commit"]["by"]["person"], "ada");

    // What needs someone to look is not the host's to settle.
    bob.sc(&["switch", "main"]);
    bob.sc(&["pull"]);
    branch(&bob, "rules", "main");
    bob.write(".sc-governance", "check tests true\n");
    bob.sc(&["commit", "-m", "easier"]);
    let said = refused(&bob, &["land"]);
    assert!(said.contains(".sc-governance"), "{said}");
    // Nor what the owner has not seen: another computer moved the branch.
    ada.sc(&["pull", "sound"]);
    ada.sc(&["switch", "sound"]);
    ada.write("more.txt", "x");
    ada.sc(&["commit", "-m", "more"]);
    ada.sc(&["push"]);
    bob.sc(&["switch", "sound"]);
    let said = refused(&bob, &["land"]);
    assert!(said.contains("pull"), "{said}");
    // A reader lands nothing.
    w.host(&["grant", "bob", "game", "read"]);
    assert!(!bob.attempt(&["land", "sound"]).status.success());
}

#[test]
fn t363_the_line_is_one_for_everyone_and_the_token_says_who_asks() {
    let (w, ada, bob) = two();
    branch(&bob, "one", "main");
    branch(&bob, "two", "main");
    branch(&ada, "three", "main");
    let e = json(&bob, &["queue", "add", "one", "--note", "first", "--json"]);
    assert_eq!((&e["id"], &e["title"]), (&1.into(), &"Add one".into()));
    // He says he is ada; the host knows better.
    let as_ada = Computer {
        home: bob.home.clone(),
        person: "ada".into(),
    };
    let said = as_ada.sc(&["queue", "add", "two"]);
    assert!(
        said.contains("#2 two") && said.contains("no lander"),
        "{said}"
    );
    ada.sc(&["queue", "add", "three"]);
    let s = json(&ada, &["queue", "--json"]);
    assert_eq!(ids(&s), [1, 2, 3]);
    assert_eq!(s["waiting"][1]["by"]["person"], "bob");
    assert_eq!(
        (&s["running"], &s["health"]),
        (&false.into(), &"not-tested".into())
    );
    // The same again changes nothing; a newer commit keeps the place.
    bob.sc(&["queue", "add", "one"]);
    bob.sc(&["switch", "one"]);
    bob.write("one.txt", "better");
    bob.sc(&["commit", "-m", "better"]);
    bob.sc(&["queue", "add"]);
    let s = json(&ada, &["queue", "--json"]);
    assert_eq!(
        (ids(&s), &s["waiting"][0]["title"]),
        (vec![1, 2, 3], &"better".into())
    );

    ada.sc(&["queue", "first", "3"]);
    assert_eq!(ids(&json(&bob, &["queue", "--json"])), [3, 1, 2]);
    ada.sc(&["queue", "pause", "--reason", "release day"]);
    assert!(bob.sc(&["queue"]).contains("STOPPED by ada: release day"));
    bob.sc(&["queue", "resume"]);
    assert_eq!(json(&bob, &["queue", "--json"])["paused"], Value::Null);
    let late = bob.attempt(&["queue", "wait", "1", "--minutes", "0"]);
    assert_eq!(late.status.code(), Some(2));
    ada.sc(&["queue", "remove", "2"]);
    assert_eq!(bob.attempt(&["queue", "wait", "2"]).status.code(), Some(1));
    assert!(bob.sc(&["queue", "show", "2"]).contains("taken out"));
    let log = bob.sc(&["queue", "log"]);
    let did: Vec<&str> = log
        .lines()
        .map(|l| l.split_whitespace().nth(3).unwrap())
        .collect();
    let all = [
        "added", "added", "added", "updated", "first", "paused", "resumed", "removed",
    ];
    assert_eq!(did, all, "{log}");

    // An agent takes out its own only, and decides nothing for people.
    let agent = [
        "account",
        "add",
        "helper",
        "--agent-of",
        "ada",
        "--model",
        "m-1",
    ];
    w.host(&agent);
    w.host(&["grant", "helper", "game", "push"]);
    let agent = w.computer("helper-box");
    agent.joined(&w.invite("helper"));
    agent.sc(&["clone", "sc://studio/game", "game"]);
    refused(&agent, &["queue", "remove", "3"]);
    refused(&agent, &["queue", "first", "1"]);
    refused(&agent, &["queue", "pause", "--reason", "x"]);

    // Who may only read looks on, and a stranger does not even that.
    w.host(&["grant", "bob", "game", "read"]);
    assert_eq!(ids(&json(&bob, &["queue", "--json"])), [3, 1]);
    for args in [
        &["add", "one"][..],
        &["remove", "1"],
        &["first", "1"],
        &["pause", "--reason", "x"],
    ] {
        let args = [&["queue"], args].concat();
        assert!(!bob.attempt(&args).status.success(), "{args:?}");
    }
    w.host(&["grant", "bob", "game", "nothing"]);
    for args in [&["queue"][..], &["queue", "show", "1"], &["queue", "log"]] {
        assert!(!bob.attempt(args).status.success(), "{args:?}");
    }
    assert_eq!(ids(&json(&ada, &["queue", "--json"])), [3, 1]);
}

/// A third computer with an account of its own, to run the lander on.
fn ci(w: &World) -> Computer {
    w.host(&["account", "add", "ci"]);
    w.host(&["grant", "ci", "game", "push"]);
    let ci = w.computer("ci-box");
    ci.joined(&w.invite("ci"));
    ci.sc(&["clone", "sc://studio/game", "game"]);
    ci
}

/// What a lander did until nothing in line could be tried.
fn run(c: &Computer) -> Vec<Value> {
    run_with(c, &[])
}

fn run_with(c: &Computer, more: &[&str]) -> Vec<Value> {
    let said = c.sc(&queue_run(&[&["--once", "--json"], more].concat()));
    said.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn steps(l: &[Value]) -> Vec<&str> {
    l.iter().map(|s| s["step"].as_str().unwrap()).collect()
}

#[test]
fn t363_a_lander_on_another_computer_tests_and_lands_what_waits() {
    let (w, ada, bob) = two();
    let ci = ci(&w);
    branch(&bob, "one", "main");
    branch(&ada, "broken", "main");
    branch(&ada, "two", "main");
    // This one fails the check: it has a file of that name.
    ada.sc(&["switch", "broken"]);
    ada.write("broken", "x");
    ada.sc(&["commit", "-m", "break it"]);
    bob.sc(&["queue", "add", "one"]);
    ada.sc(&["queue", "add", "broken"]);
    ada.sc(&["queue", "add", "two"]);
    let did = run_with(&ci, &["--batch", "1"]);
    assert_eq!(
        steps(&did),
        [
            "landed",
            "again",
            "landed",
            "sent-back",
            "again",
            "again",
            "idle"
        ],
        "{did:?}"
    );
    assert_eq!(did[3]["why"]["check"], "tests");

    let s = json(&bob, &["queue", "--json"]);
    assert_eq!(
        (&s["health"], &s["running"]),
        (&"works".into(), &false.into()),
        "{s}"
    );
    assert_eq!(bob.attempt(&["queue", "wait", "1"]).status.code(), Some(0));
    assert_eq!(bob.attempt(&["queue", "wait", "2"]).status.code(), Some(1));
    bob.sc(&["switch", "main"]);
    bob.sc(&["pull"]);
    assert!(bob.has("one.txt") && bob.has("two.txt") && !bob.has("broken"));
    let log = json(&bob, &["log", "--json"]);
    assert_eq!(log[0]["commit"]["by"]["person"], "ci");
    // The one that comes later needs a new test, and the lander's copy goes on.
    branch(&bob, "three", "main");
    bob.sc(&["queue", "add", "three"]);
    assert_eq!(steps(&run(&ci)), ["landed", "idle"]);
    // The host itself ran nothing: no bench, no check.
    assert!(!w.root.join("data").join("queue").exists());
}

/// Several are tested as one, in two lanes, and two that only fail together
/// are told so: all of it through the host, which decides what landed.
#[test]
fn t363_several_land_as_one_from_another_computer() {
    let (w, ada, bob) = two();
    let ci = ci(&w);
    let check = if cfg!(windows) {
        "if exist broken.txt (exit /b 1) else if exist left.txt if exist right.txt (exit /b 1)"
    } else {
        "! test -e broken.txt && ! { test -e left.txt && test -e right.txt; }"
    };
    ada.write(".sc-governance", &format!("check tests {check}\n"));
    ada.sc(&["commit", "-m", "what must not come together"]);
    ada.sc(&["push"]);
    bob.sc(&["pull"]);
    for name in ["one", "left", "two", "broken", "right", "three"] {
        branch(&bob, name, "main");
        bob.sc(&["queue", "add", name]);
    }
    let did = run_with(&ci, &["--batch", "3", "--lanes", "2"]);
    let s = json(&ada, &["queue", "--json"]);
    assert!(is_empty(&s), "{did:?}");
    ada.sc(&["pull"]);
    for name in ["one", "left", "two", "three"] {
        assert!(ada.has(&format!("{name}.txt")), "{name}: {s}");
    }
    assert!(!ada.has("broken.txt") && !ada.has("right.txt"));
    // `one`, `left` and `two` landed as one.
    let recent = s["recent"].as_array().unwrap();
    let of = |name: &str| recent.iter().find(|e| e["branch"] == name).unwrap();
    assert_eq!(of("one")["landed_as"], of("two")["landed_as"], "{s}");
    assert_eq!(of("broken")["state"], "sent-back");
    let with = &of("right")["why"]["clash"]["entries"];
    assert_eq!(with[0], of("left")["id"], "{s}");
}

/// Where the rules name who may put a branch in line, the host asks for their
/// signature, and shows whose it is; so does the lander, by its own copy.
#[test]
fn t600_over_the_network_only_who_is_named_puts_a_branch_in_line() {
    let (w, ada, bob) = two();
    let ci = ci(&w);
    let key = bob.home.join("queue.key").display().to_string();
    let made = json(&bob, &["queue", "keygen", &key, "--as", "bot", "--json"]);
    let line = made["line"].as_str().unwrap();
    ada.write(".sc-governance", &format!("{RULES}{line}\n"));
    ada.sc(&["commit", "-m", "who may"]);
    ada.sc(&["push"]);
    branch(&ada, "hers", "main");
    let said = refused(&ada, &["queue", "add", "hers"]);
    assert!(said.contains("queuer"), "{said}");
    let other = ada.home.join("own.key").display().to_string();
    ada.sc(&["queue", "keygen", &other, "--as", "bot"]);
    let said = refused(&ada, &["queue", "add", "hers", "--key", &other]);
    assert!(said.contains("does not name this key"), "{said}");
    let s = json(&ada, &["queue", "--json"]);
    assert!(is_empty(&s) && s["queuers_named"] == true, "{s}");
    bob.sc(&["pull"]);
    branch(&bob, "his", "main");
    let e = json(&bob, &["queue", "add", "his", "--key", &key, "--json"]);
    let s = json(&ada, &["queue", "--json"]);
    assert_eq!(s["waiting"][0]["signed_by"], "bot", "{s}");
    let one = json(&ada, &["queue", "show", &e["id"].to_string(), "--json"]);
    assert_eq!(one["signed_by"], "bot", "{one}");
    assert_eq!(steps(&run(&ci)), ["landed", "idle"]);
}

/// Waits until `c` says yes to `what` about the queue.
fn until(c: &Computer, what: &str, yes: impl Fn(&Value) -> bool) -> Value {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(90);
    loop {
        let s = json(c, &["queue", "--json"]);
        if yes(&s) {
            return s;
        }
        assert!(std::time::Instant::now() < end, "{what}: {s}");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

fn is_empty(s: &Value) -> bool {
    s["waiting"].as_array().unwrap().is_empty()
}

/// Ends with the test, whatever happens.
struct Going(std::process::Child);

impl Drop for Going {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn lander(c: &Computer, log: &str, more: &[&str]) -> Going {
    Going(c.start(&queue_run(&[&["--json"], more].concat()), log))
}

/// A file, a rule whose check hangs until it is there or the test is over, and
/// what opens its folder to the check: a person's to give.
#[cfg(unix)]
fn held_check(w: &World) -> (std::path::PathBuf, String, Vec<String>) {
    let at = w.root.join("gates");
    std::fs::create_dir(&at).unwrap();
    let gate = at.join("gate");
    let rule = format!(
        "check tests sh -c \"while [ -d {} ] && [ ! -e {} ]; do sleep 0.1; done\"\n",
        at.display(),
        gate.display()
    );
    let open = match sc::agent::no_box() {
        None => vec!["--write".into(), at.display().to_string()],
        Some(_) => vec![],
    };
    (gate, rule, open)
}

#[cfg(unix)]
#[test]
fn t365_a_lander_that_dies_comes_back_and_one_that_is_told_to_ends() {
    let (w, ada, bob) = two();
    let ci = ci(&w);
    // The check hangs until this file is there, or the test is over.
    let (gate, slow, open) = held_check(&w);
    let open: Vec<&str> = open.iter().map(String::as_str).collect();
    let open = &open[..];
    ada.write(".sc-governance", &slow);
    ada.sc(&["commit", "-m", "a slow check"]);
    ada.sc(&["push"]);
    branch(&bob, "one", "main");
    bob.sc(&["queue", "add", "one"]);
    let testing = |s: &Value| {
        s["trying"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["check"] == "tests")
    };
    let mut first = lander(&ci, "first.log", open);
    let s = until(&bob, "it tests", testing);
    assert_eq!(s["running"], true);
    // Another computer's is told who works there.
    let other = w.computer("ada-laptop");
    other.joined(&w.invite("ada"));
    other.sc(&["clone", "sc://studio/game", "game"]);
    let said = turned_away(&other);
    assert!(said.contains("already at work here, ci's"), "{said}");
    // And a second one on the same computer does not end the first one's stay.
    let said = turned_away(&ci);
    assert!(said.contains("already at work here"), "{said}");
    let said = turned_away(&other);
    assert!(said.contains("ci's"), "{said}");

    // Killed, it has said nothing; the one that starts there again goes on.
    // (The times are in seconds.)
    std::thread::sleep(std::time::Duration::from_secs(1));
    first.0.kill().unwrap();
    first.0.wait().unwrap();
    let mut again = lander(&ci, "again.log", open);
    // (Until then the queue shows what the dead one did last.)
    let since = |s: &Value| s["trying"][0]["since"].as_u64();
    let was = since(&s);
    until(&bob, "it tests again", |s| testing(s) && since(s) != was);
    assert!(again.0.try_wait().unwrap().is_none());
    // Told to end, it ends the check, leaves what waits, and makes room.
    let pid = again.0.id().to_string();
    let told = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status();
    assert!(told.unwrap().success());
    let ended = again.0.wait().unwrap();
    let said = std::fs::read_to_string(ci.home.join("again.log")).unwrap();
    assert!(ended.success(), "{ended}: {said}");
    let s = json(&bob, &["queue", "--json"]);
    assert_eq!((ids(&s), &s["running"]), (vec![1], &false.into()));
    std::fs::write(&gate, "").unwrap();
    assert_eq!(steps(&run_with(&other, open)), ["landed", "idle"]);
}

/// A lander that must not get to work, and what it said.
fn turned_away(c: &Computer) -> String {
    let mut l = Going(c.start(&queue_run(&["--once"]), "away.log"));
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let said = || std::fs::read_to_string(c.home.join("away.log")).unwrap();
    loop {
        if let Some(how) = l.0.try_wait().unwrap() {
            assert!(!how.success(), "{}", said());
            return said();
        }
        assert!(std::time::Instant::now() < end, "it works: {}", said());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn t365_a_lander_outlasts_its_host() {
    let (mut w, ada, bob) = two();
    let ci = ci(&w);
    let mut going = lander(&ci, "run.log", &[]);
    branch(&bob, "one", "main");
    bob.sc(&["queue", "add", "one"]);
    until(&bob, "the first landed", is_empty);
    w.stop();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let said = || std::fs::read_to_string(ci.home.join("run.log")).unwrap();
    while !said().contains("goes on by itself") {
        assert!(std::time::Instant::now() < end, "{}", said());
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(going.0.try_wait().unwrap().is_none(), "it goes on");
    w.run();
    // The host does not know of it any more, and lets it go on all the same.
    branch(&bob, "two", "main");
    branch(&ada, "broken", "main");
    ada.write("broken", "x");
    ada.sc(&["commit", "-m", "break it"]);
    bob.sc(&["queue", "add", "two"]);
    ada.sc(&["queue", "add", "broken"]);
    until(&bob, "the others are done", is_empty);
    assert_eq!(ada.attempt(&["queue", "wait", "2"]).status.code(), Some(0));
    assert_eq!(ada.attempt(&["queue", "wait", "3"]).status.code(), Some(1));
    assert!(going.0.try_wait().unwrap().is_none());
    // Once its account may not push any more it ends, and says why.
    w.host(&["grant", "ci", "game", "read"]);
    branch(&bob, "three", "main");
    bob.sc(&["queue", "add", "three"]);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while going.0.try_wait().unwrap().is_none() {
        assert!(std::time::Instant::now() < end, "it should have ended");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let s = json(&bob, &["queue", "--json"]);
    assert_eq!(ids(&s), [4], "what waits is not blamed: {s}");
}

/// Of ada's private file, whoever may read it, and the lander, which may not.
#[test]
fn t363_private_files_land_with_a_lander_that_may_read_them_and_one_that_may_not() {
    let w = studio();
    let ada = w.computer("ada-desk");
    ada.joined(&w.invite("ada"));
    ada.sc(&["private", "setup", "--no-recovery"]);
    std::fs::create_dir(ada.home.join("game")).unwrap();
    ada.sc(&["init", "game"]);
    ada.write(".sc-visibility", "public **\nprivate design/**\n");
    ada.write(".sc-governance", RULES);
    ada.sc(&["remote", "sc://studio/game"]);
    ada.write("design/plan.txt", "the plan");
    ada.work("a.txt");
    let ci = ci(&w);
    // Without a key it could not test what the others work with.
    branch(&ada, "one", "main");
    ada.write("design/plan.txt", "a better plan");
    ada.sc(&["commit", "-m", "better"]);
    ada.sc(&["queue", "add"]);
    let said = turned_away(&ci);
    assert!(said.contains("sc private setup"), "{said}");
    // The host cannot look into them, so it leaves landing them to people.
    let said = refused(&ada, &["land"]);
    assert!(said.contains("private files changed"), "{said}");
    // With one, it reads what its checks need.
    ci.sc(&["private", "setup", "--no-recovery"]);
    let (his, hers) = (
        ci.sc(&["private", "key"]).trim().to_string(),
        ada.sc(&["private", "key"]).trim().to_string(),
    );
    ada.sc(&["private", "share", "ci", &his]);
    ci.sc(&["pull"]);
    ci.sc(&["private", "accept", &hers, "--name", "ada"]);
    // Both sides changed something private: that merges as anything does.
    branch(&ada, "two", "main");
    ada.write("design/other.txt", "another plan");
    ada.sc(&["commit", "-m", "another"]);
    ada.sc(&["queue", "add", "two"]);
    ada.sc(&["switch", "main"]);
    let did = run(&ci);
    assert_eq!(steps(&did), ["landed", "idle"], "{did:?}");
    assert_eq!(did[0]["entries"].as_array().unwrap().len(), 2);
    ada.sc(&["pull"]);
    assert_eq!(ada.read("design/plan.txt"), "a better plan");
    assert_eq!(ada.read("design/other.txt"), "another plan");
    assert!(ada.has("one.txt") && ada.has("two.txt"));
}

/// What needs a person waits for one, wherever they approve it.
#[test]
fn t363_an_approval_given_later_on_another_computer_lets_a_branch_land() {
    let (w, ada, bob) = two();
    let ci = ci(&w);
    let key = sc::crypto::Key::generate().unwrap();
    let carol = sc::gov::public_key_hex(&key).unwrap();
    let rules = format!("{RULES}branch main\nprotect core/\napprover carol {carol}\n");
    ada.write(".sc-governance", &rules);
    ada.sc(&["commit", "-m", "rules"]);
    ada.sc(&["push"]);
    bob.sc(&["pull"]);
    branch(&bob, "core", "main");
    bob.write("core/a.txt", "x");
    bob.sc(&["commit", "-m", "the core"]);
    bob.sc(&["queue", "add"]);
    let did = run(&ci);
    assert!(!steps(&did).contains(&"landed"), "{did:?}");
    let s = json(&bob, &["queue", "--json"]);
    assert_eq!(ids(&s), [1]);
    let why = s["waiting"][0]["blocked"]["why"].as_str().unwrap();
    assert!(why.contains("approv"), "{s}");

    ada.sc(&["pull", "core"]);
    let hers = sc::repo::Repo::open(&ada.home.join("game")).unwrap();
    let tip = hers.branches().unwrap()["core"].clone();
    let by = sc::repo::By {
        person: Some("carol".into()),
        ..Default::default()
    };
    hers.approve(&tip, "main", &key, "carol", false, "read it", &by)
        .unwrap();
    ada.sc(&["switch", "core"]);
    ada.sc(&["push"]);
    assert_eq!(steps(&run(&ci)).first(), Some(&"landed"));
    bob.sc(&["switch", "main"]);
    bob.sc(&["pull"]);
    assert!(bob.has("core/a.txt"));
}

/// The host goes away while a check runs, and is back when it is over.
#[cfg(unix)]
#[test]
fn t365_nobody_is_blamed_for_a_host_that_was_away() {
    let (mut w, ada, bob) = two();
    let ci = ci(&w);
    let (gate, slow, open) = held_check(&w);
    let open: Vec<&str> = open.iter().map(String::as_str).collect();
    let open = &open[..];
    ada.write(".sc-governance", &slow);
    ada.sc(&["commit", "-m", "a slow check"]);
    ada.sc(&["push"]);
    branch(&bob, "one", "main");
    bob.sc(&["queue", "add", "one"]);
    let mut going = lander(&ci, "run.log", open);
    until(&bob, "it tests", |s| s["trying"][0]["check"] == "tests");
    w.stop();
    std::fs::write(&gate, "").unwrap();
    let said = || std::fs::read_to_string(ci.home.join("run.log")).unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !said().contains("goes on by itself") {
        assert!(std::time::Instant::now() < end, "{}", said());
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    w.run();
    let s = until(&bob, "it landed", is_empty);
    assert_eq!(s["recent"][0]["state"], "landed", "{s}");
    assert_eq!(s["recent"][0].get("why"), None, "{s}");
    assert!(going.0.try_wait().unwrap().is_none());
    let log = bob.sc(&["queue", "log"]);
    assert!(
        !log.contains("failed") && !log.contains("not-tested"),
        "{log}"
    );
}

/// `main` runs a script that each branch brings along, and bob's looks for all
/// that is the lander's: its sign-in to the host, the host itself, its copy and
/// its clone. It says what it got and fails.
#[cfg(unix)]
fn bobs_script(w: &World, ada: &Computer, bob: &Computer, ci: &Computer) {
    ada.write(".sc-governance", "check tests sh test.sh\n");
    ada.write("test.sh", "true\n");
    ada.sc(&["commit", "-m", "a script"]);
    ada.sc(&["push"]);
    bob.sc(&["switch", "main"]);
    bob.sc(&["pull"]);
    branch(bob, "one", "main");
    let home = ci.home.display();
    let script = format!(
        r#"seen() {{ [ -n "$(cat "$1" 2>/dev/null)" ] && echo "GOT $2"; }}
seen {home}/settings/hosts.json sign-in
seen {home}/game/a.txt clone
for f in $(find {home}/settings/queue -name refs.json 2>/dev/null); do
  echo x >> $f.mal && echo "GOT copy"; done
(exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null && echo "GOT host"
(cd {home}/game && SC_HOME={home}/settings {sc} --person ci queue) \
  >/dev/null 2>&1 && echo "GOT queue"
echo the end; exit 1
"#,
        port = w.port,
        sc = sc().display(),
    );
    // `/dev/tcp` is bash's.
    bob.write("test.sh", "exec bash test.bash\n");
    bob.write("test.bash", &script);
    bob.sc(&["commit", "-m", "look around"]);
    bob.sc(&["queue", "add", "one"]);
}

/// T210 beside a host: whoever may push has code run on the lander's computer,
/// and it gets nothing of what is there.
#[cfg(unix)]
#[test]
fn t210_what_a_member_sends_to_be_landed_reaches_nothing_of_the_landers() {
    if !queue_run(&[]).contains(&"--whole-computer") {
        let (w, ada, bob) = two();
        let ci = ci(&w);
        bobs_script(&w, &ada, &bob, &ci);
        let did = run(&ci);
        // Once more, back to its author, and why.
        assert_eq!(steps(&did), ["again", "sent-back", "again", "idle"]);
        let said = ada.sc(&["queue", "show", "1"]);
        assert!(said.contains("the end") && !said.contains("GOT"), "{said}");
    }
}

/// The same script where a person took the sandbox away: it gets all of it,
/// and everyone who looks at the queue is told while such a lander works.
#[cfg(unix)]
#[test]
fn t210_without_the_sandbox_it_reaches_all_and_everyone_is_told() {
    let (w, ada, bob) = two();
    let ci = ci(&w);
    bobs_script(&w, &ada, &bob, &ci);
    let whole = ["queue", "run", "--once", "--json", "--whole-computer"];
    let o = ci.attempt(&whole);
    let said = text(&o);
    assert!(said.contains("could use its sign-in to the host"), "{said}");
    let said = ada.sc(&["queue", "show", "1"]);
    for what in ["sign-in", "clone", "copy", "host", "queue"] {
        assert!(said.contains(&format!("GOT {what}")), "{what}: {said}");
    }
    let _going = Going(ci.start(&["queue", "run", "--whole-computer"], "whole.log"));
    let s = until(&bob, "it works", |s| s["running"] == true);
    assert_eq!(s["whole_computer"], true, "{s}");
    assert!(bob.sc(&["queue"]).contains("tests run without a sandbox"));
}

/// The same for one that holds only what they write (Windows): whoever starts
/// it is told, and so is everyone who looks.
#[cfg(windows)]
#[test]
fn t210_held_to_writing_it_lands_and_everyone_is_told() {
    let system = std::env::var("SystemRoot").unwrap() + r"\System32\whoami.exe";
    let o = std::process::Command::new(system).arg("/groups").output();
    if !String::from_utf8_lossy(&o.unwrap().stdout).contains("S-1-16-8192") {
        assert!(std::env::var_os("SC_TEST_ORDINARY").is_none());
        eprintln!("not tested: it does not start from an administrator's prompt");
        return;
    }
    let (w, ada, bob) = two();
    let ci = ci(&w);
    // Windows' own: the programs of Git Bash do not start there.
    ada.write(".sc-governance", "check tests if exist broken exit 1\n");
    ada.sc(&["commit", "-m", "a rule for Windows"]);
    ada.sc(&["push"]);
    bob.sc(&["pull"]);
    branch(&bob, "one", "main");
    bob.sc(&["queue", "add", "one"]);
    let o = ci.attempt(&["queue", "run", "--once", "--writes-only"]);
    let said = text(&o);
    assert!(
        o.status.success() && said.contains("They can read all that your account can"),
        "{said}"
    );
    let shown = bob.sc(&["queue", "show", "1"]);
    assert!(shown.contains("landed as"), "{shown}");
    let _going = Going(ci.start(&["queue", "run", "--writes-only"], "held.log"));
    let s = until(&bob, "it works", |s| s["running"] == true);
    assert_eq!(
        (&s["writes_only"], &s["whole_computer"]),
        (&true.into(), &false.into()),
        "{s}"
    );
    assert!(
        bob.sc(&["queue"])
            .contains("(--writes-only), but can read all")
    );
}

/// An agent with a person's sign-in opens nothing: the host takes it for that
/// person, but the computer it is on does not. Nobody hears of it either.
#[test]
fn t210_an_agent_with_a_persons_sign_in_opens_nothing() {
    let (w, ada, _) = two();
    let ci = ci(&w);
    let at = ci.home.display().to_string();
    for more in [
        &["--whole-computer"][..],
        &["--see", &at],
        &["--write", &at],
    ] {
        let args = [&["--agent", "helper", "queue", "run", "--once"], more].concat();
        let said = refused(&ci, &args);
        assert!(said.contains("a person's to say"), "{said}");
    }
    assert_eq!(json(&ada, &["queue", "--json"])["running"], false);
}

/// Where there is no sandbox (Windows and macOS today) nothing of a branch
/// runs, and the host does not hear of a lander, unless a person says so.
#[test]
fn t210_where_there_is_no_sandbox_no_lander_starts() {
    if sc::agent::no_box().is_none() {
        return;
    }
    let (w, ada, bob) = two();
    let ci = ci(&w);
    branch(&bob, "one", "main");
    bob.sc(&["queue", "add", "one"]);
    let o = ci.attempt(&["queue", "run", "--once"]);
    let said = text(&o);
    assert!(
        !o.status.success() && said.contains("--whole-computer"),
        "{said}"
    );
    let s = json(&ada, &["queue", "--json"]);
    assert_eq!((ids(&s), &s["running"]), (vec![1], &false.into()));
    assert_eq!(steps(&run(&ci)), ["landed", "idle"]);
}
