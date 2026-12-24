//! The coding environment against the red team of December 22: each test is
//! something that went wrong before it was fixed, or that no test noticed
//! when it was broken on purpose. Names follow
//! docs/security/threat-model.md.

mod common;
use common::hub::{Hub, put};
use common::robot::{Tools, game, harness, run};
use common::{fails, ok};
use serde_json::{Value, json};
use std::fs;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::process::Stdio;
use std::time::{Duration, Instant};

/// The stand-in harness. Not a test: it does something only when `sc`
/// starts this program with a plan.
#[test]
fn stand_in_harness() {
    common::robot::stand_in();
}

const KEY: &str = "hush-hush-4242";

#[cfg(target_os = "linux")]
fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < until, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn parsed(s: &str) -> Value {
    serde_json::from_str(s).unwrap_or_else(|e| panic!("{e}: {s}"))
}

fn secret(hub: &Hub, d: &Path, name: &str, value: &str) {
    let mut c = hub.net.sc(d);
    let mut c = c
        .args(["env", "secret", name])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(value.as_bytes()).unwrap();
    assert!(c.wait().unwrap().success());
}

/// The game with these lines in `.sc-env`.
fn with_env(hub: &Hub, lines: &str) -> PathBuf {
    let d = game(hub);
    fs::write(d.join(".sc-env"), lines).unwrap();
    ok(hub.net.sc(&d).args(["commit", "-m", "how it is built"]));
    d
}

fn open(hub: &Hub, d: &Path) -> (String, PathBuf) {
    let v = parsed(&ok(hub
        .net
        .sc(d)
        .args(["agent", "open", "x", "--json"])
        .args(common::commands())));
    (
        v["run"]["id"].as_str().unwrap().into(),
        v["run"]["workspace"].as_str().unwrap().into(),
    )
}

fn tools(hub: &Hub, id: &str) -> Tools {
    let mut c = hub.net.sc(hub.net.dir.path());
    c.args(["agent", "mcp", "--run", id]);
    Tools::start(c)
}

fn use_tool(t: &mut Tools, n: &str, a: Value) -> String {
    let (s, bad) = t.call(n, a);
    assert!(!bad, "{n}: {s}");
    s
}

#[cfg(target_os = "linux")]
fn shown(hub: &Hub, d: &Path, id: &str) -> Value {
    parsed(&ok(hub.net.sc(d).args(["agent", "show", id, "--json"])))["run"].clone()
}

/// Every file of the person's own folder that holds `what`, but the one that
/// is made for it.
fn holding(d: &Path, what: &str) -> Vec<PathBuf> {
    let mut v = vec![];
    for e in fs::read_dir(d).into_iter().flatten().flatten() {
        let p = e.path();
        if e.file_type().unwrap().is_dir() {
            v.extend(holding(&p, what));
        } else if p
            .file_name()
            .is_some_and(|n| n != "state.json" && n != "harnesses.json")
            && String::from_utf8_lossy(&fs::read(&p).unwrap_or_default()).contains(what)
        {
            v.push(p);
        }
    }
    v
}

/// Whether a program runs that has `arg` among its arguments.
#[cfg(target_os = "linux")]
fn runs(arg: &str) -> bool {
    fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| fs::read(e.path().join("cmdline")).ok())
        .any(|c| c.split(|b| *b == 0).any(|a| a == arg.as_bytes()))
}

#[cfg(target_os = "linux")]
fn gone(arg: &str) {
    wait_for(&format!("{arg} goes on"), || !runs(arg));
}

// ---- work is never lost ----

/// Killed after it committed the work and before the person had it.
#[cfg(target_os = "linux")]
#[test]
fn rte_1_a_close_that_was_killed_is_done_again() {
    let hub = Hub::start();
    let d = with_env(&hub, "test true\n");
    for more in [false, true] {
        let (id, work) = open(&hub, &d);
        let precious = format!("work {more}\n");
        put(&work, &[("precious.txt", precious.as_bytes())]);
        // It can commit in the run's own data, and not bring that home.
        let held = fs::File::open(d.join(".sc/lock")).unwrap();
        held.lock().unwrap();
        let refs = work.with_file_name("repo").join(".sc/refs.json");
        let was = fs::read_to_string(&refs).unwrap();
        let mut c = hub
            .net
            .sc(&d)
            .args(["agent", "close", &id])
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_for("it commits", || fs::read_to_string(&refs).unwrap() != was);
        c.kill().unwrap();
        c.wait().unwrap();
        held.unlock().unwrap();
        drop(held);
        if more {
            put(&work, &[("more.txt", b"more\n")]);
        }
        let v = parsed(&ok(hub.net.sc(&d).args(["agent", "close", &id, "--json"])));
        assert_eq!(v["outcome"], "done", "{v}");
        assert_eq!(v["checks"][0]["passed"], true, "{v}");
        let branch = v["branch"].as_str().unwrap();
        let tip = parsed(&ok(hub.net.sc(&d).args(["branch", "--json"])));
        assert!(
            tip.to_string().contains(v["commit"].as_str().unwrap()),
            "{tip}"
        );
        ok(hub.net.sc(&d).args(["merge", branch]));
        assert_eq!(
            fs::read_to_string(d.join("precious.txt")).unwrap(),
            precious
        );
        assert_eq!(d.join("more.txt").exists(), more);
    }
}

/// A folder the project keeps files in is not build output, whatever
/// `.sc-env` calls it.
#[test]
fn rte_1_a_cache_folder_with_the_projects_files_stays() {
    let hub = Hub::start();
    let d = game(&hub);
    put(
        &d,
        &[("made/keep.txt", b"kept\n"), (".sc-env", b"cache made\n")],
    );
    ok(hub.net.sc(&d).args(["commit", "-m", "kept"]));
    let (id, work) = open(&hub, &d);
    put(&work, &[("made/new.txt", b"new\n")]);
    let v = parsed(&ok(hub.net.sc(&d).args(["agent", "close", &id, "--json"])));
    assert_eq!(
        v["files"],
        json!([{"path": "made/new.txt", "change": "added"}])
    );
}

// ---- commands end ----

#[cfg(target_os = "linux")]
#[test]
fn rte_2_a_command_ends_with_all_it_started_however_it_ends() {
    let hub = Hub::start();
    let d = game(&hub);
    let sc = |a: &[&str]| {
        let mut c = hub.net.sc(&d);
        c.args(a).stdout(Stdio::null()).stderr(Stdio::null());
        c
    };
    let two = |a: &str, b: &str| format!("sleep {a} & sleep {b}; echo x");
    // Out of time.
    let s = sc(&["exec", "--seconds", "0.5", "--", &two("57.011", "57.012")]).status();
    assert!(!s.unwrap().success());
    gone("57.011");
    gone("57.012");
    // Done, and it left something.
    assert!(
        sc(&["exec", "--", "sleep 57.013 & true"])
            .status()
            .unwrap()
            .success()
    );
    gone("57.013");
    // Stopped by someone else.
    let mut c = sc(&["exec", "--", &two("57.014", "57.015")])
        .spawn()
        .unwrap();
    wait_for("it starts", || runs("57.015"));
    let j = parsed(&ok(hub.net.sc(&d).args(["jobs", "list", "--json"])));
    let j = parsed(&ok(hub.net.sc(&d).args([
        "jobs",
        "stop",
        j[0]["id"].as_str().unwrap(),
        "--json",
    ])));
    assert_eq!(j["state"], "stopped");
    c.wait().unwrap();
    gone("57.014");
    gone("57.015");
    // `sc` itself is killed, in the foreground and in the background.
    let mut c = sc(&["exec", "--", &two("57.016", "57.017")])
        .spawn()
        .unwrap();
    wait_for("it starts", || runs("57.017"));
    c.kill().unwrap();
    c.wait().unwrap();
    gone("57.016");
    gone("57.017");
    let j = parsed(&ok(hub.net.sc(&d).args([
        "exec",
        "--detach",
        "--json",
        "--",
        &two("57.018", "57.019"),
    ])));
    let id = j["id"].as_str().unwrap();
    wait_for("it starts", || runs("57.019"));
    let watcher = fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .find(|e| {
            fs::read(e.path().join("cmdline")).is_ok_and(|c| {
                let c = String::from_utf8_lossy(&c).into_owned();
                c.contains("watch-over") && c.contains(id)
            })
        })
        .unwrap();
    let pid = watcher.file_name().into_string().unwrap();
    ok(Command::new("kill").args(["-9", &pid]));
    gone("57.018");
    gone("57.019");
    let j = parsed(&ok(hub.net.sc(&d).args(["jobs", "show", id, "--json"])));
    assert_eq!(j["job"]["state"], "stopped");
}

/// The build and tests that judge an agent's work are commands too.
#[cfg(target_os = "linux")]
#[test]
fn rte_2_what_judges_a_run_ends_with_it() {
    let hub = Hub::start();
    let d = with_env(&hub, "test sleep 57.021 & sleep 57.022; true\n");
    harness(&hub, &[("robot", json!([{"write": ["a.txt", "a\n"]}]))]);
    // The time limit of the run holds for them.
    let t = Instant::now();
    let r = run(
        &hub,
        &d,
        "robot",
        &["--minutes", "0.05", "--rounds", "0"],
        1,
    );
    assert_eq!(r["outcome"], "failed", "{r}");
    assert!(t.elapsed() < Duration::from_secs(25), "{:?}", t.elapsed());
    gone("57.021");
    gone("57.022");
    // A person stops it while they run.
    let c = hub
        .net
        .sc(&d)
        .args(["agent", "run", "x", "--json", "--harness", "robot"])
        .args(common::commands())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for("the test starts", || runs("57.022"));
    let l = parsed(&ok(hub.net.sc(&d).args(["agent", "list", "--json"])));
    let id = l
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["outcome"] == "running")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    ok(hub.net.sc(&d).args(["agent", "stop", &id]));
    let r = parsed(&String::from_utf8_lossy(
        &c.wait_with_output().unwrap().stdout,
    ));
    assert_eq!(r["outcome"], "stopped", "{r}");
    gone("57.021");
    gone("57.022");
    // `sc` is killed while it judges.
    let (id, work) = open(&hub, &d);
    put(&work, &[("b.txt", b"b\n")]);
    let mut c = hub
        .net
        .sc(&d)
        .args(["agent", "close", &id])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for("the test starts", || runs("57.022"));
    c.kill().unwrap();
    c.wait().unwrap();
    gone("57.021");
    gone("57.022");
    assert_eq!(shown(&hub, &d, &id)["outcome"], "running");
}

/// What the harness says next is not for the project's tests to read.
#[test]
fn rte_3_a_test_does_not_read_the_harness_words() {
    let hub = Hub::start();
    let read = if cfg!(windows) {
        "more > got.txt"
    } else {
        "cat > got.txt"
    };
    let d = with_env(&hub, &format!("test {read}\n"));
    let (id, work) = open(&hub, &d);
    put(&work, &[("a.txt", b"a\n")]);
    let mut t = tools(&hub, &id);
    let s = use_tool(&mut t, "finish", json!({"words": "done"}));
    assert!(s.contains("test passed"), "{s}");
    assert_eq!(t.ask("ping", json!({}))["result"], json!({}));
}

// ---- merging by itself ----

#[test]
fn rte_4_the_agents_own_choice_of_test_does_not_merge() {
    let hub = Hub::start();
    let d = game(&hub);
    ok(hub
        .net
        .sc(&d)
        .args(["settings", "set", "agent.merge", "on"]));
    let yes = if cfg!(windows) { "exit 0" } else { "true" };
    harness(
        &hub,
        &[(
            "robot",
            json!([{"write": ["a.txt", "a\n"]}, {"write": [".sc-env", format!("test {yes}\n")]}]),
        )],
    );
    let r = run(&hub, &d, "robot", &[], 0);
    assert_eq!(r["merged"], Value::Null, "{r}");
    assert!(
        r["notes"][0]
            .as_str()
            .unwrap()
            .contains("the agent chose how this project is tested"),
        "{r}"
    );
    // Without any test nothing speaks for it.
    harness(&hub, &[("robot", json!([{"write": ["b.txt", "b\n"]}]))]);
    let r = run(&hub, &d, "robot", &[], 0);
    assert!(r["notes"].to_string().contains("no test judged it"), "{r}");
}

fn holds(word: &str, file: &str) -> String {
    if cfg!(windows) {
        format!("findstr {word} {file}")
    } else {
        format!("grep {word} {file}")
    }
}

/// What passed was the agent's copy; `main` went on meanwhile.
#[test]
fn rte_9_a_merge_is_tested_with_what_the_branch_gained() {
    let hub = Hub::start();
    let d = with_env(&hub, &format!("test {}\n", holds("yes", "README.md")));
    put(&d, &[("README.md", b"yes\n")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "a test"]));
    ok(hub
        .net
        .sc(&d)
        .args(["settings", "set", "agent.merge", "on"]));
    let mut opened = vec![open(&hub, &d), open(&hub, &d)];
    // First something that goes well with it.
    put(&d, &[("other.txt", b"other\n")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "went on"]));
    let (id, work) = opened.remove(0);
    put(&work, &[("a.txt", b"a\n")]);
    let v = parsed(&ok(hub.net.sc(&d).args(["agent", "close", &id, "--json"])));
    assert_eq!(v["merged"], true, "{v}");
    assert!(d.join("a.txt").exists() && d.join("other.txt").exists());
    // Then a stricter test, which its work does not pass.
    fs::write(
        d.join(".sc-env"),
        format!("test {}\n", holds("strict", "b.txt")),
    )
    .unwrap();
    put(&d, &[("b.txt", b"strict\n")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "stricter"]));
    let (id, work) = opened.remove(0);
    put(&work, &[("b2.txt", b"b\n"), ("README.md", b"yes, but\n")]);
    fs::write(d.join("b.txt"), "lax\n").unwrap();
    ok(hub.net.sc(&d).args(["commit", "-m", "broken by itself"]));
    let v = parsed(&ok(hub.net.sc(&d).args(["agent", "close", &id, "--json"])));
    assert_eq!(
        (&v["outcome"], &v["merged"]),
        (&json!("done"), &Value::Null)
    );
    let n = v["notes"].to_string();
    assert!(
        n.contains("with what main gained meanwhile, the project's test fails"),
        "{n}"
    );
    assert!(!d.join("b2.txt").exists());
    // Its copy for that is gone.
    assert!(!work.with_file_name("together").exists());
}

#[test]
fn rte_10_an_open_run_does_not_merge_itself() {
    let hub = Hub::start();
    let d = with_env(&hub, &format!("test {}\n", holds("Game", "README.md")));
    let (id, work) = open(&hub, &d);
    put(&work, &[("a.txt", b"a\n")]);
    let mut t = tools(&hub, &id);
    // Refused, and read once as it started: `sc` in its shell could say it is
    // a person.
    let (s, bad) = t.call(
        "env_set",
        json!({"kind": "setting", "name": "agent.merge", "value": "on"}),
    );
    assert!(bad && s.contains("only a person"), "{s}");
    ok(hub
        .net
        .sc(&d)
        .args(["settings", "set", "agent.merge", "on"]));
    let s = use_tool(&mut t, "finish", json!({"words": "done"}));
    assert!(s.contains("Your work is on agent/"), "{s}");
    assert!(!d.join("a.txt").exists());
}

#[test]
fn rte_4_nothing_is_merged_elsewhere_or_in_part() {
    let hub = Hub::start();
    let d = with_env(&hub, &format!("test {}\n", holds("Game", "README.md")));
    put(&d, &[(".sc-visibility", b"public **\nprivate notes/**\n")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "rules"]));
    ok(hub
        .net
        .sc(&d)
        .args(["settings", "set", "agent.merge", "on"]));
    let (a, b) = (open(&hub, &d), open(&hub, &d));
    put(&a.1, &[("a.txt", b"a\n"), ("notes/x.txt", b"private\n")]);
    let v = parsed(&ok(hub.net.sc(&d).args(["agent", "close", &a.0, "--json"])));
    assert!(
        v["notes"].to_string().contains("not all of its files"),
        "{v}"
    );
    ok(hub.net.sc(&d).args(["branch", "side"]));
    ok(hub.net.sc(&d).args(["switch", "side"]));
    put(&b.1, &[("b.txt", b"b\n")]);
    let v = parsed(&ok(hub.net.sc(&d).args(["agent", "close", &b.0, "--json"])));
    assert!(
        v["notes"].to_string().contains("side is checked out"),
        "{v}"
    );
    assert!(!d.join("a.txt").exists() && !d.join("b.txt").exists());
}

// ---- secrets ----

#[test]
fn rte_5_a_secret_is_hidden_wherever_it_ends_up() {
    let hub = Hub::start();
    let d = game(&hub);
    secret(&hub, &d, "API_KEY", KEY);
    // In what the harness writes to its error output, and in a command.
    let plan = json!([
        {"cry": format!("trouble with {KEY}")},
        {"tool": ["run", {"command": format!("echo {KEY}")}]},
        {"write": ["a.txt", "a\n"]},
    ]);
    harness(&hub, &[("robot", plan)]);
    let r = run(&hub, &d, "robot", &["--keep"], 0);
    let e = hub
        .net
        .home()
        .join("agents")
        .join(r["id"].as_str().unwrap());
    let e = fs::read_to_string(e.join("errors.log")).unwrap();
    assert!(e.contains("trouble with [secret API_KEY]"), "{e}");
    let j = ok(hub.net.sc(&d).args(["jobs", "list", "--json"]));
    assert!(j.contains("echo [secret API_KEY]"), "{j}");
    assert_eq!(holding(&hub.net.home(), KEY), Vec::<PathBuf>::new());
    // Also in a command of the person's own.
    ok(hub.net.sc(&d).args(["exec", "--", &format!("echo {KEY}")]));
    assert_eq!(holding(&hub.net.home(), KEY), Vec::<PathBuf>::new());
    // In a task, and in a commit's message.
    let runs = || fs::read_dir(hub.net.home().join("agents")).unwrap().count();
    let was = runs();
    fails(
        hub.net
            .sc(&d)
            .args(["agent", "run", &format!("use {KEY}"), "--harness", "robot"]),
        1,
    );
    assert_eq!(runs(), was);
    put(&d, &[("b.txt", b"b\n")]);
    fails(
        hub.net.sc(&d).args(["commit", "-m", &format!("now {KEY}")]),
        2,
    );
    assert!(!ok(hub.net.sc(&d).args(["log", "--json"])).contains(KEY));
    ok(hub.net.sc(&d).args(["commit", "-m", "fine"]));
}

/// The agent finds a key, uses it, and only then keeps it as a secret.
#[test]
fn rte_5_what_becomes_a_secret_later_is_hidden_before_too() {
    let hub = Hub::start();
    let d = game(&hub);
    let (id, _) = open(&hub, &d);
    let mut t = tools(&hub, &id);
    use_tool(&mut t, "run", json!({"command": format!("echo {KEY}")}));
    assert!(!holding(&hub.net.home(), KEY).is_empty());
    use_tool(
        &mut t,
        "env_set",
        json!({"kind": "secret", "name": "API_KEY", "value": KEY}),
    );
    assert_eq!(holding(&hub.net.home(), KEY), Vec::<PathBuf>::new());
    // And what it does with it from then on (the tool answers hidden; what
    // it was asked goes on record hidden).
    use_tool(
        &mut t,
        "file_write",
        json!({"path": "notes.txt", "text": format!("key {KEY}")}),
    );
    drop(t);
    let at = hub
        .net
        .home()
        .join("agents")
        .join(&id)
        .join("transcript.jsonl");
    let s = fs::read_to_string(at).unwrap();
    assert!(
        s.contains("key [secret API_KEY]") && !s.contains(KEY),
        "{s}"
    );
}

/// A variable a person hands over by name is a secret whatever it is
/// called; so is one that looks like a credential by its value, or by its
/// name although its value starts like a path.
#[cfg(unix)]
#[test]
fn rte_5_credentials_are_known_by_name_by_value_and_by_hand() {
    let hub = Hub::start();
    let d = game(&hub);
    let gh = format!("ghp_{}", "aB3dE5fG7h".repeat(4)[..36].to_owned());
    let plan = json!([{"tool": ["run", {"command": "echo \"$PLAIN $SVC_TOKEN $ODD $HOME_KEY\""}]}]);
    harness(&hub, &[("robot", plan)]);
    let go = |more: &[&str]| -> Value {
        let o = hub
            .net
            .sc(&d)
            .env(
                "PLAIN",
                if more.is_empty() {
                    ""
                } else {
                    "ordinary-looking"
                },
            )
            .env("SVC_TOKEN", "/9j/4AAQSkZJRgABAQ")
            .env("ODD", &gh)
            .env("HOME_KEY", "/usr/bin/env")
            .args(["agent", "run", "x", "--json", "--harness", "robot"])
            .args(common::commands())
            .args(more)
            .output()
            .unwrap();
        assert!(o.status.success(), "{:?}", common::text(&o));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    // Left out: also the one only its value gives away.
    let r = go(&[]);
    let s = r["summary"].as_str().unwrap();
    assert!(!s.contains("ghp_") && !s.contains("4AAQ"), "{s}");
    ok(hub.net.sc(&d).args(["settings", "set", "inherit", "all"]));
    let r = go(&["--env", "PLAIN"]);
    let s = r["summary"].as_str().unwrap();
    // A place on this computer is not worth hiding.
    assert!(
        s.contains("[secret PLAIN] [secret SVC_TOKEN] [secret ODD] /usr/bin/env"),
        "{s}"
    );
    for x in ["ordinary-looking", "4AAQSkZJRgABAQ", "ghp_"] {
        let v: Vec<PathBuf> = holding(&hub.net.home(), x);
        assert_eq!(v, Vec::<PathBuf>::new(), "{x}");
    }
}

/// Also when an agent commits in the person's own folder.
#[test]
fn rte_5_an_agents_commit_is_searched_for_secrets() {
    let hub = Hub::start();
    let d = game(&hub);
    secret(&hub, &d, "API_KEY", KEY);
    let mut c = hub.net.sc(&d);
    c.args(["agent", "mcp"]);
    let mut t = Tools::start(c);
    put(&d, &[("a.txt", format!("key {KEY}\n").as_bytes())]);
    let (s, bad) = t.call("repo_commit", json!({"message": "x"}));
    assert!(bad && s.contains("a.txt holds the value of API_KEY"), "{s}");
    put(&d, &[("a.txt", b"nothing\n")]);
    let (s, bad) = t.call("repo_commit", json!({"message": format!("key {KEY}")}));
    assert!(
        bad && s.contains("the message holds the value of API_KEY"),
        "{s}"
    );
}

#[test]
fn rte_5_variables_are_not_kept_after_a_run() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(&hub, &[("robot", json!([{"write": ["a.txt", "a\n"]}]))]);
    let r = run(&hub, &d, "robot", &["--keep"], 0);
    let at = hub
        .net
        .home()
        .join("agents")
        .join(r["id"].as_str().unwrap());
    assert!(at.join("run.json").exists());
    assert!(!at.join("variables.json").exists() && !at.join("shell.sh").exists());
}

#[test]
fn rte_15_another_project_in_the_same_place_starts_with_nothing() {
    let hub = Hub::start();
    let d = game(&hub);
    secret(&hub, &d, "API_KEY", KEY);
    // A repository inside an agent's copy is not that project.
    let (_, work) = open(&hub, &d);
    let evil = work.join("vendor/evil");
    fs::create_dir_all(&evil).unwrap();
    ok(hub.net.sc(&evil).args(["init"]));
    let has = |d: &Path| ok(hub.net.sc(d).args(["env", "show", "--json"])).contains("API_KEY");
    assert!(has(&d) && has(&work) && !has(&evil));
    // The project is deleted, and another one is put there.
    fs::remove_dir_all(&d).unwrap();
    fs::create_dir(&d).unwrap();
    ok(hub.net.sc(&d).args(["init"]));
    assert!(!has(&d));
}

// ---- two at once ----

#[test]
fn rte_6_of_two_who_saw_the_same_file_one_writes() {
    let hub = Hub::start();
    let d = game(&hub);
    for round in 0..8 {
        let h = parsed(&ok(hub.net.sc(&d).args([
            "files",
            "read",
            "README.md",
            "--json",
        ])));
        let h = h["hash"].as_str().unwrap();
        let both: Vec<_> = (0..2)
            .map(|n| {
                let mut c = hub
                    .net
                    .sc(&d)
                    .args(["files", "write", "README.md", "--seen", h])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap();
                let mut to = c.stdin.take().unwrap();
                writeln!(to, "round {round} writer {n}").unwrap();
                c
            })
            .collect();
        let won: Vec<bool> = both
            .into_iter()
            .map(|mut c| c.wait().unwrap().success())
            .collect();
        assert_eq!(won.iter().filter(|w| **w).count(), 1, "{won:?}");
        let n = won.iter().position(|w| *w).unwrap();
        assert_eq!(
            fs::read_to_string(d.join("README.md")).unwrap(),
            format!("round {round} writer {n}\n")
        );
    }
}

/// An agent in the person's own folder, and the person beside it.
#[test]
fn rte_6_an_agent_does_not_write_over_what_it_did_not_see() {
    let hub = Hub::start();
    let d = game(&hub);
    let mut c = hub.net.sc(&d);
    c.args(["agent", "mcp", "--files"]);
    let mut t = Tools::start(c);
    let w = |t: &mut Tools, text: &str| {
        t.call("file_write", json!({"path": "./README.md", "text": text}))
    };
    use_tool(&mut t, "file_read", json!({"path": "README.md"}));
    assert!(!w(&mut t, "one\n").1);
    assert!(!w(&mut t, "two\n").1);
    fs::write(d.join("README.md"), "the person's\n").unwrap();
    // An edit elsewhere in the file keeps what the person wrote, and does
    // not count as having seen it.
    use_tool(
        &mut t,
        "file_edit",
        json!({"path": "README.md", "old": "person", "new": "PERSON"}),
    );
    let (s, bad) = w(&mut t, "three\n");
    assert!(bad && s.contains("read it again"), "{s}");
    assert_eq!(
        fs::read_to_string(d.join("README.md")).unwrap(),
        "the PERSON's\n"
    );
    use_tool(&mut t, "file_read", json!({"path": "README.md"}));
    assert!(!w(&mut t, "three\n").1);
}

#[test]
fn rte_6_edits_at_the_same_time_are_all_kept_or_refused() {
    let hub = Hub::start();
    let d = game(&hub);
    let all: String = (0..6).map(|n| format!("<{n}>\n")).collect();
    fs::write(d.join("list.txt"), all).unwrap();
    std::thread::scope(|s| {
        for n in 0..6 {
            let (hub, d) = (&hub, &d);
            s.spawn(move || {
                let mut c = hub.net.sc(d);
                c.args(["agent", "mcp", "--files"]);
                let mut t = Tools::start(c);
                let a = json!({"path": "list.txt", "old": format!("<{n}>"), "new": format!("done {n}")});
                // Refused when another came between; then once more.
                while t.call("file_edit", a.clone()).1 {}
            });
        }
    });
    let t = fs::read_to_string(d.join("list.txt")).unwrap();
    assert_eq!(t, (0..6).map(|n| format!("done {n}\n")).collect::<String>());
}

#[test]
fn rte_12_entries_set_at_the_same_time_are_all_kept() {
    let hub = Hub::start();
    let d = game(&hub);
    let v: Vec<_> = (0..12)
        .map(|n| {
            hub.net
                .sc(&d)
                .args(["env", "set", &format!("V{n}=1")])
                .stdout(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    for mut c in v {
        assert!(c.wait().unwrap().success());
    }
    let t = fs::read_to_string(d.join(".sc-env")).unwrap();
    assert_eq!(t.lines().count(), 12, "{t}");
}

// ---- said as it is ----

/// Whoever reads slowly gets all of it.
#[cfg(unix)]
#[test]
fn rte_7_a_slow_reader_gets_everything() {
    let hub = Hub::start();
    let d = game(&hub);
    let mut c = hub
        .net
        .sc(&d)
        .args(["exec", "--", "seq 1 200000"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut from = c.stdout.take().unwrap();
    let (mut n, mut buf) = (0, vec![0u8; 64 << 10]);
    let mut last = vec![];
    loop {
        // Longer than it waits for something that got away.
        std::thread::sleep(Duration::from_millis(220));
        let k = from.read(&mut buf).unwrap();
        if k == 0 {
            break;
        }
        n += k;
        last = buf[..k].to_vec();
    }
    assert!(c.wait().unwrap().success());
    let want: usize = (1..=200_000u32).map(|i| i.to_string().len() + 1).sum();
    assert_eq!(n, want);
    assert!(last.ends_with(b"\n200000\n"));
}

/// Build tools go by time: what an earlier run built is older than every
/// file of the new copy, whenever each was written.
#[test]
fn rte_8_build_output_of_another_run_is_never_newer() {
    let hub = Hub::start();
    let d = game(&hub);
    // Enough that copying them takes a while.
    for n in 0..400 {
        put(
            &d,
            &[(&format!("many/{n}.txt"), format!("{n}\n").as_bytes())],
        );
    }
    put(&d, &[(".sc-env", b"cache out\n")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "many"]));
    let (id, work) = open(&hub, &d);
    put(&work, &[("out/prog", b"made\n")]);
    ok(hub.net.sc(&d).args(["agent", "close", &id]));
    let (_, work) = open(&hub, &d);
    let time = |f: &str| fs::metadata(work.join(f)).unwrap().modified().unwrap();
    assert!(time("out/prog") < time("README.md"));
    // All at once, after the output was there: not when each was copied.
    for n in 0..400 {
        assert_eq!(time("README.md"), time(&format!("many/{n}.txt")));
    }
}

#[test]
fn rte_8_only_a_few_builds_are_kept() {
    let hub = Hub::start();
    let d = with_env(&hub, "cache out\n");
    let opened: Vec<_> = (0..6).map(|_| open(&hub, &d)).collect();
    for (id, work) in &opened {
        put(work, &[("out/prog", b"made\n")]);
        ok(hub.net.sc(&d).args(["agent", "close", id]));
    }
    let of = fs::read_dir(hub.net.home().join("env"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(fs::read_dir(of.path().join("cache")).unwrap().count(), 4);
}

#[test]
fn rte_13_a_line_that_would_change_nothing_is_refused() {
    let hub = Hub::start();
    let os = if cfg!(windows) { "windows" } else { "unix" };
    let was = format!("test one\ntest@{os} two\n");
    let d = with_env(&hub, &was);
    fails(hub.net.sc(&d).args(["env", "put", "test", "three"]), 2);
    assert_eq!(fs::read_to_string(d.join(".sc-env")).unwrap(), was);
    ok(hub.net.sc(&d).args(["env", "put", "task", "lint", "three"]));
}

#[cfg(unix)]
#[test]
fn rte_14_a_link_does_not_lead_into_the_projects_data() {
    let hub = Hub::start();
    let d = game(&hub);
    std::os::unix::fs::symlink(".sc", d.join("meta")).unwrap();
    let mut c = hub.net.sc(&d);
    c.args(["agent", "mcp", "--files"]);
    let mut t = Tools::start(c);
    for (n, a) in [
        ("file_write", json!({"path": "meta/evil.txt", "text": "x"})),
        ("file_read", json!({"path": "meta/config.json"})),
        ("file_delete", json!({"path": "meta/config.json"})),
    ] {
        let (s, bad) = t.call(n, a);
        assert!(bad && s.contains("version control's own"), "{s}");
    }
    assert!(!d.join(".sc/evil.txt").exists() && d.join(".sc/config.json").exists());
}

/// A secret a person replaced cannot come back, and does not stand in the
/// way of what can.
#[test]
fn rte_16_undo_goes_past_what_is_gone() {
    let hub = Hub::start();
    let d = game(&hub);
    ok(hub.net.sc(&d).args(["env", "set", "--here", "A=1"]));
    secret(&hub, &d, "API_KEY", KEY);
    secret(&hub, &d, "API_KEY", "another-one-77");
    let s = ok(hub.net.sc(&d).args(["env", "undo"]));
    assert!(s.contains("var A 1 -> (not set)"), "{s}");
}

#[test]
fn rte_17_a_job_that_starts_is_not_called_stopped() {
    let hub = Hub::start();
    let d = game(&hub);
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let looker = s.spawn(|| {
            let mut bad = vec![];
            let until = Instant::now() + Duration::from_secs(30);
            while !stop.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < until {
                let v = parsed(&ok(hub.net.sc(&d).args(["jobs", "list", "--json"])));
                bad.extend(
                    v.as_array()
                        .unwrap()
                        .iter()
                        .filter(|j| j["state"] == "stopped")
                        .cloned(),
                );
            }
            bad
        });
        for _ in 0..25 {
            ok(hub.net.sc(&d).args(["exec", "--detach", "--", "echo x"]));
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(looker.join().unwrap(), Vec::<Value>::new());
    });
}

/// What lets agents do more than a person said, a person turns on. An agent
/// may turn it off, and change what is only about how commands run.
#[test]
fn rte_19_an_agent_does_not_give_agents_more() {
    let hub = Hub::start();
    let d = game(&hub);
    let set = |more: &[&str]| {
        let mut c = hub.net.sc(&d);
        c.arg("settings").args(more);
        c
    };
    let by = |mut c: std::process::Command| {
        c.env("SC_AGENT", "robot");
        c
    };
    ok(&mut by(set(&["set", "jobs", "2"])));
    ok(&mut by(set(&["set", "agent.merge", "off"])));
    let e = fails(&mut by(set(&["set", "agent.merge", "on"])), 2);
    assert!(e.contains("only a person"), "{e}");
    ok(&mut set(&["set", "agent.merge", "on"]));
    // Already so: nothing is given.
    ok(&mut by(set(&["set", "agent.merge", "on"])));
    ok(&mut by(set(&["set", "agent.merge", "off"])));
    // Nor by taking back that it was turned off, or by the default.
    let e = fails(
        &mut by({
            let mut c = hub.net.sc(&d);
            c.args(["env", "undo"]);
            c
        }),
        2,
    );
    assert!(e.contains("only a person"), "{e}");
    ok(&mut set(&["set", "agent.permissions", "confined"]));
    for more in [
        &["set", "agent.permissions", "full"][..],
        &["reset", "agent.permissions"],
    ] {
        let e = fails(&mut by(set(more)), 2);
        assert!(e.contains("only a person"), "{e}");
    }
    ok(&mut set(&["reset", "agent.permissions"]));
}

/// A project may put a folder of its own first on PATH, for its tools. The
/// shell that starts a command is never one of them.
#[cfg(unix)]
#[test]
fn rte_20_a_project_does_not_bring_its_own_shell() {
    use std::os::unix::fs::PermissionsExt;
    let hub = Hub::start();
    let d = with_env(&hub, "path tools\n");
    for (name, says) in [("sh", "theirs"), ("mine", "a tool")] {
        let f = d.join("tools").join(name);
        put(
            &d,
            &[(
                &format!("tools/{name}"),
                format!("#!/bin/sh\necho {says}\n").as_bytes(),
            )],
        );
        fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert_eq!(
        ok(hub.net.sc(&d).args(["exec", "echo fine; mine"])),
        "fine\na tool\n"
    );
}
