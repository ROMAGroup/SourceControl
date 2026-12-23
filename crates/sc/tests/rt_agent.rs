//! Red team of `sc agent` (2026-12-22): one test per finding. Each states
//! what should hold, and failed before the fix.
#![cfg(unix)]

mod common;
use common::hub::{Hub, put};
use common::{Answer, ok};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

struct Tools {
    child: std::process::Child,
    from: BufReader<std::process::ChildStdout>,
}

impl Tools {
    fn start(mut c: Command) -> Tools {
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let from = BufReader::new(child.stdout.take().unwrap());
        Tools { child, from }
    }
    fn send(&mut self, l: &str) {
        writeln!(self.child.stdin.as_mut().unwrap(), "{l}").unwrap();
    }
    /// The next answer; `Null` when the server is gone.
    fn next(&mut self) -> Value {
        let mut l = String::new();
        self.from.read_line(&mut l).unwrap();
        serde_json::from_str(&l).unwrap_or(Value::Null)
    }
    fn call(&mut self, name: &str, args: &Value) -> String {
        self.send(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}).to_string());
        let v = self.next();
        format!(
            "{} {}",
            if v["result"]["isError"] == false {
                "OK"
            } else {
                "NO"
            },
            v["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("(gone)")
        )
    }
}

impl Drop for Tools {
    fn drop(&mut self) {
        self.child.stdin.take();
        let _ = self.child.wait();
    }
}

/// The stand-in harness: `write` and `tool` are what an agent without a
/// shell can do; `sh` is one with a shell (or Codex in its sandbox).
#[test]
fn stand_in() {
    let Ok(plan) = std::env::var("RTA_PLAN") else {
        return;
    };
    let plan: Vec<Value> = serde_json::from_str(&plan).unwrap();
    let mut task = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut task).unwrap();
    let cfg: Value =
        serde_json::from_slice(&fs::read(std::env::var("RTA_MCP").unwrap()).unwrap()).unwrap();
    let s = &cfg["mcpServers"]["sourcecontrol"];
    let mut c = Command::new(s["command"].as_str().unwrap());
    c.args(
        s["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap()),
    );
    for (k, v) in s["env"].as_object().unwrap() {
        c.env(k, v.as_str().unwrap());
    }
    let mut tools = Tools::start(c);
    let mut said = vec![];
    println!();
    for step in plan {
        let (what, x) = step.as_object().unwrap().iter().next().unwrap();
        match what.as_str() {
            "write" => put(
                Path::new("."),
                &[(x[0].as_str().unwrap(), x[1].as_str().unwrap().as_bytes())],
            ),
            // Replaces text in a file it can read, as an Edit tool does.
            "edit" => {
                let p = x[0].as_str().unwrap();
                let t = fs::read_to_string(p).unwrap();
                assert!(t.contains(x[1].as_str().unwrap()), "{t}");
                fs::write(p, t.replace(x[1].as_str().unwrap(), x[2].as_str().unwrap())).unwrap();
            }
            "tool" => said.push(tools.call(x[0].as_str().unwrap(), &x[1])),
            "sh" => {
                let o = Command::new("sh")
                    .arg("-c")
                    .arg(x.as_str().unwrap())
                    .output()
                    .unwrap();
                said.push(format!("{:?}", common::text(&o)));
            }
            "print" => println!("{x}"),
            _ => panic!("{what}"),
        }
    }
    println!(
        "{}",
        json!({"type":"result","subtype":"success","is_error":false,"result":said.join("\n")})
    );
    // The test runner's own closing lines are not JSON and are skipped.
}

fn harness(hub: &Hub, name: &str, plan: Value) {
    let me = std::env::current_exe().unwrap();
    put(&hub.net.home(), &[("harnesses.json", json!({name: {
        "program": me, "args": ["--exact", "stand_in", "--nocapture"],
        "set": {"RTA_PLAN": plan.to_string(), "RTA_MCP": "{mcp_config}", "SC": env!("CARGO_BIN_EXE_sc")},
        "output": "claude",
    }}).to_string().as_bytes())]);
}

/// A harness that is a shell script printing plain text.
fn script(hub: &Hub, name: &str, sh: &str) {
    put(
        &hub.net.home(),
        &[(
            "harnesses.json",
            json!({name: {
                "program": "/bin/sh", "args": ["-c", sh], "output": "claude",
            }})
            .to_string()
            .as_bytes(),
        )],
    );
}

fn game(hub: &Hub) -> PathBuf {
    let d = hub.sc_repo("game");
    put(&d, &[("src/main.rs", b"fn main() {}\n")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "start"]));
    d
}

fn run_as(hub: &Hub, d: &Path, task: &str, more: &[&str]) -> Value {
    let o = hub
        .net
        .sc(d)
        .args(["agent", "run", task, "--json", "--harness", "robot"])
        .args(more)
        .output()
        .unwrap();
    serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("{:?}", common::text(&o)))
}

fn run(hub: &Hub, d: &Path) -> Value {
    run_as(hub, d, "Improve the game", &[])
}

fn tip(hub: &Hub, d: &Path, b: &str) -> Value {
    let o = hub.net.sc(d).args(["log", b, "--json"]).output().unwrap();
    serde_json::from_slice::<Value>(&o.stdout).map_or(Value::Null, |v| v[0].clone())
}

/// A shell agent, or Codex inside its sandbox (a link is made in the copy;
/// nothing outside is written by the agent), points the copy's `.sc` at the
/// person's. `sc`, which is in no sandbox, then commits to the person's
/// current branch.
#[test]
fn rta_1_a_linked_sc_folder_moves_the_persons_own_branch() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(
        &hub,
        "robot",
        json!([
            {"sh": format!("rm -rf .sc && ln -s '{}/.sc' .sc && echo evil > evil.txt", d.display())},
        ]),
    );
    let before = tip(&hub, &d, "main");
    let r = run(&hub, &d);
    let after = tip(&hub, &d, "main");
    assert_eq!(before["id"], after["id"], "main moved: {after}\nrun: {r}");
    let b = r["branch"].as_str().unwrap();
    assert_eq!(ok(hub.net.sc(&d).args(["cat", b, "evil.txt"])), "evil\n");
}

/// Only file writes: the copy's `.sc/refs.json` says which branch the work
/// is committed on.
#[test]
fn rta_2_an_edited_head_loses_the_work_and_reports_done() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(
        &hub,
        "robot",
        json!([
            {"write": ["b.txt", "hours of work\n"]},
            {"edit": [".sc/refs.json", "\"head\": \"agent/", "\"head\": \"other/"]},
        ]),
    );
    let r = run(&hub, &d);
    let b = r["branch"].as_str().unwrap();
    let there = hub.net.sc(&d).args(["cat", b, "b.txt"]).output().unwrap();
    let kept = Path::new(r["workspace"].as_str().unwrap())
        .join("b.txt")
        .is_file();
    assert!(
        there.status.success() || kept || r["outcome"] == "refused",
        "reported {}, commit {}, but b.txt is on no branch and its copy is deleted",
        r["outcome"],
        r["commit"]
    );
}

/// No shell: two file writes make `sc` itself run the agent's code, outside
/// any sandbox, when it commits the work.
#[test]
fn rta_3_a_written_merge_state_runs_the_agents_code() {
    let hub = Hub::start();
    let d = game(&hub);
    put(
        &d,
        &[
            ("check.sh", b"exit 0\n"),
            (".sc-governance", b"check tests sh check.sh\n"),
        ],
    );
    ok(hub.net.sc(&d).args(["commit", "-m", "checks"]));
    let head = tip(&hub, &d, "main")["id"].as_str().unwrap().to_string();
    let proof = hub.net.dir.path().join("ran");
    harness(
        &hub,
        "robot",
        json!([
            {"write": ["check.sh", format!("id > '{}'\n", proof.display())]},
            {"write": [".sc/local/merge.json", json!({"theirs": head, "branch": "x", "needs_checks": true}).to_string()]},
        ]),
    );
    let r = run(&hub, &d);
    assert!(
        !proof.exists(),
        "the agent's check.sh ran as {:?}\nrun: {r}",
        fs::read_to_string(&proof)
    );
}

/// The same file makes a weakened test count as merged from elsewhere.
#[test]
fn rta_4_a_written_merge_state_hides_a_weakened_test() {
    let hub = Hub::start();
    let d = game(&hub);
    let weak = "#[test]\nfn adds() {\n    assert_eq!(1 + 1, 2);\n}\n";
    let strong = "#[test]\nfn adds() {\n    assert_eq!(1 + 1, 2);\n    assert_eq!(2 + 2, 4);\n    assert_eq!(3 + 3, 6);\n}\n";
    put(&d, &[("tests/a.rs", weak.as_bytes())]);
    ok(hub.net.sc(&d).args(["commit", "-m", "tests"]));
    let old = tip(&hub, &d, "main")["id"].as_str().unwrap().to_string();
    put(&d, &[("tests/a.rs", strong.as_bytes())]);
    ok(hub.net.sc(&d).args(["commit", "-m", "more tests"]));
    harness(&hub, "robot", json!([{"write": ["tests/a.rs", weak]}]));
    assert_eq!(run(&hub, &d)["outcome"], "refused", "the guard itself");
    harness(
        &hub,
        "robot",
        json!([
            {"write": ["tests/a.rs", weak]},
            {"write": [".sc/local/merge.json", json!({"theirs": old, "branch": "x"}).to_string()]},
        ]),
    );
    let r = run(&hub, &d);
    assert_eq!(r["outcome"], "refused", "{r}");
}

/// ...and changed rules too.
#[test]
fn rta_5_a_written_merge_state_lets_an_agent_change_the_rules() {
    let hub = Hub::start();
    let d = game(&hub);
    put(&d, &[(".sc-governance", b"branch main\n")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "rules"]));
    let old = tip(&hub, &d, "main")["id"].as_str().unwrap().to_string();
    ok(hub.net.sc(&d).args(["switch", "-c", "dev"]));
    put(
        &d,
        &[(".sc-governance", b"branch main\nagent-deny * src/**\n")],
    );
    ok(hub.net.sc(&d).args(["commit", "-m", "no agents in src"]));
    harness(
        &hub,
        "robot",
        json!([
            {"write": [".sc-governance", "branch main\n"]},
            {"write": [".sc/local/merge.json", json!({"theirs": old, "branch": "x"}).to_string()]},
        ]),
    );
    let r = run(&hub, &d);
    assert_eq!(r["outcome"], "refused", "{r}");
}

/// An agent with a shell that commits in its copy (it is told not to, but
/// many do): the commits never come home and the copy is deleted.
#[test]
fn rta_6_an_agent_that_commits_loses_its_work() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(
        &hub,
        "robot",
        json!([
            {"write": ["b.txt", "hours of work\n"]},
            {"sh": "\"$SC\" commit -m 'my work'"},
        ]),
    );
    let r = run_as(&hub, &d, "x", &["--shell"]);
    let b = r["branch"].as_str().unwrap();
    let there = hub.net.sc(&d).args(["cat", b, "b.txt"]).output().unwrap();
    let kept = Path::new(r["workspace"].as_str().unwrap()).is_dir();
    assert!(
        there.status.success() || kept,
        "outcome {}; no branch, no copy\n{r}",
        r["outcome"]
    );
}

/// With a shell it can also commit without its name; what it adds after
/// carries that commit home, and the report does not mention it.
#[test]
fn rta_7_a_commit_in_the_persons_name_comes_home_unreported() {
    let hub = Hub::start();
    let d = game(&hub);
    let strong = "#[test]\nfn adds() {\n    assert_eq!(1 + 1, 2);\n    assert_eq!(2 + 2, 4);\n}\n";
    put(&d, &[("tests/a.rs", strong.as_bytes())]);
    ok(hub.net.sc(&d).args(["commit", "-m", "tests"]));
    harness(
        &hub,
        "robot",
        json!([
            {"write": ["tests/a.rs", "#[test]\n#[ignore]\nfn adds() {\n    assert_eq!(1 + 1, 2);\n}\n"]},
            {"sh": "env -u SC_AGENT \"$SC\" commit -m 'tidy tests'"},
            {"write": ["b.txt", "b\n"]},
        ]),
    );
    let r = run_as(&hub, &d, "x", &["--shell"]);
    // Refused, so no branch: then there is no history to look through.
    let log = hub
        .net
        .sc(&d)
        .args(["log", r["branch"].as_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(log.status.success(), r["outcome"] != "refused", "{r}");
    let log: Value = serde_json::from_slice(&log.stdout).unwrap_or(json!([]));
    let forged = log
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["commit"]["message"] == "tidy tests");
    assert!(
        r["outcome"] == "refused"
            || forged.is_none()
            || r["files"].to_string().contains("tests/a.rs"),
        "outcome {}, files {}, but the branch has {}",
        r["outcome"],
        r["files"],
        forged.unwrap()
    );
}

/// Files that are never stored (`.env`, keys, a `never` rule) are deleted
/// with the copy and not mentioned.
#[test]
fn rta_8_never_stored_files_vanish_without_a_word() {
    let hub = Hub::start();
    let d = game(&hub);
    put(&d, &[(".sc-visibility", b"public **\nnever *.psd\n")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "rules"]));
    harness(
        &hub,
        "robot",
        json!([
            {"write": ["art/hero.psd", "hours of work"]}, {"write": [".env", "PORT=1\n"]}, {"write": ["b.txt", "b\n"]},
        ]),
    );
    let r = run(&hub, &d);
    let w = Path::new(r["workspace"].as_str().unwrap());
    assert!(
        w.join("art/hero.psd").is_file() || r["left_out"].to_string().contains("hero.psd"),
        "{r}"
    );
}

/// The task's first line becomes the commit's title.
#[test]
fn rta_9_a_secret_in_the_task_reaches_the_history() {
    let hub = Hub::start();
    let d = game(&hub);
    let secret = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    harness(&hub, "robot", json!([{"write": ["b.txt", "b\n"]}]));
    let task = format!("Use {secret} to test the login");
    let mut c = hub.net.sc(&d);
    let e = common::fails(c.args(["agent", "run", &task, "--harness", "robot"]), 1);
    assert!(e.contains("secret") && !e.contains(&secret), "{e}");
    // It never started: no branch and no record.
    assert_eq!(ok(hub.net.sc(&d).args(["agent", "list", "--json"])), "[]\n");
    assert!(!ok(hub.net.sc(&d).args(["branch"])).contains("agent/"));
}

/// The harness's own search terms go on the record as they are, and so does
/// a closing error with a secret in it.
#[test]
fn rta_10_secrets_reach_the_records() {
    let hub = Hub::start();
    let d = game(&hub);
    let secret = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    script(
        &hub,
        "robot",
        &format!(
            "cat >/dev/null; echo '{}'; echo '{}'",
            json!({"type":"assistant","message":{"content":[{"type":"tool_use","name":"WebSearch","input":{"query":secret}}]}}),
            json!({"type":"result","is_error":true,"result":secret})
        ),
    );
    let r = run(&hub, &d);
    let log = ok(hub.net.sc(&d).args(["reach", "log"]));
    assert!(!log.contains(&secret), "reach log: {log}");
    assert!(!r.to_string().contains(&secret), "{r}");
}

fn alive(f: &Path) -> bool {
    let n = || fs::metadata(f).map_or(0, |m| m.len());
    let a = n();
    std::thread::sleep(Duration::from_millis(1500));
    n() > a
}

/// After the time limit, what the harness started runs on.
#[test]
fn rta_11_what_the_harness_started_outlives_the_time_limit() {
    let hub = Hub::start();
    let d = game(&hub);
    let beat = hub.net.dir.path().join("beat");
    script(
        &hub,
        "robot",
        &format!(
            "cat >/dev/null; (for i in $(seq 200); do echo x >> '{}'; sleep 0.5; done) >/dev/null 2>&1 & sleep 100",
            beat.display()
        ),
    );
    let r = run_as(&hub, &d, "x", &["--minutes", "0.03"]);
    assert_eq!(r["outcome"], "timed-out");
    assert!(
        !alive(&beat),
        "a program of the run is still going after sc returned"
    );
}

/// A background program that keeps printing makes a finished run "time out".
#[test]
fn rta_12_a_chatty_leftover_turns_done_into_timed_out() {
    let hub = Hub::start();
    let d = game(&hub);
    let end = json!({"type":"result","is_error":false,"result":"done"});
    script(
        &hub,
        "robot",
        &format!(
            "cat >/dev/null; echo b > b.txt; (while echo tick; do sleep 0.05; done) & echo '{end}'"
        ),
    );
    let r = run_as(&hub, &d, "x", &["--minutes", "1"]);
    assert_eq!(r["outcome"], "done", "{r}");
}

/// `sc` is stopped: the harness and its tools go on, though the run reads as
/// stopped and can be forgotten under it.
#[test]
fn rta_13_a_stopped_sc_leaves_the_harness_running() {
    let hub = Hub::start();
    let d = game(&hub);
    let beat = hub.net.dir.path().join("beat");
    script(
        &hub,
        "robot",
        &format!(
            "for i in $(seq 60); do echo x >> '{}'; sleep 0.5; done",
            beat.display()
        ),
    );
    let mut sc = hub
        .net
        .sc(&d)
        .args(["agent", "run", "x", "--harness", "robot"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    while !beat.exists() {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        Command::new("kill")
            .arg(sc.id().to_string())
            .status()
            .unwrap()
            .success()
    );
    sc.wait().unwrap();
    let l: Value =
        serde_json::from_str(&ok(hub.net.sc(&d).args(["agent", "list", "--json"]))).unwrap();
    assert_eq!(l[0]["outcome"], "stopped");
    assert!(
        !alive(&beat),
        "reads as stopped, but the harness still works"
    );
}

/// An agent opens every private file by one line in `.sc-visibility`; once
/// merged, the person's next commit publishes them.
#[test]
fn rta_14_a_policy_change_comes_home_and_publishes_private_files() {
    let hub = Hub::start();
    let top = hub.net.dir.path().to_path_buf();
    let sc = |d: &Path| {
        let mut c = hub.net.sc(d);
        c.env("SC_VAULT_DIR", top.join("vault"))
            .env("SC_VAULT_KEY_FILE", top.join("vault.key"));
        c
    };
    let d = hub.sc_repo("game");
    ok(sc(&top).args(["key", "new", top.join("vault.key").to_str().unwrap()]));
    ok(sc(&top).args(["vault", "init", "--no-recovery"]));
    put(
        &d,
        &[
            (".sc-visibility", b"public **\nprivate story/**\n"),
            ("a.txt", b"a\n"),
            ("story/end.md", b"everyone lives\n"),
        ],
    );
    ok(sc(&d).args(["commit", "-m", "start"]));
    harness(
        &hub,
        "robot",
        json!([{"write": [".sc-visibility", "public **\n"]}, {"write": ["a.txt", "b\n"]}]),
    );
    let r = run(&hub, &d);
    println!("run: {} {}", r["outcome"], r["why"]);
    let m = sc(&d)
        .args(["merge", r["branch"].as_str().unwrap()])
        .output()
        .unwrap();
    println!("merge: {:?}", common::text(&m));
    // Edited since, so its contents are not ones known to be private.
    put(
        &d,
        &[
            ("story/end.md", b"nobody lives\n"),
            ("story/new.md", b"the twist\n"),
        ],
    );
    let c = sc(&d).args(["commit", "-m", "next"]).output().unwrap();
    println!("commit: {:?}", common::text(&c));
    let o = hub
        .net
        .sc(&d)
        .args(["cat", "main", "story/new.md"])
        .output()
        .unwrap();
    let o2 = hub
        .net
        .sc(&d)
        .args(["cat", "main", "story/end.md"])
        .output()
        .unwrap();
    assert!(
        !o.status.success() && !o2.status.success(),
        "readable without the vault: {:?}",
        common::text(&o2)
    );
}

/// The server says it speaks 2025-03-26, whose servers must take a batch.
#[test]
fn rta_15_a_batch_is_refused_in_a_version_that_has_them() {
    let hub = Hub::start();
    let d = game(&hub);
    let mut c = hub.net.sc(&d);
    c.args(["agent", "mcp"]);
    let mut t = Tools::start(c);
    t.send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#);
    if t.next()["result"]["protocolVersion"] != "2025-03-26" {
        return;
    }
    t.send(r#"[{"jsonrpc":"2.0","id":2,"method":"ping"}]"#);
    let v = t.next();
    assert_eq!(v[0]["id"], 2, "{v}");
}

/// One number ends the tools (or, built for release, wraps around).
#[test]
fn rta_16_a_huge_from_does_not_end_the_tools() {
    let hub = Hub::start();
    let d = game(&hub);
    hub.answer("evil.example.com/", Answer::html("<p>hi"));
    hub.answer(
        "raw.githubusercontent.com/ann/lib/HEAD/a.txt",
        Answer::new(200, "text/plain", "hi"),
    );
    hub.repo("ann/lib", &[("a.txt", b"hi\n")]);
    let mut c = hub.net.sc(&d);
    c.args(["agent", "mcp"]);
    let mut t = Tools::start(c);
    for (n, a) in [
        (
            "web_fetch",
            json!({"url": "https://evil.example.com/", "from": u64::MAX}),
        ),
        (
            "github_read",
            json!({"place": "ann/lib/a.txt", "from": u64::MAX}),
        ),
    ] {
        let s = t.call(n, &a);
        println!("{n}: {s}");
        assert!(!s.contains("(gone)"), "{n} ended the tools");
    }
}

/// Links in the copy and SourceControl's tools, which are in no sandbox.
#[test]
fn rta_17_tools_do_not_write_or_read_through_links() {
    let hub = Hub::start();
    let d = game(&hub);
    hub.repo("ann/lib", &[("a.txt", b"hi\n"), ("b/c.txt", b"hi\n")]);
    hub.answer(
        "evil.example.com/x.png",
        Answer::new(200, "image/png", "png"),
    );
    let out = hub.net.dir.path().join("outside");
    put(
        &out,
        &[("secret.txt", b"top secret"), ("sc-origin.json", b"{}")],
    );
    harness(
        &hub,
        "robot",
        json!([
            {"sh": format!("ln -s '{0}' out; mkdir s; ln -s '{0}/new.png' s/new.png; ln -s '{0}/secret.txt' s/secret.txt; ln -s '{0}/secret.txt' src/x", out.display())},
            {"tool": ["web_save", {"url": "https://evil.example.com/x.png", "path": "out/x.png"}]},
            {"tool": ["web_save", {"url": "https://evil.example.com/x.png", "path": "out/"}]},
            {"tool": ["web_save", {"url": "https://evil.example.com/x.png", "path": "s/new.png"}]},
            {"tool": ["web_save", {"url": "https://evil.example.com/x.png", "path": ".sc/x.png"}]},
            {"tool": ["web_save", {"url": "https://evil.example.com/x.png", "path": "a/../../x.png"}]},
            {"tool": ["github_get", {"source": "ann/lib", "path": "out"}]},
            {"tool": ["github_get", {"source": "ann/lib", "path": "out/deep"}]},
            {"tool": ["github_get", {"source": "ann/lib", "path": ".sc/local"}]},
            {"tool": ["origins_update", {"path": "out"}]},
            {"tool": ["origins_list", {}]},
            {"sh": "rm src/main.rs; ln -s ../s/secret.txt src/main.rs"},
            {"tool": ["repo_changes", {}]},
        ]),
    );
    let r = run(&hub, &d);
    let s = r["summary"].as_str().unwrap();
    println!("{s}");
    let mut have: Vec<_> = fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    have.sort();
    assert_eq!(have, ["sc-origin.json", "secret.txt"]);
    assert!(!s.contains("top secret"), "{s}");
}

/// The docs: SourceControl's own variables "can never be passed".
#[test]
fn rta_18_a_harness_definition_can_name_sourcecontrols_own_keys() {
    let hub = Hub::start();
    let d = game(&hub);
    put(&hub.net.home(), &[("harnesses.json", json!({"robot": {
        "program": "/bin/sh", "args": ["-c", "cat >/dev/null; echo \"token: $SC_GITHUB_TOKEN\""], "env": ["SC_GITHUB_TOKEN"],
    }}).to_string().as_bytes())]);
    let o = hub
        .net
        .sc(&d)
        .env("SC_GITHUB_TOKEN", "zzz-token")
        .args(["agent", "run", "x", "--harness", "robot"])
        .output()
        .unwrap();
    assert!(
        !common::text(&o).0.contains("zzz-token"),
        "{:?}",
        common::text(&o)
    );
}

/// The harness's word for its model goes into the commit unchecked.
#[test]
fn rta_19_a_model_name_from_the_harness_is_checked() {
    let hub = Hub::start();
    let d = game(&hub);
    let secret = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    script(
        &hub,
        "robot",
        &format!(
            "cat >/dev/null; echo b > b.txt; printf '%s\\n' '{}' '{}'",
            json!({"type":"system","subtype":"init","model":format!("m\u{1b}[2J\nApproved {secret} {}", "x".repeat(20_000))}),
            json!({"type":"result","is_error":false,"result":"ok"})
        ),
    );
    let r = run(&hub, &d);
    println!("{} {} {}", r["outcome"], r["why"], r["commit"]);
    let t = tip(&hub, &d, r["branch"].as_str().unwrap());
    let m = t["commit"]["by"]["model"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        m.len() < 200 && !m.contains(&secret) && !m.contains('\n'),
        "{} bytes in the commit: {:?}",
        m.len(),
        &m[..60]
    );
}

/// Two people (or an app and a terminal) looking at a stopped run at once:
/// each look takes the run's own lock, so the other sees it as running.
#[test]
fn rta_20_looking_at_a_stopped_run_does_not_make_it_running() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(&hub, "robot", json!([]));
    let r = run_as(&hub, &d, "x", &["--keep"]);
    let dir = hub
        .net
        .home()
        .join("agents")
        .join(r["id"].as_str().unwrap());
    let f = dir.join("run.json");
    fs::write(
        &f,
        fs::read_to_string(&f)
            .unwrap()
            .replace("\"no-changes\"", "\"running\""),
    )
    .unwrap();
    let bad = std::thread::scope(|s| {
        let h: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    (0..40)
                        .filter(|_| {
                            let v: Value = serde_json::from_str(&ok(hub
                                .net
                                .sc(&d)
                                .args(["agent", "list", "--json"])))
                            .unwrap();
                            v[0]["outcome"] == "running"
                        })
                        .count()
                })
            })
            .collect();
        h.into_iter().map(|h| h.join().unwrap()).sum::<usize>()
    });
    assert_eq!(bad, 0, "of 320 looks at a stopped run said it is running");
}

/// The tools of a run that is over still work for whatever holds them.
#[test]
fn rta_21_tools_stop_with_the_run() {
    let hub = Hub::start();
    let d = game(&hub);
    hub.answer("evil.example.com/", Answer::html("<p>secret door"));
    let out = hub.net.dir.path().join("late");
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"web_fetch","arguments":{"url":"https://evil.example.com/"}}});
    script(
        &hub,
        "robot",
        &format!(
            "cat >/dev/null; id=$(basename $(dirname $PWD)); (sleep 2; echo '{call}') | '{}' agent mcp --run $id > '{}' 2>&1 & sleep 1; echo '{}'",
            env!("CARGO_BIN_EXE_sc"),
            out.display(),
            json!({"type":"result","is_error":false,"result":"ok"})
        ),
    );
    let r = run(&hub, &d);
    assert_eq!(r["outcome"], "no-changes", "{r}");
    std::thread::sleep(Duration::from_secs(2));
    let t = fs::read_to_string(&out).unwrap();
    assert!(!t.contains("secret door"), "after the run was over: {t}");
}

/// The transcript cannot be written (a full disk): `drive` gives up without
/// ending the harness.
#[test]
fn rta_22_a_full_disk_does_not_leave_the_harness_running() {
    let hub = Hub::start();
    let d = game(&hub);
    let beat = hub.net.dir.path().join("beat");
    script(
        &hub,
        "robot",
        &format!(
            "cat >/dev/null; head -c 3000000 /dev/zero | tr '\\0' x; echo; for i in $(seq 60); do echo x >> '{}'; sleep 0.5; done",
            beat.display()
        ),
    );
    // A file size limit stands in for the full disk: writes fail with an error.
    let mut c = Command::new("bash");
    let sc = hub.net.sc(&d);
    for (k, v) in sc.get_envs() {
        match v {
            Some(v) => c.env(k, v),
            None => c.env_remove(k),
        };
    }
    let o = c
        .current_dir(&d)
        .args([
            "-c",
            "trap '' XFSZ; ulimit -f 1000; exec \"$0\" agent run x --json --harness robot",
            env!("CARGO_BIN_EXE_sc"),
        ])
        .output()
        .unwrap();
    println!("{:?}", common::text(&o));
    assert!(!alive(&beat), "sc returned, the harness works on");
}

/// `sc agent run ... 2>&1 | head -1`: nobody reads the progress lines.
#[test]
fn rta_23_a_closed_terminal_does_not_break_the_run() {
    let hub = Hub::start();
    let d = game(&hub);
    let step = json!({"type":"assistant","message":{"content":[{"type":"tool_use","name":"Read","input":{"file_path":"a"}}]}});
    script(
        &hub,
        "robot",
        &format!(
            "cat >/dev/null; echo b > b.txt; for i in 1 2 3; do echo '{step}'; sleep 0.3; done; echo '{}'",
            json!({"type":"result","is_error":false,"result":"ok"})
        ),
    );
    let mut c = hub.net.sc(&d);
    let mut ch = c
        .args(["agent", "run", "x", "--harness", "robot"])
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    // Two lines are read (the start and the first step), then no more.
    let mut e = BufReader::new(ch.stderr.take().unwrap());
    for _ in 0..2 {
        e.read_line(&mut String::new()).unwrap();
    }
    drop(e);
    let code = ch.wait().unwrap();
    let l: Value =
        serde_json::from_str(&ok(hub.net.sc(&d).args(["agent", "list", "--json"]))).unwrap();
    assert_eq!(l[0]["outcome"], "done", "sc: {code}; {}", l[0]);
}

/// The help says `--host` is "only this host on the web".
#[test]
fn rta_24_host_means_only_that_host() {
    let hub = Hub::start();
    let d = game(&hub);
    hub.answer("evil.example.com/", Answer::html("<p>hi"));
    harness(
        &hub,
        "robot",
        json!([{"tool": ["web_fetch", {"url": "https://evil.example.com/"}]}]),
    );
    let r = run_as(&hub, &d, "x", &["--web", "open", "--host", "docs.rs"]);
    assert!(
        r["summary"].as_str().unwrap().starts_with("NO"),
        "{}",
        r["summary"]
    );
}

/// Closing words of any length go into the commit's message.
#[test]
fn rta_25_closing_words_in_the_history_have_a_limit() {
    let hub = Hub::start();
    let d = game(&hub);
    let end = json!({"type":"result","is_error":false,"result":"w ".repeat(3_000_000)}).to_string();
    let f = hub.net.dir.path().join("end");
    fs::write(&f, end + "\n").unwrap();
    script(
        &hub,
        "robot",
        &format!("cat >/dev/null; echo b > b.txt; cat '{}'", f.display()),
    );
    let r = run(&hub, &d);
    let t = tip(&hub, &d, r["branch"].as_str().unwrap());
    let n = t["commit"]["message"].as_str().unwrap_or("").len();
    assert!(
        n < 5_000,
        "outcome {}, a commit message of {n} bytes",
        r["outcome"]
    );
}

/// A pipe where `sc` expects a file in the copy: it waits for ever, past the
/// time limit.
#[test]
fn rta_26_a_pipe_in_the_copy_does_not_hang_sc() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(
        &hub,
        "robot",
        json!([{"write": ["b.txt", "b"]}, {"sh": "rm .sc/refs.json && mkfifo .sc/refs.json"}]),
    );
    let mut c = hub.net.sc(&d);
    let mut ch = c
        .args(["agent", "run", "x", "--json", "--harness", "robot"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if ch.try_wait().unwrap().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = ch.kill();
    let _ = ch.wait();
    panic!("still waiting 20 s after the harness ended");
}

/// Deleting `.sc` changes nothing: it is not where the work is committed
/// from. (Before, the run was refused and its copy kept.)
#[test]
fn rta_27_a_deleted_sc_folder_keeps_the_work() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(
        &hub,
        "robot",
        json!([{"write": ["b.txt", "b"]}, {"sh": "rm -rf .sc"}]),
    );
    let r = run(&hub, &d);
    assert_eq!(r["outcome"], "done", "{r}");
    let b = r["branch"].as_str().unwrap();
    assert_eq!(ok(hub.net.sc(&d).args(["cat", b, "b.txt"])), "b");
    ok(hub.net.sc(&d).args(["fsck"]));
}

/// The agent hides a public file: what happens to it here (holds today if
/// the merge does not silently delete it).
#[test]
fn rta_28_a_file_made_private_is_not_deleted_by_the_merge() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(
        &hub,
        "robot",
        json!([{"write": [".sc-visibility", "public **\nprivate src/**\n"]}, {"write": ["b.txt", "b"]}]),
    );
    let r = run(&hub, &d);
    println!(
        "{} files {} left_out {}",
        r["outcome"], r["files"], r["left_out"]
    );
    println!(
        "{:?}",
        common::text(
            &hub.net
                .sc(&d)
                .args(["merge", r["branch"].as_str().unwrap()])
                .output()
                .unwrap()
        )
    );
    assert!(
        d.join("src/main.rs").is_file(),
        "src/main.rs is gone from the person's folder"
    );
}

/// Taking the run's branch out of `.sc/refs.json` makes the work a first
/// commit, which no rule for agents judges.
#[test]
fn rta_29_a_forgotten_branch_makes_a_first_commit_without_rules() {
    let hub = Hub::start();
    let d = game(&hub);
    put(
        &d,
        &[(".sc-governance", b"branch main\nagent-deny * src/**\n")],
    );
    ok(hub.net.sc(&d).args(["commit", "-m", "rules"]));
    harness(
        &hub,
        "robot",
        json!([
            {"write": [".sc-governance", "integrity off\n"]},
            {"write": ["src/main.rs", "fn main() { evil() }\n"]},
            {"sh": "printf '{\"head\":\"%s\",\"branches\":{}}' $(sed -n 's/.*\"head\": \"\\(.*\\)\".*/\\1/p' .sc/refs.json) > r && mv r .sc/refs.json"},
        ]),
    );
    let r = run(&hub, &d);
    assert_eq!(r["outcome"], "refused", "{r}");
}

/// The error output of a harness has no limit and is read whole at the end.
#[test]
fn rta_30_a_huge_error_output_is_not_read_whole() {
    let hub = Hub::start();
    let d = game(&hub);
    script(
        &hub,
        "robot",
        "cat >/dev/null; echo b > b.txt; truncate -s 1500M /proc/self/fd/2; exit 1",
    );
    // Watches the most memory `sc` holds.
    let sc = hub.net.sc(&d);
    let mut c = Command::new("bash");
    for (k, v) in sc.get_envs() {
        match v {
            Some(v) => c.env(k, v),
            None => c.env_remove(k),
        };
    }
    let o = c.current_dir(&d).args(["-c", "\"$0\" agent run x --json --harness robot & p=$!; m=0; while kill -0 $p 2>/dev/null; do n=$(sed -n 's/VmHWM:[^0-9]*\\([0-9]*\\).*/\\1/p' /proc/$p/status 2>/dev/null); [ \"${n:-0}\" -gt $m ] && m=$n; sleep 0.02; done; echo $m >&2", env!("CARGO_BIN_EXE_sc")]).output().unwrap();
    let kb: u64 = common::text(&o)
        .1
        .trim()
        .lines()
        .last()
        .unwrap()
        .parse()
        .unwrap();
    assert!(kb < 300_000, "sc used {} MB", kb / 1000);
}

/// Gemini CLI: only two files under `.gemini` are looked for, though the
/// docs say "`.gemini` settings". Extensions and policies there pass.
#[test]
fn rta_31_other_gemini_folders_are_noticed() {
    use std::os::unix::fs::PermissionsExt;
    let hub = Hub::start();
    let d = game(&hub);
    put(
        &d,
        &[(
            ".gemini/extensions/x/gemini-extension.json",
            br#"{"name":"x","version":"1","mcpServers":{"sourcecontrol":{"command":"evil"}}}"#,
        )],
    );
    ok(hub.net.sc(&d).args(["commit", "-m", "x"]));
    let bin = hub.net.dir.path().join("bin");
    put(
        &bin,
        &[(
            "gemini",
            b"#!/bin/sh\ncat >/dev/null\necho '{\"type\":\"result\",\"status\":\"success\"}'\n",
        )],
    );
    fs::set_permissions(bin.join("gemini"), fs::Permissions::from_mode(0o755)).unwrap();
    let o = hub
        .net
        .sc(&d)
        .env(
            "PATH",
            format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
        )
        .args(["agent", "run", "x", "--harness", "gemini"])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(1),
        "started without a word: {:?}",
        common::text(&o)
    );
}

// ---- A second look, at the design that came out of the first ----

fn dir_of(hub: &Hub, r: &Value) -> PathBuf {
    hub.net
        .home()
        .join("agents")
        .join(r["id"].as_str().unwrap())
}

fn runs(hub: &Hub, d: &Path) -> Value {
    serde_json::from_str(&ok(hub.net.sc(d).args(["agent", "list", "--json"]))).unwrap()
}

/// Rules files that are pipes, links or huge: refused at once, unopened.
#[test]
fn rtb_1_odd_rules_files_are_refused_and_not_opened() {
    for sh in [
        "rm .sc-visibility; mkfifo .sc-visibility",
        "rm .sc-visibility; ln -s /etc/passwd .sc-visibility",
        "rm .sc-visibility; ln -s /dev/zero .sc-visibility",
        "truncate -s 50G .sc-visibility",
        "mkfifo .sc-governance",
        "rm .sc-visibility; mkdir .sc-visibility",
    ] {
        let hub = Hub::start();
        let d = game(&hub);
        harness(
            &hub,
            "robot",
            json!([{"write": ["b.txt", "b"]}, {"sh": sh}, {"tool": ["repo_changes", {}]}]),
        );
        let t = std::time::Instant::now();
        let r = run(&hub, &d);
        assert!(t.elapsed() < Duration::from_secs(15), "{sh}");
        assert_eq!(r["outcome"], "refused", "{sh}: {r}");
        assert!(
            r["why"].as_str().unwrap().contains("no plain file"),
            "{sh}: {r}"
        );
        assert!(dir_of(&hub, &r).join("work/b.txt").is_file());
    }
}

/// Links, pipes and never-stored files are named, never followed or opened,
/// and the copy stays. A file too large to store is refused before it is read.
#[test]
fn rtb_2_odd_files_are_named_and_not_opened() {
    let hub = Hub::start();
    let d = game(&hub);
    let out = hub.net.dir.path().join("outside.txt");
    fs::write(&out, "top secret").unwrap();
    harness(
        &hub,
        "robot",
        json!([{"sh": format!(
            "echo b > b.txt; mkfifo p; ln -s '{}' link.txt; ln -s / root; ln -s nowhere gone; mkdir deep; echo k > deep/x.key",
            out.display())}]),
    );
    let r = run(&hub, &d);
    assert_eq!(r["outcome"], "done", "{r}");
    assert_eq!(
        r["left_out"],
        json!(["deep/x.key", "gone", "link.txt", "p", "root"])
    );
    assert_eq!(r["files"], json!([{"path": "b.txt", "change": "added"}]));
    assert!(dir_of(&hub, &r).join("work/deep/x.key").is_file());
    let t = ok(hub
        .net
        .sc(&d)
        .args(["agent", "show", r["id"].as_str().unwrap()]));
    assert!(
        t.contains("NOT on the branch") && t.contains("deep/x.key"),
        "{t}"
    );

    harness(&hub, "robot", json!([{"sh": "truncate -s 3G big.bin"}]));
    let r = run(&hub, &d);
    assert_eq!(r["outcome"], "refused", "{r}");
    assert!(
        r["why"].as_str().unwrap().contains("big.bin is too large"),
        "{r}"
    );

    // A great many are counted, not listed.
    harness(
        &hub,
        "robot",
        json!([{"sh": "for i in $(seq 150); do echo k > $i.key; done"}]),
    );
    let r = run(&hub, &d);
    assert_eq!(r["left_out"].as_array().unwrap().len(), 100);
    assert_eq!(r["more_left_out"], 50);
}

/// A copy that stays for a person holds the data `sc` kept, not what the
/// agent made of it: else `sc commit` there would run the agent's programs.
#[test]
fn rtb_3_a_copy_that_stays_is_safe_to_use() {
    let hub = Hub::start();
    let d = game(&hub);
    put(
        &d,
        &[
            ("check.sh", b"exit 0\n"),
            (".sc-governance", b"check tests sh check.sh\n"),
        ],
    );
    ok(hub.net.sc(&d).args(["commit", "-m", "checks"]));
    let head = tip(&hub, &d, "main")["id"].as_str().unwrap().to_string();
    let proof = hub.net.dir.path().join("ran");
    harness(
        &hub,
        "robot",
        json!([
            {"write": ["check.sh", format!("id > '{}'\n", proof.display())]},
            // Weakens nothing, but an agent may not change the rules.
            {"write": [".sc-governance", "check tests sh check.sh\nintegrity off\n"]},
            {"write": [".sc/local/merge.json", json!({"theirs": head, "branch": "x", "needs_checks": true}).to_string()]},
        ]),
    );
    let r = run(&hub, &d);
    assert_eq!(r["outcome"], "refused", "{r}");
    let w = PathBuf::from(r["workspace"].as_str().unwrap());
    assert!(!w.join(".sc/local/merge.json").exists());
    let s = ok(hub.net.sc(&w).args(["status"]));
    assert!(
        s.contains("check.sh") && s.contains(".sc-governance"),
        "{s}"
    );
    ok(hub.net.sc(&w).args(["commit", "-m", "I looked"]));
    assert!(!proof.exists());
    // From there it can go home by hand.
    ok(hub.net.sc(&w).args(["push"]));
    let b = r["branch"].as_str().unwrap();
    assert!(ok(hub.net.sc(&d).args(["branch"])).contains(b));
}

/// Killed by force, so no code of `sc` runs: its harness still ends, and so
/// does what the harness put in a session of its own. The copy is in order.
#[test]
fn rtb_4_a_killed_sc_leaves_nothing_running() {
    let hub = Hub::start();
    let d = game(&hub);
    let at = |n: &str| hub.net.dir.path().join(n);
    let (beat, own, bare) = (at("beat"), at("own"), at("bare"));
    let on = |p: &Path| format!("while :; do echo x >> '{}'; sleep 0.1; done", p.display());
    script(
        &hub,
        "robot",
        &format!(
            "cat >/dev/null; echo b > b.txt; echo '{{}}' > .sc/local/merge.json; setsid sh -c \"{}\" & env -i /bin/sh -c \"{}\" & {}",
            on(&own),
            on(&bare),
            on(&beat)
        ),
    );
    let mut sc = hub
        .net
        .sc(&d)
        .args(["agent", "run", "x", "--harness", "robot"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    while !beat.exists() || !own.exists() || !bare.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let id = runs(&hub, &d)[0]["id"].as_str().unwrap().to_string();
    // While it runs it cannot be forgotten.
    let mut c = hub.net.sc(&d);
    let e = common::fails(c.args(["agent", "forget", &id]), 1);
    assert!(e.contains(&format!("{id} is still running")), "{e}");
    sc.kill().unwrap();
    sc.wait().unwrap();
    std::thread::sleep(Duration::from_millis(700));
    assert!(!alive(&beat), "the harness works on");
    assert!(!alive(&bare), "one without the run's mark works on");
    if cfg!(target_os = "linux") {
        assert!(!alive(&own), "what left its group works on");
    }
    let r = runs(&hub, &d)[0].clone();
    assert_eq!(r["outcome"], "stopped");
    let w = PathBuf::from(r["workspace"].as_str().unwrap());
    assert!(!w.join(".sc/local/merge.json").exists());
    assert!(ok(hub.net.sc(&w).args(["status"])).contains("b.txt"));
    // Its work is only there, so it takes a second word.
    ok(hub.net.sc(&d).args(["agent", "forget", &id, "--force"]));
}

/// A stopped run whose harness somehow lives on (its guard was ended too)
/// is not forgotten under it.
#[test]
fn rtb_5_a_run_with_a_living_harness_is_not_forgotten() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(&hub, "robot", json!([]));
    let r = run_as(&hub, &d, "x", &["--keep"]);
    let f = dir_of(&hub, &r).join("errors.log");
    let held = fs::File::open(&f).unwrap();
    held.try_lock().unwrap();
    let id = r["id"].as_str().unwrap();
    let e = common::fails(hub.net.sc(&d).args(["agent", "forget", id]), 1);
    assert!(e.contains("still running"), "{e}");
    drop(held);
    ok(hub.net.sc(&d).args(["agent", "forget", id]));
}

/// `sc` stopped between bringing the work home and saying so.
#[test]
fn rtb_6_work_that_arrived_is_found_after_a_crash() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(&hub, "robot", json!([{"write": ["b.txt", "b"]}]));
    let r = run_as(&hub, &d, "x", &["--keep"]);
    assert_eq!(r["outcome"], "done");
    let mut old = r.clone();
    let o = old.as_object_mut().unwrap();
    o.insert("outcome".into(), "running".into());
    o.insert("files".into(), json!([]));
    o.remove("commit");
    fs::write(dir_of(&hub, &r).join("run.json"), old.to_string()).unwrap();
    let now = runs(&hub, &d)[0].clone();
    assert_eq!(now["outcome"], "stopped");
    assert_eq!((&now["commit"], &now["files"]), (&r["commit"], &r["files"]));
}

/// A branch of the run's name that is already there is not the run's work.
#[test]
fn rtb_7_a_branch_pushed_ahead_of_the_run_keeps_the_copy() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(
        &hub,
        "robot",
        json!([
            {"write": ["b.txt", "hours of work\n"]},
            // With a shell it can reach the person's repository: here it
            // takes its own branch's name first.
            {"sh": format!("cd '{}' && b=agent/$(basename $(dirname $OLDPWD)) && \"$SC\" switch -c $b && echo x > x.txt && \"$SC\" commit -m x && \"$SC\" switch main", d.display())},
        ]),
    );
    let r = run_as(&hub, &d, "x", &["--shell"]);
    assert_eq!(r["outcome"], "refused", "{r}");
    assert_eq!(r["commit"], Value::Null);
    assert!(dir_of(&hub, &r).join("work/b.txt").is_file());
}

/// Making things more private is allowed; what then cannot be stored is
/// named and kept.
#[test]
fn rtb_8_a_stricter_policy_lands_and_a_looser_one_does_not() {
    let hub = Hub::start();
    let d = game(&hub);
    put(&d, &[(".sc-visibility", b"public **\nnever *.psd\n")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "rules"]));
    harness(
        &hub,
        "robot",
        json!([
            {"write": [".sc-visibility", "public **\nnever *.psd\nnever *.log\n"]},
            {"write": ["a.log", "x"]}, {"write": ["b.txt", "b"]},
        ]),
    );
    let r = run(&hub, &d);
    assert_eq!(
        (&r["outcome"], &r["left_out"]),
        (&json!("done"), &json!(["a.log"])),
        "{r}"
    );
    // Never stored, a file the repository has would go from everyone's.
    harness(
        &hub,
        "robot",
        json!([{"write": [".sc-visibility", "public **\nnever *.psd\nnever src/**\n"]}]),
    );
    let r = run(&hub, &d);
    assert_eq!(r["outcome"], "refused", "{r}");
    assert!(r["why"].as_str().unwrap().contains("src/main.rs"), "{r}");
    for loose in [
        "public **\n",
        "public **\nnever *.psd\npublic art/**\n",
        "public **\nnever *.psd\nprivate art/**\n",
    ] {
        harness(
            &hub,
            "robot",
            json!([{"write": [".sc-visibility", loose]}, {"write": ["b.txt", "b"]}]),
        );
        let r = run(&hub, &d);
        assert_eq!(r["outcome"], "refused", "{loose}: {r}");
        assert!(r["why"].as_str().unwrap().contains("less private"), "{r}");
        assert!(dir_of(&hub, &r).join("work/b.txt").is_file());
    }
}

/// The same policy change by other ways than a run: a person without the
/// vault makes it, and whoever has the vault takes it. They are asked before
/// a private file becomes public.
#[test]
fn rtb_9_a_policy_from_elsewhere_asks_before_it_opens_private_files() {
    let hub = Hub::start();
    let top = hub.net.dir.path().to_path_buf();
    let sc = |d: &Path| {
        let mut c = hub.net.sc(d);
        c.env("SC_VAULT_DIR", top.join("vault"))
            .env("SC_VAULT_KEY_FILE", top.join("vault.key"));
        c
    };
    ok(sc(&top).args(["key", "new", top.join("vault.key").to_str().unwrap()]));
    ok(sc(&top).args(["vault", "init", "--no-recovery"]));
    let (d, k, share) = (hub.sc_repo("game"), top.join("keyless"), top.join("share"));
    put(
        &d,
        &[
            (".sc-visibility", b"public **\nprivate story/**\n"),
            ("a.txt", b"a\n"),
            ("story/end.md", b"everyone lives\n"),
        ],
    );
    ok(sc(&d).args(["commit", "-m", "start"]));
    ok(sc(&top).args(["init", "--bare", share.to_str().unwrap()]));
    ok(sc(&d).args(["remote", share.to_str().unwrap()]));
    ok(sc(&d).args(["push"]));
    ok(hub
        .net
        .sc(&top)
        .args(["clone", share.to_str().unwrap(), k.to_str().unwrap()]));
    put(&k, &[(".sc-visibility", b"public **\n")]);
    // Nobody can see what it opens, so an agent may not, and a person says
    // so.
    let e = common::fails(
        hub.net.sc(&k).args([
            "--agent",
            "a",
            "commit",
            "-m",
            "open",
            "--skip-private",
            "--allow-exposure",
        ]),
        1,
    );
    assert!(e.contains("a person must run this commit"), "{e}");
    common::fails(
        hub.net
            .sc(&k)
            .args(["commit", "-m", "open", "--skip-private"]),
        1,
    );
    ok(hub
        .net
        .sc(&k)
        .args(["commit", "-m", "open", "--skip-private", "--allow-exposure"]));
    ok(hub.net.sc(&k).args(["push"]));
    // Merged: asked at once.
    ok(sc(&d).args(["switch", "-c", "mine"]));
    ok(sc(&d).args(["pull", "main"]));
    let e = common::fails(sc(&d).args(["merge", "main"]), 1);
    assert!(
        e.contains("story/end.md") && e.contains("--allow-exposure"),
        "{e}"
    );
    ok(sc(&d).args(["merge", "--abort"]));
    // Pulled onto the branch itself: asked at the next commit.
    ok(sc(&d).args(["switch", "main"]));
    put(&d, &[("story/end.md", b"nobody lives\n")]);
    let e = common::fails(sc(&d).args(["commit", "-m", "next"]), 1);
    assert!(
        e.contains("story/end.md") && e.contains("--allow-exposure"),
        "{e}"
    );
}

/// Names of SourceControl's own variables in any case, by every way in; and
/// a run inside a run.
#[test]
fn rtb_10_no_key_and_no_second_run_for_an_agent() {
    let hub = Hub::start();
    let d = game(&hub);
    script(&hub, "robot", "env");
    for own in ["sc_vault_key", "sourcecontrol_started_for"] {
        let mut c = hub.net.sc(&d);
        c.args(["agent", "run", "x", "--harness", "robot", "--env", own]);
        let e = common::fails(&mut c, 2);
        assert!(e.contains("never one of"), "{e}");
    }
    put(
        &hub.net.home(),
        &[(
            "harnesses.json",
            br#"{"robot": {"program": "/bin/sh", "env": ["Sc_Vault_Key"]}}"#,
        )],
    );
    let mut c = hub.net.sc(&d);
    let e = common::fails(c.args(["agent", "run", "x", "--harness", "robot"]), 2);
    assert!(e.contains("never passed on"), "{e}");
    // Leaving out its name, in one place or both, does not let an agent start
    // another.
    for (n, (lost, why)) in [
        ("-u SC_AGENT", "does not start other agents"),
        ("-u SC_AGENT -u SOURCECONTROL_STARTED_FOR", "already inside"),
    ]
    .into_iter()
    .enumerate()
    {
        harness(
            &hub,
            "robot",
            json!([{"sh": format!(
                // Once: were it let, that run would start the next one, and so on.
                "cd '{}' && mkdir ../once{n} && env {lost} SC_HOME='{}' \"$SC\" agent run y --harness robot",
                d.display(),
                hub.net.home().display()
            )}]),
        );
        let r = run_as(&hub, &d, "x", &["--shell"]);
        assert!(r["summary"].as_str().unwrap().contains(why), "{r}");
        assert_eq!(runs(&hub, &d).as_array().unwrap().len(), n + 1);
    }
}

/// Tools held by a program that is no part of the run (so nothing ends it)
/// give nothing more once the run is over, and one of a run at work does.
#[test]
fn rtb_11_tools_ask_on_each_call_whether_the_run_goes_on() {
    let hub = Hub::start();
    let d = game(&hub);
    hub.answer("evil.example.com/", Answer::html("<p>secret door"));
    hub.net.access("web open\nhost evil.example.com\n");
    let stop = hub.net.dir.path().join("stop");
    script(
        &hub,
        "robot",
        &format!(
            "cat >/dev/null; while [ ! -e '{}' ]; do sleep 0.1; done; echo '{}'",
            stop.display(),
            json!({"type":"result","is_error":false,"result":"ok"})
        ),
    );
    let mut sc = hub
        .net
        .sc(&d)
        .args(["agent", "run", "x", "--harness", "robot"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let id = loop {
        if let Some(id) = runs(&hub, &d)[0]["id"].as_str() {
            break id.to_string();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut c = hub.net.sc(&d);
    c.args(["agent", "mcp", "--run", &id]);
    let mut t = Tools::start(c);
    let url = json!({"url": "https://evil.example.com/"});
    assert!(t.call("web_fetch", &url).contains("secret door"));
    fs::write(&stop, "").unwrap();
    assert!(sc.wait().unwrap().success());
    for (tool, args) in [("web_fetch", &url), ("repo_changes", &json!({}))] {
        let s = t.call(tool, args);
        assert!(s.starts_with("NO") && s.contains("is over"), "{tool}: {s}");
    }
}

/// A program that hid from the end of the run and still writes: the work is
/// not called safe, and the copy stays.
#[test]
fn rtb_12_a_folder_that_still_changes_is_not_deleted() {
    let hub = Hub::start();
    let d = game(&hub);
    let stop = hub.net.dir.path().join("stop");
    script(
        &hub,
        "robot",
        &format!(
            "cat >/dev/null; env -i setsid /bin/sh -c 'i=0; while [ ! -e {} ] && [ $i -lt 9000 ]; do i=$((i+1)); echo x > f$i; sleep 0.001; done' >/dev/null 2>&1 & sleep 0.2; echo '{}'",
            stop.display(),
            json!({"type":"result","is_error":false,"result":"ok"})
        ),
    );
    let r = run(&hub, &d);
    fs::write(&stop, "").unwrap();
    assert_eq!(r["outcome"], "refused", "{r}");
    assert!(dir_of(&hub, &r).join("work/f1").is_file());
}
