//! A stand-in harness for tests of `sc agent`: a program that `sc` starts
//! as it would Claude Code, and that uses SourceControl's tools over MCP.

use super::hub::{Hub, put};
use super::ok;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// A client for `sc agent mcp`.
pub struct Tools {
    pub child: Child,
    pub to: Option<ChildStdin>,
    pub from: BufReader<ChildStdout>,
    n: u64,
}

impl Tools {
    pub fn start(mut c: Command) -> Tools {
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut t = Tools {
            to: child.stdin.take(),
            from: BufReader::new(child.stdout.take().unwrap()),
            child,
            n: 0,
        };
        let v = t.ask("initialize", json!({"protocolVersion": "2025-06-18"}));
        assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
        t.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        t
    }
    pub fn send(&mut self, line: &str) {
        let to = self.to.as_mut().unwrap();
        writeln!(to, "{line}").unwrap();
        to.flush().unwrap();
    }
    pub fn next(&mut self) -> Value {
        let mut l = String::new();
        self.from.read_line(&mut l).unwrap();
        serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l:?}"))
    }
    pub fn ask(&mut self, method: &str, params: Value) -> Value {
        self.n += 1;
        let m = json!({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params});
        self.send(&m.to_string());
        let v = self.next();
        assert_eq!(v["id"], self.n);
        v
    }
    pub fn names(&mut self) -> Vec<String> {
        self.ask("tools/list", json!({}))["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    }
    /// The tool's text, and whether it failed.
    pub fn call(&mut self, name: &str, args: Value) -> (String, bool) {
        let v = self.ask("tools/call", json!({"name": name, "arguments": args}));
        let r = &v["result"];
        (
            r["content"][0]["text"].as_str().unwrap().to_string(),
            r["isError"] == true,
        )
    }
}

impl Drop for Tools {
    fn drop(&mut self) {
        self.to.take();
        let _ = self.child.wait();
    }
}

/// The stand-in harness: does what the plan in its environment says. Each
/// test program that uses it has a test `stand_in_harness` that calls this.
pub fn stand_in() {
    let Ok(plan) = std::env::var("SC_TEST_PLAN") else {
        return;
    };
    let plan: Vec<Value> = serde_json::from_str(&plan).unwrap();
    let mut task = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut task).unwrap();
    assert!(task.contains("The task:"));
    let cfg: Value =
        serde_json::from_slice(&fs::read(std::env::var("SC_TEST_MCP").unwrap()).unwrap()).unwrap();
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
    println!(
        "\n{}",
        json!({"type": "system", "subtype": "init", "model": "stand-in-1"})
    );
    // Steps for the first time only, or for when it was sent back.
    let back = task.contains("This was worked on before");
    let plan = plan
        .into_iter()
        .flat_map(|s| match (s.get("first"), s.get("again")) {
            (Some(v), _) if !back => v.as_array().unwrap().clone(),
            (_, Some(v)) if back => v.as_array().unwrap().clone(),
            (None, None) => vec![s],
            _ => vec![],
        });
    for step in plan {
        let (what, x) = step.as_object().unwrap().iter().next().unwrap();
        match what.as_str() {
            "write" => put(
                Path::new("."),
                &[(x[0].as_str().unwrap(), x[1].as_str().unwrap().as_bytes())],
            ),
            "delete" => fs::remove_file(x.as_str().unwrap()).unwrap(),
            "tool" => {
                println!(
                    "{}",
                    json!({"type": "assistant", "message": {"content": [
                    {"type": "tool_use", "name": format!("mcp__sourcecontrol__{}", x[0].as_str().unwrap()), "input": x[1]}]}})
                );
                let (t, bad) = tools.call(x[0].as_str().unwrap(), x[1].clone());
                said.push(format!("{}: {t}", if bad { "NO" } else { "OK" }));
            }
            "tools" => said.push(tools.names().join(" ")),
            "files" => {
                let mut v: Vec<String> = fs::read_dir(".")
                    .unwrap()
                    .map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect();
                v.sort();
                said.push(format!("files {}", v.join(" ")));
            }
            "env" => said.push(format!(
                "env {}",
                std::env::vars()
                    // Shortened: closing words are only kept up to a length.
                    .map(|(k, v)| format!("{k}={}", v.chars().take(40).collect::<String>()))
                    .collect::<Vec<_>>()
                    .join("\n")
            )),
            // Its own `sc`, with `SC_AGENT` lost on the way.
            "sc" => {
                let args = x.as_array().unwrap().iter().map(|a| a.as_str().unwrap());
                let o = Command::new(env!("CARGO_BIN_EXE_sc"))
                    .args(args)
                    .env_remove("SC_AGENT")
                    .output()
                    .unwrap();
                said.push(format!(
                    "sc {}: {}",
                    o.status.code().unwrap(),
                    String::from_utf8_lossy(&[&o.stdout[..], &o.stderr].concat())
                ));
            }
            // What it was told, up to the task.
            "told" => said.push(task.clone()),
            "say" => said.push(x.as_str().unwrap().into()),
            "wait" => std::thread::sleep(std::time::Duration::from_secs(x.as_u64().unwrap())),
            "cry" => eprintln!("{}", x.as_str().unwrap()),
            "fail" => std::process::exit(3),
            _ => panic!("{what}"),
        }
    }
    println!(
        "{}",
        json!({"type": "result", "subtype": "success", "is_error": false,
        "result": said.join("\n"), "usage": {"input_tokens": 10, "output_tokens": 5}})
    );
}

/// Makes `name` a harness that follows `plan`. One whose name ends in `-sh`
/// is said to run commands, whatever it is told.
pub fn harness(hub: &Hub, plans: &[(&str, Value)]) {
    let me = std::env::current_exe().unwrap();
    let all: serde_json::Map<String, Value> = plans
        .iter()
        .map(|(n, p)| {
            (
                n.to_string(),
                json!({
                    "program": me, "args": ["--exact", "stand_in_harness", "--nocapture"],
                    "set": {"SC_TEST_PLAN": p.to_string(), "SC_TEST_MCP": "{mcp_config}"},
                    "output": "claude", "commands": n.ends_with("-sh"),
                }),
            )
        })
        .collect();
    fs::create_dir_all(hub.net.home()).unwrap();
    fs::write(
        hub.net.home().join("harnesses.json"),
        Value::Object(all).to_string(),
    )
    .unwrap();
}

pub fn game(hub: &Hub) -> PathBuf {
    let d = hub.sc_repo("game");
    put(
        &d,
        &[
            ("src/main.rs", b"fn main() {}\n"),
            ("README.md", b"# Game\n"),
        ],
    );
    ok(hub.net.sc(&d).args(["commit", "-m", "start"]));
    d
}

/// Runs the harness `name`, so that `sc` starts commands for it on every
/// computer; gives the run and checks the exit code.
pub fn run(hub: &Hub, d: &Path, name: &str, more: &[&str], code: i32) -> Value {
    if more.contains(&"--confined") {
        return run_as(hub, d, name, more, code);
    }
    run_as(hub, d, name, &[super::commands(), more].concat(), code)
}

/// The same with nothing but `more`.
pub fn run_as(hub: &Hub, d: &Path, name: &str, more: &[&str], code: i32) -> Value {
    let o = hub
        .net
        .sc(d)
        .args([
            "agent",
            "run",
            "Improve the game",
            "--json",
            "--harness",
            name,
        ])
        .args(more)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(code), "{:?}", super::text(&o));
    serde_json::from_slice(&o.stdout).unwrap()
}
