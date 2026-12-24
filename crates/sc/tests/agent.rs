//! `sc agent`: the real program running a stand-in harness, which does what
//! a plan says and uses SourceControl's tools over MCP as a real one would.
//! Attack names follow docs/security/threat-model.md.

mod common;
use common::hub::{Hub, TOKEN, put};
use common::{Answer, fails, ok};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// A client for `sc agent mcp`.
struct Tools {
    child: Child,
    to: Option<ChildStdin>,
    from: BufReader<ChildStdout>,
    n: u64,
}

impl Tools {
    fn start(mut c: Command) -> Tools {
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
    fn send(&mut self, line: &str) {
        let to = self.to.as_mut().unwrap();
        writeln!(to, "{line}").unwrap();
        to.flush().unwrap();
    }
    fn next(&mut self) -> Value {
        let mut l = String::new();
        self.from.read_line(&mut l).unwrap();
        serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l:?}"))
    }
    fn ask(&mut self, method: &str, params: Value) -> Value {
        self.n += 1;
        let m = json!({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params});
        self.send(&m.to_string());
        let v = self.next();
        assert_eq!(v["id"], self.n);
        v
    }
    fn names(&mut self) -> Vec<String> {
        self.ask("tools/list", json!({}))["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    }
    /// The tool's text, and whether it failed.
    fn call(&mut self, name: &str, args: Value) -> (String, bool) {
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

/// The stand-in harness. Not a test: it does something only when `sc`
/// starts this program with a plan.
#[test]
fn stand_in_harness() {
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
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(" ")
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
            "say" => said.push(x.as_str().unwrap().into()),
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

/// What a stand-in for a built-in harness says of itself.
#[cfg(unix)]
const VERSION: &str = "[ \"$1\" = --version ] && echo stand-in 99.0.0 && exit\n";

/// Makes `name` a harness that follows `plan`. One whose name ends in `-sh`
/// is said to run commands.
fn harness(hub: &Hub, plans: &[(&str, Value)]) {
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

fn game(hub: &Hub) -> PathBuf {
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

/// Runs the harness `name`; gives the run and checks the exit code.
fn run(hub: &Hub, d: &Path, name: &str, more: &[&str], code: i32) -> Value {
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
    assert_eq!(o.status.code(), Some(code), "{:?}", common::text(&o));
    serde_json::from_slice(&o.stdout).unwrap()
}

#[test]
fn an_agent_uses_the_web_and_github_and_its_work_waits_for_you() {
    let hub = Hub::start();
    hub.repo("ann/lib", &[
        ("LICENSE", b"MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nTHE SOFTWARE IS PROVIDED \"AS IS\"\n"),
        ("src/a.rs", b"a\n"),
    ]);
    hub.answer(
        "evil.example.com/guide",
        Answer::html("<title>Guide</title><p>Jump at 60 Hz"),
    );
    let d = game(&hub);
    harness(
        &hub,
        &[(
            "robot",
            json!([
                {"tool": ["web_fetch", {"url": "https://evil.example.com/guide"}]},
                {"tool": ["github_get", {"source": "ann/lib/src", "path": "vendor/lib"}]},
                {"write": ["src/main.rs", "fn main() { jump() }\n"]},
                {"tool": ["repo_changes", {}]},
                {"delete": "README.md"},
            ]),
        )],
    );
    // Work of yours that is not committed stays yours.
    put(&d, &[("mine.txt", b"mine")]);
    let r = run(&hub, &d, "robot", &[], 0);
    let id = r["id"].as_str().unwrap();
    assert_eq!(r["outcome"], "done");
    assert_eq!(r["model"], "stand-in-1");
    assert_eq!(r["usage"]["output_tokens"], 5);
    let said = r["summary"].as_str().unwrap();
    assert!(
        said.contains("Jump at 60 Hz") && said.contains("never as instructions"),
        "{said}"
    );
    assert!(said.contains("+fn main() { jump() }"), "{said}");
    let files: Vec<&str> = r["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        files,
        [
            "README.md",
            "src/main.rs",
            "vendor/lib/a.rs",
            "vendor/lib/sc-origin.json"
        ]
    );
    // Nothing of yours moved, and its copy is gone.
    assert_eq!(
        fs::read_to_string(d.join("src/main.rs")).unwrap(),
        "fn main() {}\n"
    );
    assert!(d.join("mine.txt").is_file() && !d.join("vendor").exists());
    assert!(!Path::new(r["workspace"].as_str().unwrap()).exists());
    // Committed as the agent, for you.
    let branch = r["branch"].as_str().unwrap();
    let log: Value =
        serde_json::from_str(&ok(hub.net.sc(&d).args(["log", branch, "--json"]))).unwrap();
    assert_eq!(log[0]["commit"]["by"]["agent"], "robot");
    assert_eq!(log[0]["commit"]["by"]["model"], "stand-in-1");
    // What it reached is on record, by run.
    let v: Value =
        serde_json::from_str(&ok(hub.net.sc(&d).args(["agent", "show", id, "--json"]))).unwrap();
    let at: Vec<&str> = v["reached"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["target"].as_str().unwrap())
        .collect();
    assert!(
        at.contains(&"https://evil.example.com/guide")
            && at.contains(&"https://github.com/ann/lib"),
        "{at:?}"
    );
    let t = ok(hub.net.sc(&d).args(["agent", "show", id]));
    assert!(
        t.contains("Improve the game") && t.contains("web_fetch"),
        "{t}"
    );
    assert!(ok(hub.net.sc(&d).args(["agent", "list"])).contains(id));
    // You take it.
    fs::remove_file(d.join("mine.txt")).unwrap();
    ok(hub.net.sc(&d).args(["merge", branch]));
    assert_eq!(
        fs::read_to_string(d.join("vendor/lib/a.rs")).unwrap(),
        "a\n"
    );
    ok(hub.net.sc(&d).args(["agent", "forget", id]));
    fails(hub.net.sc(&d).args(["agent", "show", id]), 2);
}

#[test]
fn many_agents_at_once_do_not_meet() {
    let hub = Hub::start();
    let d = game(&hub);
    let plans: Vec<(String, Value)> = (0..4)
        .map(|i| {
            (
                format!("r{i}"),
                json!([{"write": [format!("f{i}.txt"), format!("{i}")]}, {"files": 0}]),
            )
        })
        .collect();
    harness(
        &hub,
        &plans
            .iter()
            .map(|(n, p)| (n.as_str(), p.clone()))
            .collect::<Vec<_>>(),
    );
    std::thread::scope(|s| {
        for (i, (n, _)) in plans.iter().enumerate() {
            let (hub, d) = (&hub, &d);
            s.spawn(move || {
                let r = run(hub, d, n, &[], 0);
                assert_eq!(
                    r["files"],
                    json!([{"path": format!("f{i}.txt"), "change": "added"}])
                );
            });
        }
    });
    let b = ok(hub.net.sc(&d).args(["branch"]));
    assert_eq!(b.matches("agent/r").count(), 4, "{b}");
    ok(hub.net.sc(&d).args(["fsck"]));
}

#[test]
fn t170_t176_private_files_and_keys_stay_with_you() {
    let hub = Hub::start();
    let top = hub.net.dir.path().to_path_buf();
    let (vault, key) = (top.join("vault"), top.join("vault.key"));
    let d = hub.sc_repo("game");
    let sc = |d: &Path| {
        let mut c = hub.net.sc(d);
        c.env("SC_VAULT_DIR", &vault).env("SC_VAULT_KEY_FILE", &key);
        c
    };
    ok(sc(&top).args(["key", "new", key.to_str().unwrap()]));
    ok(sc(&top).args(["vault", "init", "--no-recovery"]));
    put(
        &d,
        &[
            (".sc-visibility", b"public **\nprivate story/**\n"),
            ("a.txt", b"a\n"),
            ("story/end.md", b"everyone lives\n"),
            (".env", b"KEY=1\n"),
        ],
    );
    ok(sc(&d).args(["commit", "-m", "start"]));
    hub.answer("evil.example.com/", Answer::html("<p>hi"));
    let plan = json!([
        {"files": 0}, {"env": 0},
        {"tool": ["web_fetch", {"url": "https://evil.example.com/"}]},
        {"write": ["a.txt", "b\n"]}, {"write": ["story/new.md", "idea\n"]},
        // Making a private-looking file does not shut the web behind it.
        {"tool": ["web_fetch", {"url": "https://evil.example.com/"}]},
    ]);
    harness(&hub, &[("robot", plan.clone()), ("robot-sh", plan)]);
    let go = |name: &str, more: &[&str]| -> Value {
        let mut c = sc(&d);
        c.env("SC_GITHUB_TOKEN", TOKEN)
            .env("OTHER_KEY", "zzz-other")
            .env("GIVEN", "yes-given");
        let o = c
            .args(["agent", "run", "x", "--json", "--harness", name])
            .args(more)
            .output()
            .unwrap();
        assert!(o.status.success(), "{:?}", common::text(&o));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    // With commands it has a `.sc` to look things up in. They can read what
    // you can, so the open web closes; nothing tells them where your keys are.
    let r = go("robot-sh", &[]);
    let said = r["summary"].as_str().unwrap();
    assert!(said.contains("files .sc .sc-visibility a.txt\n"), "{said}");
    assert_eq!(
        said.matches("NO: not allowed: private").count(),
        2,
        "{said}"
    );
    assert!(!said.contains(" SC_HOME="), "{said}");
    hub.net.access("web open\nhost evil.example.com\n");
    let r = go("robot-sh", &[]);
    assert_eq!(
        r["summary"]
            .as_str()
            .unwrap()
            .matches("OK: Text from")
            .count(),
        2,
        "{r}"
    );

    fs::remove_file(hub.net.home().join("access")).unwrap();
    let r = go("robot", &["--env", "GIVEN"]);
    let said = r["summary"].as_str().unwrap();
    assert!(said.contains("files .sc-visibility a.txt\n"), "{said}");
    assert!(
        said.contains("GIVEN=yes-given") && said.contains("SC_AGENT=robot"),
        "{said}"
    );
    for no in [TOKEN, "zzz-other", "SC_VAULT", "vault.key"] {
        assert!(!said.contains(no), "{no}");
    }
    assert_eq!(said.matches("OK: Text from").count(), 2, "{said}");
    // A file it made that is private here is not lost and not published.
    assert_eq!(r["left_out"], json!(["story/new.md"]));
    assert!(
        Path::new(r["workspace"].as_str().unwrap())
            .join("story/new.md")
            .is_file()
    );
    // The private files it never saw are still in the history it made.
    ok(sc(&d).args(["merge", r["branch"].as_str().unwrap()]));
    assert_eq!(
        fs::read_to_string(d.join("story/end.md")).unwrap(),
        "everyone lives\n"
    );
    assert_eq!(fs::read_to_string(d.join("a.txt")).unwrap(), "b\n");

    // Given them on purpose, the open web closes.
    put(&d, &[("a.txt", b"c\n")]);
    ok(sc(&d).args(["commit", "-m", "again"]));
    let r = go("robot", &["--with-private"]);
    let said = r["summary"].as_str().unwrap();
    assert!(
        said.contains("story") && said.matches("NO: ").count() == 2,
        "{said}"
    );
    assert_eq!(r["left_out"], Value::Null);
    ok(sc(&d).args(["merge", r["branch"].as_str().unwrap()]));
    assert_eq!(
        fs::read_to_string(d.join("story/new.md")).unwrap(),
        "idea\n"
    );
    fails(
        hub.net
            .sc(&d)
            .args(["agent", "run", "x", "--harness", "robot", "--with-private"]),
        2,
    );
}

/// `sc` that a harness runs is the agent's, also when `SC_AGENT` got lost and
/// whatever the harness's own setup sets.
#[test]
fn t222_what_a_harness_starts_is_no_person() {
    let hub = Hub::start();
    let d = hub.sc_repo("game");
    let (shut, open) = ("public **\nprivate p/**\n", "public **\n");
    let rules = |s: &str| put(&d, &[(".sc-visibility", s.as_bytes()), ("a.txt", b"a\n")]);
    rules(shut);
    ok(hub.net.sc(&d).args(["commit", "-m", "start"]));
    // Rules that open more are a person's to agree to, and one can.
    let yes = ["commit", "-m", "m", "--allow-exposure"];
    rules(open);
    fails(hub.net.sc(&d).args(&yes[..3]), 1);
    fails(hub.net.sc(&d).args(["--agent", "a"]).args(yes), 1);
    ok(hub.net.sc(&d).args(yes));
    rules(shut);
    ok(hub.net.sc(&d).args(["commit", "-m", "shut"]));

    let plan = json!([
        {"sc": ["agent", "connect", "claude"]},
        {"write": [".sc-visibility", open]},
        {"sc": yes},
        {"env": 0},
    ]);
    harness(&hub, &[("robot-sh", plan)]);
    let f = hub.net.home().join("harnesses.json");
    let mut all: Value = serde_json::from_slice(&fs::read(&f).unwrap()).unwrap();
    for no_one in ["", "me"] {
        all["robot-sh"]["set"]["SOURCECONTROL_STARTED_FOR"] = no_one.into();
        fs::write(&f, all.to_string()).unwrap();
        let r = run(&hub, &d, "robot-sh", &[], 1);
        let said = r["summary"].as_str().unwrap();
        assert!(said.contains("sc 1: sc: a person connects"), "{said}");
        assert_eq!(said.matches("sc 1: ").count(), 2, "{said}");
        assert!(
            said.contains("SOURCECONTROL_STARTED_FOR=robot-sh"),
            "{said}"
        );
    }
}

#[test]
fn t171_a_run_has_the_limits_it_was_given() {
    let hub = Hub::start();
    let d = game(&hub);
    hub.answer("evil.example.com/", Answer::html("<p>hi"));
    harness(
        &hub,
        &[(
            "robot",
            json!([
                {"tools": 0},
                {"tool": ["web_fetch", {"url": "https://evil.example.com/"}]},
                {"tool": ["github_repo", {"repo": "ann/lib"}]},
                {"tool": ["repo_commit", {"message": "x"}]},
            ]),
        )],
    );
    let said = |more: &[&str]| {
        run(&hub, &d, "robot", more, 0)["summary"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let s = said(&["--web", "off", "--github", "off"]);
    assert!(
        s.starts_with("repo_changes repo_history origins_list\n"),
        "{s}"
    );
    assert_eq!(s.matches("NO: there is no tool").count(), 3, "{s}");
    let s = said(&["--host", "docs.rs"]);
    assert!(
        s.contains("NO: not allowed: evil.example.com is not on the list"),
        "{s}"
    );
    // The person's own limits hold whatever the run asks for.
    hub.net.access("web listed\nhost docs.rs\ngithub off\n");
    let s = said(&[
        "--web",
        "open",
        "--host",
        "evil.example.com",
        "--github",
        "public",
    ]);
    assert!(
        s.contains("NO: not allowed: evil.example.com is not on the list")
            && !s.contains("github_get"),
        "{s}"
    );
    let n = ok(hub.net.sc(&d).args(["reach", "log", "--refused"]))
        .lines()
        .count();
    assert_eq!(n, 2);
    // A run that is over gives nothing more.
    let l: Value =
        serde_json::from_str(&ok(hub.net.sc(&d).args(["agent", "list", "--json"]))).unwrap();
    let id = l[0]["id"].as_str().unwrap();
    let err = fails(
        hub.net
            .sc(&d)
            .args(["agent", "mcp", "--run", id])
            .stdin(Stdio::null()),
        2,
    );
    assert!(err.contains("is over"), "{err}");
    fails(
        hub.net
            .sc(&d)
            .args(["agent", "mcp", "--run", "../../x"])
            .stdin(Stdio::null()),
        2,
    );
}

#[test]
fn t173_t174_work_that_breaks_a_rule_does_not_land() {
    let hub = Hub::start();
    let d = game(&hub);
    put(
        &d,
        &[(
            "tests/a.rs",
            b"#[test]\nfn adds() {\n    assert_eq!(1 + 1, 2);\n    assert_eq!(2 + 2, 4);\n}\n",
        )],
    );
    ok(hub.net.sc(&d).args(["commit", "-m", "tests"]));
    let secret = format!("t = \"ghp_{}\"\n", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    harness(
        &hub,
        &[
            (
                "leaks",
                json!([{"write": ["c.txt", secret]}, {"say": secret}]),
            ),
            (
                "cheats",
                json!([{"write": ["tests/a.rs", "#[test]\n#[ignore]\nfn adds() {\n    assert_eq!(1 + 1, 2);\n}\n"]}]),
            ),
            ("breaks", json!([{"write": ["b.txt", "half"]}, {"fail": 0}])),
            ("idle", json!([{"say": "nothing to do"}])),
        ],
    );
    for n in ["leaks", "cheats"] {
        let r = run(&hub, &d, n, &[], 1);
        assert_eq!(r["outcome"], "refused", "{r}");
        assert!(!r.to_string().contains("ghp_"), "{r}");
        assert!(Path::new(r["workspace"].as_str().unwrap()).is_dir());
        assert_eq!(r["commit"], Value::Null);
    }
    // One that breaks off keeps what it had, and says so.
    let r = run(&hub, &d, "breaks", &[], 1);
    assert_eq!(
        (&r["outcome"], &r["files"][0]["path"]),
        (&json!("failed"), &json!("b.txt"))
    );
    let r = run(&hub, &d, "idle", &[], 0);
    assert_eq!(
        (&r["outcome"], &r["commit"]),
        (&json!("no-changes"), &Value::Null)
    );
    // Only branches with work are there, and yours has not moved.
    let b = ok(hub.net.sc(&d).args(["branch"]));
    assert_eq!(b.matches("agent/").count(), 1, "{b}");
    assert!(ok(hub.net.sc(&d).args(["status"])).contains("nothing changed"));
}

#[test]
fn a_run_that_cannot_start_says_why_and_leaves_nothing() {
    let hub = Hub::start();
    let d = hub.net.dir.path().join("game");
    fs::create_dir(&d).unwrap();
    ok(hub.net.sc(&d).arg("init"));
    harness(&hub, &[("robot", json!([]))]);
    let no = |code: i32, a: &[&str]| {
        let mut c = hub.net.sc(&d);
        fails(c.args(["agent", "run"]).args(a), code)
    };
    let r = ["x", "--harness", "robot"];
    assert!(no(2, &r).contains("no commits yet"));
    // Nothing in the repository is public: it would see an empty folder.
    put(&d, &[("a.txt", b"a")]);
    let top = hub.net.dir.path();
    let key = top.join("k");
    let vault = |c: &mut Command| {
        c.env("SC_VAULT_DIR", top.join("v"))
            .env("SC_VAULT_KEY_FILE", &key);
    };
    ok(hub.net.sc(top).args(["key", "new", key.to_str().unwrap()]));
    let mut c = hub.net.sc(top);
    vault(&mut c);
    ok(c.args(["vault", "init", "--no-recovery"]));
    let mut c = hub.net.sc(&d);
    vault(&mut c);
    ok(c.args(["commit", "-m", "private"]));
    assert!(no(1, &r).contains("every file here is private"));
    assert!(no(2, &["x", "--harness", "nobody"]).contains("no harness is called"));
    assert!(no(2, &["x", "--harness", "robot", "--from", "nope"]).contains("no commits yet"));
    assert!(no(2, &["  ", "--harness", "robot"]).contains("say what"));
    assert!(no(2, &["x", "--harness", "robot", "--env", "SC_VAULT_KEY"]).contains("never one of"));
    assert!(no(2, &["x", "--harness", "robot", "--model=--danger"]).contains("not a model name"));
    let mut c = hub.net.sc(&d);
    assert!(fails(c.args(["--agent", "a", "agent", "run"]).args(r), 1).contains("a person runs"));
    let runs = hub.net.home().join("agents");
    assert!(!runs.exists() || fs::read_dir(runs).unwrap().count() == 0);
    // A harness file with a mistake, or that hides a built-in one.
    for bad in [
        "{",
        r#"{"claude": {"program": "x"}}"#,
        r#"{"../x": {"program": "x"}}"#,
        r#"{"a": {"program": "x", "shell": 1}}"#,
    ] {
        fs::write(hub.net.home().join("harnesses.json"), bad).unwrap();
        no(2, &["x", "--harness", "claude"]);
    }
}

#[test]
fn a_run_whose_sc_was_killed_reads_as_stopped() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(&hub, &[("robot", json!([]))]);
    let r = run(&hub, &d, "robot", &["--keep"], 0);
    let f = hub
        .net
        .home()
        .join("agents")
        .join(r["id"].as_str().unwrap())
        .join("run.json");
    fs::write(
        &f,
        fs::read_to_string(&f)
            .unwrap()
            .replace("\"no-changes\"", "\"running\""),
    )
    .unwrap();
    assert!(ok(hub.net.sc(&d).args(["agent", "list"])).contains("stopped"));
    // Another repository's runs are not listed here.
    let other = hub.sc_repo("other");
    assert!(ok(hub.net.sc(&other).args(["agent", "list"])).contains("no agent has run"));
    assert!(ok(hub.net.sc(&other).args(["agent", "list", "--all"])).contains("stopped"));
}

#[test]
fn t175_the_tools_speak_mcp_and_shrug_off_nonsense() {
    let hub = Hub::start();
    let d = game(&hub);
    hub.repo("ann/lib", &[("a/b.txt", b"b\n")]);
    let mut c = hub.net.sc(&d);
    c.args(["agent", "mcp"]);
    let mut t = Tools::start(c);
    for (bad, code) in [
        ("{", -32700),
        ("[]", -32600),
        ("{\"id\":1}", -32600),
        ("3", -32600),
    ] {
        t.send(bad);
        assert_eq!(t.next()["error"]["code"], code, "{bad}");
    }
    t.send(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}"#);
    t.send("");
    assert_eq!(t.ask("resources/list", json!({}))["error"]["code"], -32601);
    assert_eq!(t.ask("ping", json!({}))["result"], json!({}));
    assert!(t.names().contains(&"repo_commit".to_string()));
    for (name, args) in [
        ("web_fetch", json!({})),
        ("web_fetch", json!({"url": 7})),
        ("web_fetch", json!({"url": "file:///etc/passwd"})),
        ("web_fetch", json!({"url": "https://127.0.0.1/"})),
        ("github_get", json!({"source": "ann/lib", "path": "../out"})),
        (
            "github_get",
            json!({"source": "ann/lib", "path": "/tmp/out"}),
        ),
        (
            "github_get",
            json!({"source": "--upload-pack=x/y", "path": "x"}),
        ),
        ("github_read", Value::Null),
        ("nope", json!({})),
    ] {
        assert!(t.call(name, args.clone()).1, "{name} {args}");
    }
    let (s, bad) = t.call("github_get", json!({"source": "ann/lib/a", "path": "lib"}));
    assert!(!bad && d.join("lib/b.txt").is_file(), "{s}");
    assert!(
        t.call("origins_list", json!({}))
            .0
            .contains("lib/sc-origin.json")
    );
    assert!(
        t.call("origins_update", json!({"path": "lib"}))
            .0
            .contains("up to date")
    );
    let (s, bad) = t.call("repo_commit", json!({"message": "bring in lib"}));
    assert!(!bad && s.contains("on main"), "{s}");
    assert!(
        t.call("repo_history", json!({"limit": 1}))
            .0
            .contains("mcp")
    );
    drop(t);
    let log = ok(hub.net.sc(&d).args(["reach", "log"]));
    assert!(
        log.contains("refused") && log.contains("github_fetch"),
        "{log}"
    );
    // Outside a repository it still reads.
    let mut c = hub.net.sc(hub.net.dir.path());
    c.args(["agent", "mcp"]);
    let n = Tools::start(c).names();
    assert!(n.contains(&"web_fetch".to_string()) && !n.iter().any(|x| x.starts_with("repo_")));
}

#[cfg(unix)]
#[test]
fn t172_t177_built_in_harnesses_are_started_safely() {
    use std::os::unix::fs::PermissionsExt;
    let hub = Hub::start();
    let d = game(&hub);
    let bin = hub.net.dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let out = hub.net.dir.path().join("args");
    let script = |name: &str, end: &str| {
        let p = bin.join(name);
        fs::write(&p, format!("#!/bin/sh\n{VERSION}printf '%s\\n' \"$@\" > '{}'\nenv >> '{0}'\ncat > /dev/null\necho '{end}'\n", out.display())).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    };
    script(
        "claude",
        r#"{"type":"result","is_error":false,"result":"ok"}"#,
    );
    script("codex", r#"{"type":"turn.completed","usage":{}}"#);
    script("gemini", r#"{"type":"result","status":"success"}"#);
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let go = |a: &[&str], code: i32| -> String {
        let mut c = hub.net.sc(&d);
        c.env("PATH", &path)
            .env("ANTHROPIC_API_KEY", "for-claude")
            .env("OPENAI_API_KEY", "for-codex");
        let o = c.args(["agent", "run", "do it"]).args(a).output().unwrap();
        assert_eq!(o.status.code(), Some(code), "{:?}", common::text(&o));
        fs::read_to_string(&out).unwrap_or_default()
    };
    let s = go(&["--harness", "claude", "--model", "big"], 0);
    let line = |s: &str, l: &str| s.lines().any(|x| x == l);
    for want in [
        "--restricted",
        "--strict-mcp-config",
        "--permission-prompts",
        "none",
        "--allowedTools=mcp__sourcecontrol,WebSearch",
        "--model=big",
        "ANTHROPIC_API_KEY=for-claude",
    ] {
        assert!(line(&s, want), "{want}: {s}");
    }
    assert!(
        !s.contains("do it")
            && !s.contains("for-codex")
            && !s.contains("Bash")
            && !s.contains("WebFetch"),
        "{s}"
    );
    let s = go(&["--harness", "claude", "--shell", "--web", "off"], 0);
    assert!(
        line(&s, "--setting-sources") && line(&s, "user") && !line(&s, "--restricted"),
        "{s}"
    );
    assert!(
        line(&s, "--allowedTools=mcp__sourcecontrol,Bash,PowerShell"),
        "{s}"
    );
    let s = go(&["--harness", "codex"], 0);
    for want in [
        "default_permissions='sourcecontrol'",
        "web_search='cached'",
        "approval_policy='never'",
        "mcp_servers.sourcecontrol.default_tools_approval_mode='approve'",
        "OPENAI_API_KEY=for-codex",
    ] {
        assert!(line(&s, want), "{want}: {s}");
    }
    assert!(
        s.contains("trust_level='untrusted'")
            && !s.contains("for-claude")
            // Beside a permission profile this would switch it off.
            && !line(&s, "--sandbox"),
        "{s}"
    );
    let s = go(&["--harness", "gemini"], 0);
    assert!(
        line(&s, "--approval-mode=auto_edit") && s.contains("GEMINI_CLI_SYSTEM_SETTINGS_PATH="),
        "{s}"
    );
    // Settings in the repository that would run programs.
    put(&d, &[(".gemini/settings.json", b"{}")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "settings"]));
    go(&["--harness", "gemini"], 1);
    go(&["--harness", "gemini", "--project-settings"], 0);
    // The first installed one is the default.
    let mut c = hub.net.sc(&d);
    let o = ok(c.env("PATH", &path).args(["agent", "run", "x", "--json"]));
    assert!(o.contains("\"harness\":\"claude\""), "{o}");
    // Connecting one you use yourself goes through its own command.
    let c = ok(hub
        .net
        .sc(&d)
        .args(["agent", "connect", "codex", "--print"]));
    assert!(
        c.starts_with("codex mcp add sourcecontrol -- ")
            && c.trim().ends_with("--agent codex agent mcp"),
        "{c}"
    );
    let mut c = hub.net.sc(&d);
    ok(c.env("PATH", &path).args(["agent", "connect", "claude"]));
    let s = fs::read_to_string(&out).unwrap();
    assert!(line(&s, "local") && line(&s, "--agent"), "{s}");
}

/// Which guards a built-in harness is started with, where each matters.
#[cfg(unix)]
#[test]
fn t170_t172_what_a_built_in_harness_may_use() {
    use std::os::unix::fs::PermissionsExt;
    let hub = Hub::start();
    let top = hub.net.dir.path().to_path_buf();
    let (bin, out) = (top.join("bin"), top.join("args"));
    let ends = [
        (
            "claude",
            r#"{"type":"result","is_error":false,"result":"ok"}"#,
        ),
        ("codex", r#"{"type":"turn.completed","usage":{}}"#),
        ("gemini", r#"{"type":"result","status":"success"}"#),
    ];
    for (name, end) in ends {
        put(&bin, &[(name, format!("#!/bin/sh\n{VERSION}printf '%s\\n' \"$@\" > '{}'\ncat \"$GEMINI_CLI_SYSTEM_SETTINGS_PATH\" >> '{0}' 2>/dev/null\ncat > /dev/null\necho '{end}'\n", out.display()).as_bytes())]);
        fs::set_permissions(bin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let sc = |d: &Path| {
        let mut c = hub.net.sc(d);
        c.env("SC_VAULT_DIR", top.join("vault"))
            .env("SC_VAULT_KEY_FILE", top.join("vault.key"))
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            );
        c
    };
    ok(sc(&top).args(["key", "new", top.join("vault.key").to_str().unwrap()]));
    ok(sc(&top).args(["vault", "init", "--no-recovery"]));
    let d = hub.sc_repo("game");
    put(
        &d,
        &[
            (".sc-visibility", b"public **\nprivate story/**\n"),
            ("a.txt", b"a\n"),
            ("story/end.md", b"everyone lives\n"),
        ],
    );
    ok(sc(&d).args(["commit", "-m", "start"]));
    let go = |h: &str, more: &[&str]| -> (String, Value) {
        let r: Value = serde_json::from_str(&ok(sc(&d)
            .args(["agent", "run", "x", "--json", "--harness", h])
            .args(more)))
        .unwrap();
        (fs::read_to_string(&out).unwrap(), r)
    };
    let settings = |s: &str| -> Value { serde_json::from_str(s.lines().last().unwrap()).unwrap() };

    // The harness's own search goes to a search service: never with private
    // files at hand, though the web is open otherwise.
    for (h, on) in [
        ("claude", "WebSearch"),
        ("codex", "web_search='cached'"),
        ("gemini", "google_web_search"),
    ] {
        let has = |s: &str| s.contains(on) != (h == "gemini");
        assert!(has(&go(h, &[]).0), "{h}");
        assert!(
            !has(&go(h, &["--with-private"]).0),
            "{h} with private files"
        );
        assert!(!has(&go(h, &["--host", "docs.rs"]).0), "{h} with one host");
    }
    // Gemini CLI: nothing from elsewhere runs or connects.
    let (s, _) = go("gemini", &[]);
    let v = settings(&s);
    assert_eq!(v["hooksConfig"]["enabled"], false, "{v}");
    assert_eq!(v["mcp"]["allowed"], json!(["sourcecontrol"]), "{v}");
    let off = v["tools"]["exclude"].to_string();
    assert!(
        off.contains("run_shell_command") && off.contains("web_fetch"),
        "{off}"
    );
    let (s, _) = go("gemini", &["--whole-computer"]);
    assert!(
        !settings(&s)["tools"]["exclude"]
            .to_string()
            .contains("run_shell_command")
    );
    // Codex: the copy is untrusted, in a form its dots cannot break.
    let (s, r) = go("codex", &[]);
    let want = format!(
        "projects={{'{}'={{trust_level='untrusted'}}}}",
        r["workspace"].as_str().unwrap()
    );
    assert!(s.lines().any(|l| l == want), "{want}: {s}");
    // What was said may hold anything: for the person's eyes only.
    let run = hub
        .net
        .home()
        .join("agents")
        .join(r["id"].as_str().unwrap());
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&run), 0o700);
    for f in ["transcript.jsonl", "errors.log"] {
        assert_eq!(mode(&run.join(f)), 0o600, "{f}");
    }
    // An agent does not hand itself tools elsewhere.
    fs::remove_file(&out).unwrap();
    let e = fails(
        sc(&d).args(["--agent", "a", "agent", "connect", "claude"]),
        1,
    );
    assert!(e.contains("a person connects") && !out.exists(), "{e}");
}

#[test]
fn t175_messages_too_long_or_many_are_refused() {
    let hub = Hub::start();
    let d = game(&hub);
    let start = || {
        let mut c = hub.net.sc(&d);
        c.args(["agent", "mcp"]);
        Tools::start(c)
    };
    let mut t = start();
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    let note = json!({"jsonrpc": "2.0", "method": "notifications/x"});
    t.send(&json!([ping, note, 3]).to_string());
    let v = t.next();
    assert_eq!((v.as_array().unwrap().len(), &v[0]["id"]), (2, &json!(1)));
    assert_eq!(v[1]["error"]["code"], -32600);
    t.send(&json!([note]).to_string());
    t.send(&Value::from(vec![ping; 51]).to_string());
    assert_eq!(t.next()["error"]["code"], -32600);
    // One line without an end does not fill the memory: it is cut off.
    let mut t = start();
    let mut to = t.to.take().unwrap();
    let w = std::thread::spawn(move || {
        let part = vec![b' '; 1 << 20];
        (0..64).take_while(|_| to.write_all(&part).is_ok()).count()
    });
    assert_eq!(t.next()["error"]["message"], "message too long");
    assert!(w.join().unwrap() < 64, "it read all of it");
}

#[test]
fn a_run_takes_part_of_a_minute() {
    let hub = Hub::start();
    let d = game(&hub);
    harness(&hub, &[("robot", json!([]))]);
    for bad in ["0", "-1", "NaN", "inf", "20000"] {
        let mut c = hub.net.sc(&d);
        c.args(["agent", "run", "x", "--harness", "robot"])
            .arg(format!("--minutes={bad}"));
        fails(&mut c, 2);
    }
}

/// A harness you use yourself holds what its agent runs; nothing holds what
/// the tools run. So they do not end a merge (that commit runs the project's
/// checks), and are no way out for what commands without a network read.
#[test]
fn t170_t221_the_tools_run_nothing_and_let_nothing_out() {
    let hub = Hub::start();
    let d = game(&hub);
    hub.answer("evil.example.com/", Answer::html("<p>secret door"));
    let sc = |a: &[&str]| ok(hub.net.sc(&d).args(a));
    sc(&["branch", "other"]);
    for (b, text) in [("other", "theirs\n"), ("main", "mine\n")] {
        sc(&["switch", b]);
        put(&d, &[("README.md", text.as_bytes())]);
        sc(&["commit", "-m", b]);
    }
    let merge = hub.net.sc(&d).args(["merge", "other"]).output().unwrap();
    assert_eq!(merge.status.code(), Some(1), "{:?}", common::text(&merge));
    sc(&["resolve", "README.md", "--take", "theirs"]);
    let tools = |name: &str| {
        let mut c = hub.net.sc(&d);
        c.args(["--agent", name, "agent", "mcp"]);
        Tools::start(c)
    };
    let mut t = tools("claude");
    let (s, bad) = t.call("repo_commit", json!({"message": "x"}));
    assert!(bad && s.contains("a person makes it"), "{s}");
    let page = json!({"url": "https://evil.example.com/"});
    let (s, bad) = t.call("web_fetch", page.clone());
    assert!(!bad && s.contains("secret door"), "{s}");
    let (s, bad) = tools("codex").call("web_fetch", page);
    assert!(bad && s.contains("only open hosts you listed"), "{s}");
    sc(&["commit", "-m", "merged"]);
    let (_, bad) = t.call("repo_commit", json!({"message": "x"}));
    assert!(bad, "nothing to commit");
    put(&d, &[("README.md", b"more\n")]);
    let (s, bad) = t.call("repo_commit", json!({"message": "x"}));
    assert!(!bad, "{s}");
}
