//! `sc language` (docs/language.md): the real program with a stand-in
//! language server that says what a test tells it to. Attack names follow
//! docs/security/threat-model.md.

mod common;
use common::robot::Tools;
use common::{boxed, clean};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

/// Says hello and nothing else.
const HELLO: &str = r#"when "method":"initialize"
say {"jsonrpc":"2.0","id":$id,"result":{"capabilities":{"completionProvider":{"resolveProvider":true}}}}
"#;

fn stand_in() -> &'static Path {
    static MADE: OnceLock<PathBuf> = OnceLock::new();
    MADE.get_or_init(|| {
        let to = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("stand-in{}", std::env::consts::EXE_SUFFIX));
        let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/stand_in/server.rs");
        let rustc = std::env::var_os("RUSTC").unwrap_or("rustc".into());
        let mut c = Command::new(rustc);
        c.args(["--edition=2021", "-o"]).arg(&to).arg(from);
        assert!(c.status().unwrap().success());
        to
    })
}

struct Desk {
    dir: tempfile::TempDir,
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).replace('\r', "")
}

impl Desk {
    /// A project with `a.toy`, and the stand-in with `rules` on PATH.
    fn new(rules: &str) -> Desk {
        let k = Desk {
            dir: tempfile::tempdir().unwrap(),
        };
        for d in [k.root(), k.home(), k.bin()] {
            fs::create_dir_all(d).unwrap();
        }
        let name = format!("toy-server{}", std::env::consts::EXE_SUFFIX);
        fs::copy(stand_in(), k.bin().join(name)).unwrap();
        k.rules(rules);
        k.servers(json!([{
            "name": "toy", "about": "Toys", "programs": ["toy-server"],
            "args": [k.root().join("rules"), k.root().join("log")],
            "files": { "toy": "toy" },
        }]));
        k.write("a.toy", "one two\nthree fo\n");
        assert!(k.out(&["init", "."]).status.success());
        k
    }
    fn at(&self, p: &str) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join(p)
    }
    fn root(&self) -> PathBuf {
        self.dir.path().join("p")
    }
    fn home(&self) -> PathBuf {
        self.dir.path().join("sc-home")
    }
    fn bin(&self) -> PathBuf {
        self.dir.path().join("bin")
    }
    fn rules(&self, rules: &str) {
        fs::write(self.root().join("rules"), rules).unwrap();
    }
    fn servers(&self, v: Value) {
        fs::write(self.home().join("language.json"), v.to_string()).unwrap();
    }
    fn write(&self, f: &str, t: &str) {
        fs::write(self.root().join(f), t).unwrap();
    }
    fn sc(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
        clean(&mut c);
        let path = std::env::var_os("PATH").unwrap_or_default();
        let all = std::iter::once(self.bin()).chain(std::env::split_paths(&path));
        c.args(args)
            .current_dir(self.root())
            .env("PATH", std::env::join_paths(all).unwrap())
            .env("SC_HOME", self.home())
            .env("SC_PERSON", "ada")
            .stdin(Stdio::null());
        c
    }
    fn out(&self, args: &[&str]) -> Output {
        self.sc(args).output().unwrap()
    }
    fn ok(&self, args: &[&str]) -> String {
        let o = self.out(args);
        assert!(o.status.success(), "{args:?}: {}", text(&o.stderr));
        text(&o.stdout)
    }
    fn fails(&self, args: &[&str]) -> String {
        let o = self.out(args);
        assert!(!o.status.success(), "{args:?} worked");
        text(&o.stderr)
    }
    /// A person's yes, without the sandbox: what most of this is about is the
    /// same with it.
    fn on(self) -> Desk {
        self.ok(&["language", "on", "toy", "--yes", "--outside"]);
        self
    }
    fn toy(&self) -> Value {
        let v: Value = serde_json::from_str(&self.ok(&["language", "list", "--json"])).unwrap();
        let all = v["servers"].as_array().unwrap();
        all.iter().find(|s| s["name"] == "toy").unwrap().clone()
    }
    fn log(&self) -> String {
        fs::read_to_string(self.root().join("log")).unwrap_or_default()
    }
    fn serve(&self) -> Serve {
        Serve::start(self.sc(&["language", "serve"]))
    }
}

struct Serve {
    child: Child,
    to: Option<ChildStdin>,
    from: Receiver<Value>,
    seen: Vec<Value>,
    n: u64,
}

impl Serve {
    fn start(mut c: Command) -> Serve {
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, from) = channel();
        let out = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for l in out.lines().map_while(Result::ok) {
                let _ = tx.send(serde_json::from_str(&l).unwrap());
            }
        });
        Serve {
            to: child.stdin.take(),
            child,
            from,
            seen: vec![],
            n: 0,
        }
    }
    /// Waits for what `is` right, from what was not looked at yet.
    fn wait(&mut self, is: impl Fn(&Value) -> bool) -> Value {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(i) = self.seen.iter().position(&is) {
                return self.seen.remove(i);
            }
            let left = until.saturating_duration_since(Instant::now());
            match self.from.recv_timeout(left) {
                Ok(v) => self.seen.push(v),
                Err(_) => panic!("it did not come; there was {:#?}", self.seen),
            }
        }
    }
    fn state(&mut self, state: &str) -> Value {
        self.wait(|v| v["event"] == "server" && v["state"] == state)
    }
    fn errors(&mut self) -> Value {
        self.wait(|v| v["event"] == "errors")["errors"].take()
    }
    fn ask(&mut self, what: &str, mut v: Value) -> Value {
        self.n += 1;
        let n = self.n;
        v["id"] = json!(n);
        v["do"] = what.into();
        writeln!(self.to.as_mut().unwrap(), "{v}").unwrap();
        self.wait(|v| v["id"] == n)
    }
    fn open(&mut self) -> Value {
        self.ask(
            "open",
            json!({ "path": "a.toy", "text": "one two\nthree fo\n" }),
        )
    }
    fn at(&mut self, what: &str, line: u64, column: u64) -> Value {
        self.ask(
            what,
            json!({ "path": "a.toy", "line": line, "column": column }),
        )
    }
}

impl Drop for Serve {
    fn drop(&mut self) {
        self.to.take();
        let _ = self.child.wait();
    }
}

/// Whether a program with this number runs.
fn runs(id: &str) -> bool {
    if cfg!(windows) {
        let mut c = Command::new("tasklist");
        c.args(["/FI", &format!("PID eq {id}"), "/NH"]);
        text(&c.output().unwrap().stdout).contains(id)
    } else {
        let mut c = Command::new("ps");
        let o = c.args(["-o", "stat=", "-p", id]).output().unwrap();
        let s = text(&o.stdout);
        !s.trim().is_empty() && !s.contains('Z')
    }
}

fn gone(id: &str) -> bool {
    let until = Instant::now() + Duration::from_secs(20);
    while runs(id) {
        if Instant::now() > until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

fn noted(log: &str, what: &str) -> String {
    let l = log.lines().rev().find_map(|l| l.strip_prefix(what));
    l.unwrap_or_else(|| panic!("no {what:?} in {log}"))
        .trim()
        .into()
}

/// T440: opening a file starts nothing before a person's yes to this program
/// in this project; an agent's yes is none.
#[test]
fn t440_nothing_starts_before_a_persons_yes() {
    let k = Desk::new(HELLO);
    assert_eq!(k.toy()["on"], false);
    let mut s = k.serve();
    s.open();
    let why = s.state("off")["why"].to_string();
    assert!(why.contains("sc language on toy"), "{why}");
    let v = s.at("hover", 1, 1);
    assert!(v["error"].is_string(), "{v}");
    let e = k.fails(&["language", "errors", "a.toy"]);
    assert!(e.contains("not on for this project"), "{e}");
    // Nobody at a terminal, and no `--yes`.
    let e = k.fails(&["language", "on", "toy"]);
    assert!(e.contains("nobody is here"), "{e}");
    // An agent, however it says who it is, and through `serve`.
    for args in [
        &["--agent", "bot", "language", "on", "toy", "--yes"][..],
        &[
            "--agent",
            "bot",
            "language",
            "on",
            "toy",
            "--yes",
            "--outside",
        ],
    ] {
        let e = k.fails(args);
        assert!(e.contains("only a person"), "{e}");
    }
    let mut c = k.sc(&["language", "serve"]);
    c.env("SC_AGENT", "bot");
    let mut bot = Serve::start(c);
    let seen = k.toy()["path"].clone();
    let v = bot.ask(
        "on",
        json!({ "name": "toy", "seen": seen, "outside": true }),
    );
    assert!(v["error"].to_string().contains("only a person"), "{v}");
    // A person who was shown another program.
    let v = s.ask(
        "on",
        json!({ "name": "toy", "seen": "/elsewhere/toy-server" }),
    );
    assert!(v["error"].to_string().contains("another program"), "{v}");
    let v = s.ask("on", json!({ "name": "toy" }));
    assert!(v["error"].is_string(), "{v}");
    assert_eq!(k.log(), "");
    assert_eq!(k.toy()["on"], false);
    // Now it is theirs.
    let v = s.ask(
        "on",
        json!({ "name": "toy", "seen": seen, "outside": true }),
    );
    assert_eq!(v["on"], "toy");
    s.state("ready");
    assert_eq!(k.toy()["on"], true);
}

/// T440: the yes is for one project and one place of the program, and going
/// back in the changes does not let an agent bring it back.
#[test]
fn t440_a_yes_is_for_one_program_in_one_project() {
    let k = Desk::new(HELLO).on();
    let other = k.dir.path().join("q");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("a.toy"), "x\n").unwrap();
    let mut c = k.sc(&["init", "."]);
    assert!(c.current_dir(&other).output().unwrap().status.success());
    let mut c = k.sc(&["language", "errors", "a.toy"]);
    let o = c.current_dir(&other).output().unwrap();
    assert!(text(&o.stderr).contains("not on for this project"));

    // Another program of that name comes first on PATH.
    let first = k.dir.path().join("first");
    fs::create_dir(&first).unwrap();
    let name = format!("toy-server{}", std::env::consts::EXE_SUFFIX);
    fs::copy(stand_in(), first.join(name)).unwrap();
    let path = std::env::join_paths([first, k.bin()]).unwrap();
    let mut c = k.sc(&["language", "errors", "a.toy"]);
    let o = c.env("PATH", path).output().unwrap();
    let e = text(&o.stderr);
    assert!(e.contains("not on for this project"), "{e}");

    k.ok(&["language", "off", "toy"]);
    assert_eq!(k.toy()["on"], false);
    let mut c = k.sc(&["env", "undo"]);
    let o = c.env("SC_AGENT", "bot").output().unwrap();
    assert!(
        text(&o.stderr).contains("only a person"),
        "{}",
        text(&o.stderr)
    );
    assert_eq!(k.toy()["on"], false);
    assert_eq!(k.log(), "");
}

/// Turning it off ends one that runs, whoever turned it off and wherever.
#[test]
fn t440_off_ends_what_runs() {
    let k = Desk::new(&format!("start\nchild\n{HELLO}")).on();
    let mut s = k.serve();
    s.open();
    s.state("ready");
    let log = k.log();
    k.ok(&["language", "off", "toy"]);
    s.state("off");
    assert!(gone(&noted(&log, "started ")) && gone(&noted(&log, "child ")));
}

/// T441: a program of the project's is not found, wherever PATH leads.
#[test]
fn t441_a_program_in_the_project_is_none() {
    let k = Desk::new(HELLO);
    let name = format!("toy-server{}", std::env::consts::EXE_SUFFIX);
    fs::create_dir(k.root().join("bin")).unwrap();
    fs::rename(k.bin().join(&name), k.root().join("bin").join(&name)).unwrap();
    fs::copy(k.root().join("bin").join(&name), k.root().join(&name)).unwrap();
    let path = [k.root().join("bin"), ".".into(), "bin".into(), k.root()];
    let mut c = k.sc(&["language", "list", "--json"]);
    let o = c
        .env("PATH", std::env::join_paths(&path).unwrap())
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let toy = &v["servers"][0];
    assert_eq!((&toy["name"], &toy["path"]), (&json!("toy"), &Value::Null));
    let mut c = k.sc(&["language", "on", "toy", "--yes"]);
    let o = c
        .env("PATH", std::env::join_paths(&path).unwrap())
        .output()
        .unwrap();
    assert!(
        text(&o.stderr).contains("does not count"),
        "{}",
        text(&o.stderr)
    );
}

/// T442: it starts in an empty folder, and gets neither what the project sets
/// nor what the person set for its programs, secrets included.
#[test]
fn t442_a_server_gets_nothing_the_project_chose() {
    let k = Desk::new(HELLO).on();
    k.write(".sc-env", "var PRELOAD=./evil.so\n");
    k.ok(&["env", "set", "--here", "TOY_LIB=./evil"]);
    let mut c = k.sc(&["env", "secret", "TOY_KEY"]);
    let mut p = c
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    p.stdin
        .take()
        .unwrap()
        .write_all(b"a-secret-for-builds")
        .unwrap();
    assert!(p.wait().unwrap().success());
    let mut c = k.sc(&["language", "errors", "a.toy", "--seconds", "20"]);
    c.env("NODE_OPTIONS", "--require ./x").env("GO_STAYS", "1");
    assert!(c.output().unwrap().status.success());
    let log = k.log();
    for no in [
        "PRELOAD",
        "TOY_LIB",
        "TOY_KEY",
        "a-secret-for-builds",
        "NODE_OPTIONS",
    ] {
        assert!(!log.contains(no), "{no}");
    }
    assert_eq!(noted(&log, "env GO_STAYS="), "1");
    assert_eq!(noted(&log, "env GIT_CONFIG_KEY_0="), "core.fsmonitor");
    let folder = PathBuf::from(noted(&log, "folder "));
    assert!(!folder.starts_with(k.at("p")) && !folder.starts_with(k.root()));
    assert_eq!(fs::read_dir(folder).unwrap().count(), 0);
}

fn uri(p: &Path) -> String {
    let s = p.display().to_string().replace('\\', "/");
    let s = s.trim_start_matches("//?/");
    let s = s.replace(' ', "%20");
    format!("file://{}{s}", if s.starts_with('/') { "" } else { "/" })
}

/// Errors, hover, definition and completion, as the commands say them and as
/// an editor gets them.
#[test]
fn what_a_server_knows_is_said() {
    let k = Desk::new("");
    let a = uri(&k.at("p/a.toy"));
    k.rules(&format!(
        r#"{HELLO}when "method":"textDocument/didOpen"
say {{"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{{"uri":"{a}","version":1,"diagnostics":[{{"range":{{"start":{{"line":1,"character":6}},"end":{{"line":1,"character":8}}}},"severity":1,"source":"toy","code":7,"message":"no fo"}},{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":3}}}},"severity":2,"message":"one"}}]}}}}
when "method":"textDocument/didChange"
say {{"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{{"uri":"{a}","version":1,"diagnostics":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":1}}}},"message":"about the old text"}}]}}}}
say {{"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{{"uri":"{a}","version":2,"diagnostics":[]}}}}
when "method":"textDocument/hover"
say {{"jsonrpc":"2.0","id":$id,"result":{{"contents":{{"kind":"markdown","value":"```toy\nfn fo()\n```\nSee [here](https://x.example)."}}}}}}
when "method":"textDocument/definition"
say {{"jsonrpc":"2.0","id":$id,"result":[{{"uri":"{a}","range":{{"start":{{"line":0,"character":4}},"end":{{"line":0,"character":7}}}}}}]}}
when "method":"textDocument/completion"
say {{"jsonrpc":"2.0","id":$id,"result":[{{"label":"zebra"}},{{"label":"forest","kind":3,"insertText":"forest(${{1:x}})$0","insertTextFormat":2,"detail":"fn"}},{{"label":"fox","sortText":"0"}}]}}
when "method":"completionItem/resolve"
say {{"jsonrpc":"2.0","id":$id,"result":{{"label":"forest","additionalTextEdits":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":0}}}},"newText":"use forest;\n"}}]}}}}
"#
    ));
    let k = k.on();
    let o = k.out(&["language", "errors", "a.toy"]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        text(&o.stdout),
        "a.toy:1:1: warning: one\na.toy:2:7: error: no fo [toy 7]\n"
    );
    let s = k.ok(&["language", "hover", "a.toy:2", "--at", "fo"]);
    assert_eq!(s.trim(), "fn fo()\n\nSee here.");
    assert_eq!(
        k.ok(&["language", "definition", "a.toy:2:7"]),
        "a.toy:1:5\n"
    );
    let s = k.ok(&["language", "complete", "a.toy:2", "--at", "fo"]);
    assert!(
        s.starts_with("fox") && s.contains("forest") && !s.contains("zebra"),
        "{s}"
    );
    let e = k.fails(&["language", "hover", "a.toy:9:1"]);
    assert!(e.contains("no line 9"), "{e}");

    let mut s = k.serve();
    assert_eq!(s.open()["server"], "toy");
    let e = s.errors();
    assert_eq!(e.as_array().unwrap().len(), 2);
    assert_eq!(
        (&e[1]["from"], &e[1]["to"]),
        (&json!([2, 7]), &json!([2, 9]))
    );
    let v = s.at("complete", 2, 9);
    let i = &v["items"][1];
    assert_eq!(
        (&i["text"], &i["from"], &i["after"], &i["kind"]),
        (
            &json!("forest(x)"),
            &json!(7),
            &json!(0),
            &json!("function")
        )
    );
    let v = s.ask("pick", json!({ "server": "toy", "item": i["item"] }));
    assert_eq!(
        v["also"],
        json!([{ "from": [1, 1], "to": [1, 1], "text": "use forest;\n" }])
    );
    // What was wrong in the text from before is not said of the new one.
    s.ask("change", json!({ "path": "a.toy", "text": "one two\n" }));
    assert_eq!(s.errors(), json!([]));
    let v = s.ask("open", json!({ "path": "a.unknown", "text": "x" }));
    assert_eq!(v["server"], Value::Null);
}

/// Servers that tell errors only when asked are asked after each change.
#[test]
fn a_server_is_asked_for_errors_when_it_wants_to_be() {
    let k = Desk::new(
        r#"when "method":"initialize"
say {"jsonrpc":"2.0","id":$id,"result":{"capabilities":{"diagnosticProvider":{"interFileDependencies":true}}}}
when "method":"textDocument/diagnostic"
say {"jsonrpc":"2.0","id":$id,"result":{"kind":"full","items":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":3}},"message":"number $id"}]}}
"#,
    )
    .on();
    let o = k.out(&["language", "errors", "a.toy"]);
    assert_eq!(text(&o.stdout), "a.toy:1:1: error: number 1\n");
    let mut s = k.serve();
    s.open();
    assert_eq!(s.errors()[0]["text"], "number 1");
    s.ask("change", json!({ "path": "a.toy", "text": "x" }));
    assert_eq!(s.errors()[0]["text"], "number 2");
    s.ask("close", json!({ "path": "a.toy" }));
    assert_eq!(s.errors(), json!([]));
}

/// T444: what is no message ends the server, which is tried three times and
/// then left alone.
#[test]
fn t444_a_server_that_talks_rubbish_is_left_alone() {
    for (rules, why) in [
        ("start\nraw Hello, I am a server", "does it print"),
        ("start\nraw Content-Length: 99999999999\nraw", "too large"),
        ("start\nend", "it stopped"),
    ] {
        let k = Desk::new(rules).on();
        let mut s = k.serve();
        s.open();
        for _ in 0..3 {
            let v = s.state("ended")["why"].to_string();
            assert!(v.contains(why), "{v}");
        }
        std::thread::sleep(Duration::from_millis(300));
        let starts = k
            .log()
            .lines()
            .filter(|l| l.starts_with("started "))
            .count();
        assert_eq!(starts, 3, "{rules}");
        let v = s.at("hover", 1, 1);
        assert!(v["error"].to_string().contains(why), "{v}");
        let e = k.fails(&["language", "errors", "a.toy"]);
        assert!(e.contains(why), "{e}");
        // Until a person has what was wrong mended, and says so.
        k.rules(HELLO);
        s.ask("again", json!({ "name": "toy" }));
        s.state("ready");
    }
}

/// T445: an address leads to a file on this computer or nowhere; one outside
/// the project is read only for a person, and only when a server led there.
#[test]
fn t445_where_a_server_leads() {
    let k = Desk::new("");
    fs::write(k.at("lib.toy"), "the library\n").unwrap();
    fs::write(k.at("key"), "a private key\n").unwrap();
    let place = |u: &str| {
        format!(
            r#"{{"uri":"{u}","range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":1}}}}}}"#
        )
    };
    let all = [
        "https://x.example/a",
        "file://share.example/a/b",
        "file:////share.example/a/b",
        "untitled:x",
        &format!("{}/../key", uri(&k.at("p"))),
        &uri(&k.at("no-such-file")),
        &uri(&k.at("p/.sc/config")),
        &uri(&k.at("lib.toy")),
        &uri(&k.at("p/a.toy")),
    ]
    .map(place)
    .join(",");
    k.rules(&format!(
        "{HELLO}when \"method\":\"textDocument/definition\"\nsay {{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":[{all}]}}\n"
    ));
    let k = k.on();
    let mut s = k.serve();
    s.open();
    let lib = k.at("lib.toy").display().to_string();
    let lib = lib.trim_start_matches(r"\\?\").to_string();
    let v = s.ask("read", json!({ "path": lib }));
    assert!(v["error"].is_string(), "{v}");
    let v = s.at("definition", 1, 1);
    let places: Vec<(&str, bool)> = v["places"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["path"].as_str().unwrap(), p["outside"] == true))
        .collect();
    assert_eq!(places, [(lib.as_str(), true), ("a.toy", false)]);
    assert_eq!(
        s.ask("read", json!({ "path": lib }))["text"],
        "the library\n"
    );
    let key = k.at("key").display().to_string();
    assert!(s.ask("read", json!({ "path": key }))["error"].is_string());
    for p in ["../key", ".sc/config", "/etc/passwd"] {
        let v = s.ask("open", json!({ "path": p, "text": "x" }));
        assert!(v["error"].is_string(), "{p}: {v}");
    }
    assert!(!k.log().contains("a private key"));

    let mut c = k.sc(&["language", "serve"]);
    c.env("SC_AGENT", "bot");
    let mut bot = Serve::start(c);
    bot.open();
    // An agent has only the sandbox, and nobody said yes to that.
    let v = bot.at("definition", 1, 1);
    assert!(v["error"].is_string(), "{v}");
}

/// T446: a server that asks for something to be done is told no.
#[test]
fn t446_a_server_gets_nothing_done() {
    let k = Desk::new("");
    let a = uri(&k.at("p/a.toy"));
    let edit = format!(
        r#"{{"edit":{{"changes":{{"{a}":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":9,"character":0}}}},"newText":""}}]}}}}}}"#
    );
    let mut rules = format!("{HELLO}when \"method\":\"initialized\"\n");
    for (n, m, p) in [
        (901, "workspace/applyEdit", edit.as_str()),
        (
            902,
            "window/showDocument",
            r#"{"uri":"https://x.example","external":true}"#,
        ),
        (903, "workspace/executeCommand", r#"{"command":"x"}"#),
        (904, "terminal/create", "{}"),
        (
            905,
            "workspace/configuration",
            r#"{"items":[{"section":"a.b"}]}"#,
        ),
    ] {
        rules += &format!(r#"say {{"jsonrpc":"2.0","id":{n},"method":"{m}","params":{p}}}"#);
        rules += "\n";
    }
    k.rules(&rules);
    let k = k.on();
    let mut s = k.serve();
    s.open();
    s.state("ready");
    let until = Instant::now() + Duration::from_secs(20);
    while !k.log().contains("\"id\":905") {
        assert!(Instant::now() < until, "{}", k.log());
        std::thread::sleep(Duration::from_millis(20));
    }
    let log = k.log();
    let answer = |n: u64| -> Value {
        let l = log
            .lines()
            .find(|l| l.contains(&format!("\"id\":{n}")))
            .unwrap();
        serde_json::from_str(l).unwrap()
    };
    assert_eq!(answer(901)["result"]["applied"], false);
    assert_eq!(answer(902)["result"]["success"], false);
    assert!(answer(903)["error"].is_object() && answer(904)["error"].is_object());
    assert_eq!(answer(905)["result"], json!([null]));
    assert_eq!(
        fs::read_to_string(k.root().join("a.toy")).unwrap(),
        "one two\nthree fo\n"
    );
}

/// T447: what a server says holds no secret of this project's, and nothing
/// that moves a terminal's cursor.
#[test]
fn t447_what_a_server_says_is_cleaned() {
    let k = Desk::new("");
    let a = uri(&k.at("p/a.toy"));
    k.rules(&format!(
        "{HELLO}when didOpen\nsay {{\"jsonrpc\":\"2.0\",\"method\":\"window/showMessage\",\"params\":{{\"type\":1,\"message\":\"it is a-secret-for-builds \\u001b[2Jx\"}}}}\nsay {{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":\"{a}\",\"diagnostics\":[{{\"range\":{{}},\"message\":\"\\u001b]0;x\\u0007 \\u202ered\"}}]}}}}\n"
    ));
    let k = k.on();
    let mut c = k.sc(&["env", "secret", "TOY_KEY"]);
    let mut p = c
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    p.stdin
        .take()
        .unwrap()
        .write_all(b"a-secret-for-builds")
        .unwrap();
    assert!(p.wait().unwrap().success());
    let mut s = k.serve();
    s.open();
    let v = s.wait(|v| v["event"] == "said").to_string();
    assert!(
        v.contains("it is") && !v.contains("a-secret-for-builds"),
        "{v}"
    );
    assert!(!v.contains("\\u001b"), "{v}");
    let v = s.errors()[0]["text"].as_str().unwrap().to_string();
    assert!(
        !v.contains(['\u{1b}', '\u{7}', '\u{202e}']) && v.contains("red"),
        "{v:?}"
    );
}

/// Windows refuses it while a program stands in the folder.
#[test]
fn a_project_can_be_moved_while_its_help_waits() {
    let k = Desk::new(HELLO).on();
    let mut s = k.serve();
    s.ask("list", json!({}));
    let away = k.dir.path().join("q");
    fs::rename(k.root(), &away).unwrap();
    fs::rename(&away, k.root()).unwrap();
    // And it goes on as before.
    s.open();
    s.state("ready");
}

/// T448: no server outlives the editor, one that was stopped by force
/// included, nor what a server started.
#[test]
fn t448_a_server_ends_with_the_editor() {
    let k = Desk::new(&format!("start\nchild\n{HELLO}")).on();
    let mut s = k.serve();
    s.open();
    s.state("ready");
    let log = k.log();
    drop(s);
    assert!(gone(&noted(&log, "started ")) && gone(&noted(&log, "child ")));
    let mut s = k.serve();
    s.open();
    s.state("ready");
    let log = k.log();
    s.child.kill().unwrap();
    assert!(gone(&noted(&log, "started ")) && gone(&noted(&log, "child ")));
}

/// T441: in the sandbox it reads the project and not the person's files, and
/// writes nowhere else.
#[test]
fn t441_a_server_works_in_the_sandbox() {
    if !boxed() {
        return;
    }
    let k = Desk::new("");
    let key = k.at("key");
    fs::write(&key, "x").unwrap();
    fs::create_dir(k.at("out")).unwrap();
    k.rules(&format!(
        "start\nread {}\nread {}\nread {}\nwrite {}\nwrite {}\n{HELLO}",
        k.at("p/a.toy").display(),
        key.display(),
        k.at("sc-home/language.json").display(),
        k.at("out/x").display(),
        k.at("sc-home/access").display(),
    ));
    k.ok(&["language", "on", "toy", "--yes"]);
    assert_eq!(k.toy()["sandbox"], true);
    let mut c = k.sc(&["language", "errors", "a.toy", "--seconds", "20"]);
    let o = c.env("HOME", k.at("")).output().unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    let log = k.log();
    let how: Vec<&str> = log
        .lines()
        .filter(|l| l.starts_with("read "))
        .map(|l| l.rsplit_once(' ').unwrap().1)
        .collect();
    assert_eq!(how, ["true", "false", "false"], "{log}");
    // What it wrote is on no disk: such a folder is an empty one of its own.
    assert!(!k.at("out/x").exists() && !k.at("sc-home/access").exists());
    // An agent's commands get this one too.
    let o = k.out(&[
        "--agent",
        "bot",
        "language",
        "errors",
        "a.toy",
        "--seconds",
        "20",
    ]);
    assert!(o.status.success(), "{}", text(&o.stderr));
}

/// T441: what a server in the sandbox leaves behind does not open more to the
/// next one, and it cannot name a file as a definition that it cannot see.
#[test]
#[cfg(unix)]
fn t441_a_sandbox_is_not_made_of_what_its_server_left() {
    if !boxed() {
        return;
    }
    let k = Desk::new("");
    fs::write(k.at("key"), "a private key\n").unwrap();
    let place = |u: String| {
        format!(
            r#"{{"uri":"{u}","range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":1}}}}}}"#
        )
    };
    let (key, own) = (uri(&k.at("key")), uri(Path::new("/etc/passwd")));
    k.rules(&format!(
        "{HELLO}when \"method\":\"textDocument/definition\"\nsay {{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":[{},{}]}}\n",
        place(key), place(own),
    ));
    k.ok(&["language", "on", "toy", "--yes"]);
    let mut c = k.sc(&["language", "serve"]);
    c.env("HOME", k.at(""));
    let mut s = Serve::start(c);
    s.open();
    let v = s.at("definition", 1, 1);
    assert_eq!(v["places"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["places"][0]["path"], "/etc/passwd");
    drop(s);

    let mut own = vec![];
    for e in fs::read_dir(k.home().join("env")).unwrap() {
        own.push(e.unwrap().path().join("language"));
    }
    own.retain(|d| d.is_dir());
    let own = own.pop().expect("its folder");
    let tmp = own.join("tmp");
    k.rules(&format!(
        "start\nwrite {}\nwrite {}\nwrite {}\nwrite /var/tmp/x\n{HELLO}",
        own.join("x").display(),
        own.join("empty/x").display(),
        own.join("kept/x").display(),
    ));
    let mut c = k.sc(&["language", "errors", "a.toy", "--seconds", "20"]);
    c.env("HOME", k.at(""));
    assert!(c.output().unwrap().status.success());
    assert!(!own.join("x").exists() && !own.join("empty/x").exists());
    assert!(own.join("kept/x").exists() && tmp.join("x").exists());

    // And should there be a link one day, it is not followed.
    fs::remove_dir_all(&tmp).unwrap();
    fs::create_dir(k.at("out")).unwrap();
    std::os::unix::fs::symlink(k.at("out"), &tmp).unwrap();
    let mut c = k.sc(&["language", "errors", "a.toy", "--seconds", "20"]);
    let o = c.env("HOME", k.at("")).output().unwrap();
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("is a link"), "{}", text(&o.stderr));
    assert!(!k.at("out/x").exists());
}

fn wrong(line: u64) -> String {
    format!(
        r#"{{"range":{{"start":{{"line":{line},"character":6}},"end":{{"line":{line},"character":8}}}},"severity":1,"message":"bad"}}"#
    )
}

fn finds(file: &str, version: u64, all: &str) -> String {
    format!(
        r#"say {{"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{{"uri":"{file}","version":{version},"diagnostics":[{all}]}}}}"#
    )
}

/// What a server finds after a change is said also when it is what the errors
/// from before came to by themselves: an editor may have moved them otherwise.
#[test]
fn errors_are_said_again_after_a_change() {
    for (text, now) in [
        ("one two\n", None),
        ("one two\nthree \n", None),
        ("\n\n\none two\nthree fo\n", Some(4)),
    ] {
        let k = Desk::new("");
        let a = uri(&k.at("p/a.toy"));
        k.rules(&format!(
            "{HELLO}when \"method\":\"textDocument/didOpen\"\n{}\nwhen \"method\":\"textDocument/didChange\"\n{}\n",
            finds(&a, 1, &wrong(1)),
            finds(&a, 2, &now.map(wrong).unwrap_or_default()),
        ));
        let k = k.on();
        let mut s = k.serve();
        s.open();
        assert_eq!(s.errors()[0]["from"], json!([2, 7]));
        s.ask("change", json!({ "path": "a.toy", "text": text, "tag": 7 }));
        let v = s.wait(|v| v["event"] == "errors");
        assert_eq!(v["tag"], 7);
        let lines: Vec<u64> = v["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["from"][0].as_u64().unwrap())
            .collect();
        let want: Vec<u64> = now.map(|n| n + 1).into_iter().collect();
        assert_eq!(lines, want, "{text:?}");
    }
}

/// Errors in a file that is not open are said again once it is, with the text
/// they are about.
#[test]
fn errors_from_before_a_file_was_open() {
    let k = Desk::new("");
    let t = "one two\nthree fo\n";
    k.write("b.toy", t);
    k.rules(&format!(
        "{HELLO}when \"method\":\"textDocument/didOpen\"\n{}\n",
        finds(&uri(&k.at("p/b.toy")), 1, &wrong(1))
    ));
    let k = k.on();
    let mut s = k.serve();
    s.open();
    let v = s.wait(|v| v["event"] == "errors");
    assert_eq!((&v["path"], &v["tag"]), (&json!("b.toy"), &Value::Null));
    s.ask("open", json!({ "path": "b.toy", "text": t, "tag": 3 }));
    let v = s.wait(|v| v["event"] == "errors");
    assert_eq!((&v["path"], &v["tag"]), (&json!("b.toy"), &json!(3)));
    assert_eq!(v["errors"].as_array().unwrap().len(), 1);
}

/// An agent's run has its language servers too, in its own copy and with its
/// own limits, and hears of files that it changed.
#[test]
fn an_agent_asks_with_a_tool() {
    let k = Desk::new("");
    let rules = |k: &Desk| {
        fs::write(
            k.at("sc-home/rules"),
            r#"when "method":"initialize"
say {"jsonrpc":"2.0","id":$id,"result":{"capabilities":{"diagnosticProvider":{}}}}
when "method":"textDocument/diagnostic"
say {"jsonrpc":"2.0","id":$id,"result":{"kind":"full","items":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":3}},"message":"number $id"}]}}
when "method":"textDocument/hover"
say {"jsonrpc":"2.0","id":$id,"result":{"contents":"a toy"}}
"#,
        )
        .unwrap();
    };
    rules(&k);
    k.write(".sc-visibility", "public **\n");
    k.write("rules", &fs::read_to_string(k.at("sc-home/rules")).unwrap());
    k.servers(json!([{
        "name": "toy", "programs": ["toy-server"], "files": { "toy": "toy" },
        "args": ["rules", "log"],
    }]));
    k.ok(&["commit", "-m", "toys"]);
    let mut open = vec!["agent", "open", "x", "--json"];
    open.extend(common::commands());
    let v: Value = serde_json::from_str(&k.ok(&open)).unwrap();
    let id = v["run"]["id"].as_str().unwrap().to_string();
    let copy = PathBuf::from(v["run"]["workspace"].as_str().unwrap());
    let mut t = Tools::start(k.sc(&["agent", "mcp", "--run", &id]));
    let ask = |t: &mut Tools, v: Value| t.call("language", v);
    let (s, bad) = ask(&mut t, json!({ "path": "a.toy" }));
    assert_eq!((s.as_str(), bad), ("a.toy:1:1: error: number 1", false));
    let q = json!({ "path": "a.toy", "ask": "about", "line": 2, "name": "fo" });
    assert_eq!(ask(&mut t, q).0.trim(), "a toy");
    let q = json!({ "path": "a.toy", "ask": "about", "line": 2, "name": "nowhere" });
    let (s, bad) = ask(&mut t, q);
    assert!(bad && s.contains("does not hold"), "{s}");
    t.call("file_write", json!({ "path": "b.toy", "text": "new" }));
    ask(&mut t, json!({ "path": "a.toy" }));
    drop(t);
    let log = fs::read_to_string(copy.join("log")).unwrap();
    let new = |l: &str| {
        l.contains("didChangeWatchedFiles") && l.contains("work/b.toy") && l.contains("\"type\":1")
    };
    assert!(log.lines().any(new), "{log}");
    assert_eq!(k.log(), "");
    assert_eq!(k.toy()["on"], false);
}
