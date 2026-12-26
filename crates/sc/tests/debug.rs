//! `sc debug` (docs/debug.md): the real program with a stand-in debugger
//! that says what a test tells it to. Attack names follow
//! docs/security/threat-model.md.

mod common;
mod stand_in;
use common::robot::Tools;
use common::{boxed, clean};
use serde_json::{Value, json};
use stand_in::{Serve, gone, noted, runs, stand_in, text};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

/// Says hello and starts a program that runs.
const RUNS: &str = r#"when "command":"initialize"
say {"type":"response","request_seq":$id,"success":true,"command":"initialize","body":{"supportsConfigurationDoneRequest":true,"supportsFunctionBreakpoints":true,"exceptionBreakpointFilters":[{"filter":"rust_panic"},{"filter":"cpp_throw"}]}}
when "command":"launch"
say {"type":"response","request_seq":$id,"success":true,"command":"launch"}
say {"type":"event","event":"initialized"}
when "command":"setBreakpoints"
say {"type":"response","request_seq":$id,"success":true,"body":{"breakpoints":[{"id":1,"verified":true,"line":2},{"id":2,"verified":false,"message":"no code there"}]}}
when "command":"setExceptionBreakpoints"
say {"type":"response","request_seq":$id,"success":true}
when "command":"setFunctionBreakpoints"
say {"type":"response","request_seq":$id,"success":true}
"#;

/// And stops at line 2 at once, in `$ROOT/a.c`.
const STOPS: &str = r#"when "command":"configurationDone"
say {"type":"response","request_seq":$id,"success":true}
say {"type":"event","event":"stopped","body":{"reason":"breakpoint","description":"breakpoint 1.1","threadId":7}}
when "command":"threads"
say {"type":"response","request_seq":$id,"success":true,"body":{"threads":[{"id":7,"name":"main"},{"id":8,"name":"other"}]}}
when "command":"stackTrace"
say {"type":"response","request_seq":$id,"success":true,"body":{"stackFrames":[{"id":70,"name":"inner","line":2,"column":3,"source":{"path":"$ROOT/a.c"}},{"id":71,"name":"main","line":9,"column":1,"source":{"path":"$OUT/lib.c"}},{"id":72,"name":"start","line":0,"column":0}],"totalFrames":3}}
when "command":"scopes"
say {"type":"response","request_seq":$id,"success":true,"body":{"scopes":[{"name":"Locals","variablesReference":100,"expensive":false},{"name":"Registers","variablesReference":101,"expensive":false}]}}
when "variablesReference":100}
say {"type":"response","request_seq":$id,"success":true,"body":{"variables":[{"name":"n","value":"3","type":"int","variablesReference":0},{"name":"list","value":"size=2","type":"list","variablesReference":102,"indexedVariables":2}]}}
when "variablesReference":102}
say {"type":"response","request_seq":$id,"success":true,"body":{"variables":[{"name":"[0]","value":"1","variablesReference":0},{"name":"[1]","value":"2","variablesReference":0}]}}
when "command":"evaluate"
say {"type":"response","request_seq":$id,"success":true,"body":{"result":"4","type":"int","variablesReference":0}}
when "command":"continue"
say {"type":"response","request_seq":$id,"success":true}
say {"type":"event","event":"output","body":{"category":"stdout","output":"done\n"}}
say {"type":"event","event":"exited","body":{"exitCode":3}}
say {"type":"event","event":"terminated"}
"#;

struct Desk {
    dir: tempfile::TempDir,
}

impl Desk {
    /// An empty project.
    fn bare() -> Desk {
        let k = Desk {
            dir: tempfile::tempdir().unwrap(),
        };
        for d in [k.root(), k.home(), k.bin()] {
            fs::create_dir_all(d).unwrap();
        }
        assert!(k.out(&["init", "."]).status.success());
        k
    }
    /// A project with a program `prog`, and the stand-in as the debugger.
    fn new(rules: &str) -> Desk {
        let k = Desk::bare();
        let name = format!("lldb-dap{}", std::env::consts::EXE_SUFFIX);
        fs::copy(stand_in(), k.bin().join(name)).unwrap();
        k.write("a.c", "one\ntwo\nthree\n");
        k.write(&format!("prog{}", std::env::consts::EXE_SUFFIX), "");
        fs::write(k.dir.path().join("lib.c"), "a library\n").unwrap();
        k.rules(rules);
        k.ok(&["settings", "set", "debugger", "lldb-dap"]);
        k
    }
    fn real(&self) -> PathBuf {
        let p = self.dir.path().canonicalize().unwrap();
        // As programs write it on Windows.
        PathBuf::from(p.to_str().unwrap().trim_start_matches(r"\\?\"))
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
        let of = |p: PathBuf| p.display().to_string().replace('\\', "\\\\");
        let rules = rules
            .replace("$ROOT", &of(self.real().join("p")))
            .replace("$OUT", &of(self.real()));
        fs::write(self.root().join("rules"), rules).unwrap();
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
            .env("STAND_IN", self.root())
            // CI builds the tests without what a debugger reads. A program
            // that is debugged here is built as anyone's is.
            .env_remove("CARGO_PROFILE_DEV_DEBUG")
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
    fn log(&self) -> String {
        fs::read_to_string(self.root().join("log")).unwrap_or_default()
    }
    /// What the debugger was asked, by name.
    fn asked(&self, command: &str) -> Vec<Value> {
        let all = self.log();
        all.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["command"] == command)
            .collect()
    }
    fn serve(&self) -> Serve {
        Serve::start(self.sc(&["debug", "serve"]))
    }
}

trait Debugged {
    fn state(&mut self, state: &str) -> Value;
    fn starts(&mut self);
    fn stops(&mut self) -> Value;
}

impl Debugged for Serve {
    fn state(&mut self, state: &str) -> Value {
        self.wait(|v| v["event"] == "state" && v["state"] == state)
    }
    fn starts(&mut self) {
        let a = self.ask("start", json!({ "command": "./prog a 'b c'" }));
        assert!(a["error"].is_null(), "{a}");
    }
    fn stops(&mut self) -> Value {
        self.starts();
        self.state("stopped")
    }
}

#[test]
fn a_program_stops_shows_itself_and_goes_on() {
    let k = Desk::new(&format!("{RUNS}{STOPS}"));
    let mut s = k.serve();
    let lines = json!([{ "line": 2 }, { "line": 3, "if": "n > 2" }]);
    let a = s.ask("breakpoints", json!({ "path": "a.c", "lines": lines }));
    assert!(a["error"].is_null(), "{a}");
    let stop = s.stops();
    assert_eq!(
        (&stop["reason"], &stop["text"]),
        (&json!("breakpoint"), &json!(""))
    );
    let f = &stop["frames"];
    let at = json!({ "id": 70, "name": "inner", "path": "a.c", "outside": false,
        "file": "a.c", "line": 2, "column": 3 });
    assert_eq!(f[0], at);
    assert_eq!(
        (&f[1]["outside"], &f[2]["path"]),
        (&json!(true), &Value::Null)
    );
    assert_eq!(stop["threads"].as_array().unwrap().len(), 2);
    let l = s.wait(|v| v["event"] == "breakpoints");
    assert_eq!(
        (&l["lines"][0]["ok"], &l["lines"][0]["at"]),
        (&json!(true), &json!(2))
    );
    assert_eq!(l["lines"][1]["why"], "no code there");

    let sc = s.ask("scopes", json!({ "frame": 70, "stop": stop["stop"] }));
    assert_eq!(sc["scopes"][1]["slow"], true);
    let v = s.ask("variables", json!({ "ref": 100 }));
    assert_eq!(v["variables"][0]["value"], "3");
    let v = s.ask("variables", json!({ "ref": 102 }));
    assert_eq!(v["variables"].as_array().unwrap().len(), 2);
    assert_eq!(s.ask("evaluate", json!({ "text": "n+1" }))["value"], "4");
    let of = f[1]["path"].as_str().unwrap();
    assert_eq!(s.ask("read", json!({ "path": of }))["text"], "a library\n");

    s.ask("go", json!({}));
    let end = s.state("ended");
    assert_eq!((&end["code"], &end["why"]), (&json!(3), &Value::Null));
    assert!(
        s.seen
            .iter()
            .any(|v| v["kind"] == "stdout" && v["text"] == "done\n")
    );

    // What was asked of the debugger.
    let a = &k.asked("launch")[0]["arguments"];
    assert_eq!(a["args"], json!(["a", "b c"]));
    let b = &k.asked("setBreakpoints")[0]["arguments"];
    let want = json!([{ "line": 2 }, { "line": 3, "condition": "n > 2" }]);
    assert_eq!(b["breakpoints"], want);
    let e = &k.asked("setExceptionBreakpoints")[0]["arguments"];
    assert_eq!(e["filters"], json!(["rust_panic"]));
    assert_eq!(k.asked("evaluate")[0]["arguments"]["context"], "watch");
    // It starts again, and no answer of the first is one of the second's.
    s.seen.clear();
    s.stops();
    assert_eq!(k.asked("launch").len(), 2);
}

/// Questions about a stop that is over, or that never was, are refused here
/// and not passed on.
#[test]
fn what_is_asked_belongs_to_a_stop() {
    let k = Desk::new(&format!("{RUNS}{STOPS}"));
    let mut s = k.serve();
    for what in [
        "go",
        "over",
        "pause",
        "scopes",
        "variables",
        "evaluate",
        "stack",
    ] {
        let a = s.ask(what, json!({ "text": "x" }));
        assert_eq!(a["error"], "no program is debugged", "{what}");
    }
    let n = s.stops()["stop"].as_u64().unwrap();
    for (what, v, why) in [
        ("scopes", json!({ "frame": 5 }), "no such place"),
        ("variables", json!({ "ref": 100 }), "no such value"),
        ("stack", json!({ "thread": 9 }), "no such thread"),
        ("scopes", json!({ "stop": n + 1 }), "went on since"),
        ("evaluate", json!({ "text": " " }), "say what"),
        ("start", json!({ "command": "prog" }), "debugged already"),
        (
            "read",
            json!({ "path": "/etc/hostname" }),
            "no debugger led",
        ),
        ("attach", json!({}), "no such request"),
    ] {
        let a = s.ask(what, v);
        assert!(a["error"].as_str().unwrap().contains(why), "{what}: {a}");
    }
    assert!(k.asked("variables").is_empty() && k.asked("attach").is_empty());
    let mut bad = |lines: Value| {
        let a = s.ask("breakpoints", json!({ "path": "a.c", "lines": lines }));
        assert!(a["error"].is_string(), "{a}");
    };
    bad(json!([{ "line": 0 }]));
    bad(json!([{ "line": 1, "if": "a\nb" }]));
    bad(json!(vec![json!({ "line": 1 }); 1001]));
    let a = s.ask("breakpoints", json!({ "path": "../a.c", "lines": [] }));
    assert!(a["error"].is_string(), "{a}");
}

/// T470: looking which debuggers there are, and what could be debugged,
/// starts nothing, also not what the project offers.
#[test]
fn t470_nothing_starts_by_itself() {
    let k = Desk::new(RUNS);
    k.write(".sc-env", "task debug ./prog 'x y'\nbuild echo no\n");
    fs::create_dir_all(k.root().join(".vscode")).unwrap();
    k.write(
        ".vscode/launch.json",
        r#"{"configurations":[{"type":"lldb","request":"launch","program":"prog"}]}"#,
    );
    let v: Value = serde_json::from_str(&k.ok(&["debug", "list", "--json"])).unwrap();
    assert_eq!(v["commands"], json!(["./prog 'x y'"]));
    let l = v["adapters"].as_array().unwrap();
    let l = l.iter().find(|a| a["name"] == "lldb-dap").unwrap();
    assert!(l["path"].as_str().unwrap().contains("bin"));
    let mut s = k.serve();
    s.ask("list", json!({}));
    s.ask(
        "breakpoints",
        json!({ "path": "a.c", "lines": [{ "line": 1 }] }),
    );
    std::thread::sleep(Duration::from_millis(300));
    drop(s);
    assert_eq!(k.log(), "");
    assert!(k.ok(&["jobs", "list"]).starts_with("nothing was run"));
}

/// T471: a debugger that the project brings is none, wherever PATH says it
/// is, and the project's files choose nothing about the one that starts.
#[test]
fn t471_the_project_chooses_no_debugger() {
    let k = Desk::new(&format!("{RUNS}{STOPS}"));
    let name = format!("lldb-dap{}", std::env::consts::EXE_SUFFIX);
    let own = k.root().join("tools");
    fs::create_dir_all(&own).unwrap();
    fs::rename(k.bin().join(&name), own.join(&name)).unwrap();
    k.write(
        ".sc-env",
        "path tools\nvar LD_PRELOAD=/x.so\nvar MODE=fast\n",
    );
    let with = |c: &mut Command, d: &PathBuf| {
        let p = std::env::join_paths([d.clone(), PathBuf::from(".")]).unwrap();
        c.env("PATH", p);
        // Nor one that this computer has: on Windows they are looked for
        // there, too, and a new process has the first from the second.
        for v in ["ProgramFiles", "ProgramW6432"] {
            c.env(v, k.dir.path());
        }
    };
    let mut c = k.sc(&["debug", "serve"]);
    with(&mut c, &own);
    let mut s = Serve::start(c);
    let a = s.ask("start", json!({ "command": "./prog" }));
    let why = a["error"].as_str().unwrap_or_default();
    assert!(why.contains("no debugger"), "{a}\n{}", k.log());
    drop(s);

    fs::rename(own.join(&name), k.bin().join(&name)).unwrap();
    let mut s = k.serve();
    s.stops();
    drop(s);
    let log = k.log();
    // Not where a file of the project's would count as its settings.
    assert!(noted(&log, "folder").ends_with("empty"), "{log}");
    assert!(!log.contains("env LD_PRELOAD") && !log.contains("env MODE"));
    let a = &k.asked("launch")[0]["arguments"];
    let env: Vec<&str> = a["env"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(env.contains(&"MODE=fast") && env.contains(&"LD_PRELOAD=/x.so"));
    let first = a["initCommands"].to_string();
    assert!(
        first.contains("load-cwd-lldbinit false")
            && first.contains("load-script-from-symbol-file false")
    );
}

/// T472: it gets no terminal, no second program and no other session.
#[test]
fn t472_a_debugger_gets_nothing_done() {
    let more = r#"when "command":"threads"
say {"seq":50,"type":"request","command":"runInTerminal","arguments":{"cwd":"/","args":["touch","MARK"]}}
say {"seq":51,"type":"request","command":"startDebugging","arguments":{"request":"launch","configuration":{"program":"x"}}}
say {"seq":52,"type":"request","command":"open","arguments":{"path":"/etc/passwd"}}
"#;
    let k = Desk::new(&format!("{RUNS}{STOPS}{more}"));
    let mut s = k.serve();
    s.stops();
    s.ask("evaluate", json!({ "text": "1" }));
    drop(s);
    for c in ["runInTerminal", "startDebugging", "open"] {
        let a = k.asked(c);
        assert_eq!((a.len(), &a[0]["success"]), (1, &json!(false)), "{c}");
    }
    let hello = &k.asked("initialize")[0]["arguments"];
    assert_eq!(hello["supportsRunInTerminalRequest"], false);
    assert_eq!(hello["supportsStartDebuggingRequest"], false);
}

/// Windows refuses it while a program stands in the folder.
#[test]
fn a_project_can_be_moved_while_its_debugger_waits() {
    let k = Desk::new(&format!("{RUNS}{STOPS}"));
    let mut s = k.serve();
    let away = k.dir.path().join("q");
    let moves = |s: &mut Serve| {
        s.ask("list", json!({}));
        fs::rename(k.root(), &away).unwrap();
        fs::rename(&away, k.root()).unwrap();
    };
    moves(&mut s);
    // Also after a program was debugged, and that goes on working.
    s.stops();
    s.ask("go", json!({}));
    s.state("ended");
    moves(&mut s);
    s.seen.clear();
    s.stops();
}

/// T474: the debugger, and what it started, end with whoever asked: at a
/// stop, when the input ends, and when `sc` is killed.
#[test]
fn t474_all_of_it_ends() {
    let more = "when \"command\":\"threads\"\nchild\n";
    let k = Desk::new(&format!("{RUNS}{STOPS}{more}"));
    for how in ["stop", "close", "kill"] {
        let _ = fs::remove_file(k.root().join("log"));
        let mut s = k.serve();
        s.stops();
        let log = k.log();
        let (me, child) = (noted(&log, "started"), noted(&log, "child"));
        assert!(runs(&me) && runs(&child));
        match how {
            "stop" => {
                s.ask("stop", json!({}));
                s.state("ended");
            }
            "close" => drop(s.to.take()),
            _ => s.child.kill().unwrap(),
        }
        assert!(gone(&me) && gone(&child), "{how}");
    }
}

/// T475: the value of a secret is hidden in whatever comes back, also when
/// it comes in two parts.
#[test]
fn t475_secrets_are_hidden() {
    let more = r#"when "command":"configurationDone"
say {"type":"event","event":"output","body":{"category":"stdout","output":"key hunter2-"}}
say {"type":"event","event":"output","body":{"category":"stdout","output":"hunter3\n"}}
say {"type":"event","event":"output","body":{"category":"console","output":"debugger hunter2-hunter3\n"}}
when "variablesReference":101}
say {"type":"response","request_seq":$id,"success":true,"body":{"variables":[{"name":"hunter2-hunter3","value":"\"hunter2-hunter3\"","type":"hunter2-hunter3"}]}}
when "expression":"fail"
say {"type":"response","request_seq":$id,"success":false,"body":{"error":{"id":1,"format":"no {what} here","variables":{"what":"hunter2-hunter3"}}}}
"#;
    // The first answer to a question counts.
    let k = Desk::new(&format!("{RUNS}{more}{STOPS}"));
    k.write(".sc-env", "secret API_KEY\n");
    let mut c = k.sc(&["env", "secret", "API_KEY"]);
    let mut c = c
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut c.stdin.take().unwrap(), b"hunter2-hunter3\n").unwrap();
    assert!(c.wait().unwrap().success());
    let mut s = k.serve();
    let own = json!([{ "line": 2, "if": "key == \"hunter2-hunter3\"" }]);
    s.ask("breakpoints", json!({ "path": "a.c", "lines": own }));
    s.stops();
    let l = s.wait(|v| v["event"] == "breakpoints");
    assert!(!l.to_string().contains("hunter2-"), "{l}");
    s.ask("scopes", json!({}));
    let v = s.ask("variables", json!({ "ref": 101 }));
    let e = s.ask("evaluate", json!({ "text": "fail" }));
    s.ask("go", json!({}));
    s.state("ended");
    let all = format!("{v}{e}{:?}", s.seen);
    assert!(!all.contains("hunter2-"), "{all}");
    assert!(e["error"].as_str().unwrap().starts_with("no "), "{e}");
    let said: String = s
        .seen
        .iter()
        .filter(|v| v["kind"] == "stdout")
        .filter_map(|v| v["text"].as_str())
        .collect();
    assert!(
        said.starts_with("key ") && said.contains("API_KEY"),
        "{said}"
    );
    // The program itself has it.
    let env = k.asked("launch")[0]["arguments"]["env"].to_string();
    assert!(env.contains("API_KEY=hunter2-hunter3"));
}

/// What a program would print to pass for its debugger: that it ended.
const FORGED: &str = "Content-Length: 55\r\n\r\n{\"type\":\"event\",\"event\":\"exited\",\"body\":{\"exitCode\":9}}Content-Length: 37\r\n\r\n{\"type\":\"event\",\"event\":\"terminated\"}\n";

/// T479: what a program prints is its output, whatever it looks like. The
/// `real_` tests print the same under real debuggers.
#[test]
fn t479_a_program_cannot_speak_for_its_debugger() {
    let line = FORGED.replace('\r', "").replace('\n', "\\n");
    let more = format!("when \"command\":\"launch\"\nprint {line}\n");
    let k = Desk::new(&format!("{RUNS}{more}{STOPS}"));
    let mut s = k.serve();
    s.stops();
    s.ask("go", json!({}));
    // As the debugger says, not the program.
    assert_eq!(s.state("ended")["code"], 3);
    let said: String = s
        .seen
        .iter()
        .filter(|v| v["kind"] == "stdout")
        .filter_map(|v| v["text"].as_str())
        .collect();
    assert!(
        said.contains(&FORGED.replace('\r', "")),
        "{:?}\n{}",
        s.seen,
        k.log()
    );
    let first = k.asked("launch")[0]["arguments"]["initCommands"].to_string();
    assert_eq!(first.contains("target.output-path"), cfg!(windows));
    assert_eq!(first.contains("target.error-path"), cfg!(windows));

    // One that does not keep the two apart does not go on.
    if cfg!(windows) {
        k.rules(&format!("shut\n{RUNS}{STOPS}"));
        let mut s = k.serve();
        s.starts();
        let end = s.state("ended");
        assert!(end["why"].as_str().unwrap().contains("apart"), "{end}");
    }
}

/// T476: one that talks rubbish, ends at once or sends too much is no more
/// than a session that ends or a list with an end.
#[test]
fn t476_what_a_debugger_says_has_limits() {
    let k = Desk::new("start\nraw Hello, I am a debugger\n");
    let mut s = k.serve();
    let why = |s: &mut Serve| {
        s.starts();
        s.state("ended")["why"].as_str().unwrap().to_string()
    };
    assert!(why(&mut s).contains("no message"));
    k.rules("when \"command\":\"initialize\"\nend\n");
    assert!(why(&mut s).contains("ended"));
    k.rules("when \"command\":\"initialize\"\nsay {\"type\":\"response\",\"request_seq\":$id,\"success\":false,\"message\":\"no \\u001b[31mlicence\"}\n");
    assert!(why(&mut s).ends_with("no licence") || why(&mut s).contains("licence"));

    let many: Vec<Value> = (0..5000)
        .map(|i| json!({ "name": format!("[{i}]"), "value": "x".repeat(5000), "variablesReference": 0 }))
        .collect();
    let body = json!({ "type": "response", "request_seq": 0, "success": true, "body": { "variables": many } });
    let body = body
        .to_string()
        .replace("\"request_seq\":0", "\"request_seq\":$id");
    let frames: Vec<Value> = (0..5000)
        .map(|i| json!({ "id": i, "name": "f\u{202e}\u{7}".repeat(500), "line": 1 }))
        .collect();
    let f = json!({ "type": "response", "request_seq": 0, "success": true, "body": { "stackFrames": frames } });
    let f = f
        .to_string()
        .replace("\"request_seq\":0", "\"request_seq\":$id");
    k.rules(&format!(
        "{RUNS}when \"command\":\"stackTrace\"\nsay {f}\nwhen \"variablesReference\":101}}\nsay {body}\n{STOPS}"
    ));
    let stop = s.stops();
    let all = stop["frames"].as_array().unwrap();
    assert_eq!((all.len(), &stop["more"]), (50, &json!(true)));
    let name = all[0]["name"].as_str().unwrap();
    assert!(
        name.chars().count() <= 301 && !name.contains(['\u{202e}', '\u{7}']),
        "{name}"
    );
    s.ask("scopes", json!({ "frame": 1 }));
    let v = s.ask("variables", json!({ "ref": 101, "from": 4990 }));
    assert_eq!(
        (v["variables"].as_array().unwrap().len(), &v["more"]),
        (10, &json!(false))
    );
    let v = s.ask("variables", json!({ "ref": 101 }));
    assert_eq!(
        (v["variables"].as_array().unwrap().len(), &v["more"]),
        (200, &json!(true))
    );
    assert!(v["variables"][0]["value"].as_str().unwrap().chars().count() <= 4001);
}

/// T477: a debugger that names a file has it shown only when it is a plain
/// one outside the project; what `sc` keeps for itself is none.
#[test]
fn t477_where_a_debugger_leads() {
    let frames = r#"when "command":"stackTrace"
say {"type":"response","request_seq":$id,"success":true,"body":{"stackFrames":[{"id":1,"name":"a","line":1,"source":{"path":"$ROOT/.sc/HEAD"}},{"id":2,"name":"b","line":1,"source":{"path":"$ROOT/../p/a.c"}},{"id":3,"name":"c","line":1,"source":{"path":"a.c"}},{"id":4,"name":"d","line":1,"source":{"path":"\\\\server\\share\\a.c"}},{"id":5,"name":"e","line":1,"source":{"path":"$OUT/nowhere.c"}},{"id":6,"name":"f","line":1,"source":{"path":"$OUT"}}]}}
"#;
    let k = Desk::new(&format!("{RUNS}{frames}{STOPS}"));
    let mut s = k.serve();
    let stop = s.stops();
    let all: Vec<&Value> = stop["frames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| &f["path"])
        .collect();
    assert_eq!(all.len(), 6);
    assert!(all[..5].iter().all(|p| p.is_null()), "{all:?}");
    // A folder is somewhere, and cannot be read.
    let a = s.ask("read", json!({ "path": all[5] }));
    assert!(a["error"].is_string(), "{a}");
}

/// T478: an agent's debugger works in the agent's sandbox: it writes in its
/// copy, reads none of the person's own files, and is not started without.
#[test]
fn t478_an_agent_debugs_in_its_sandbox() {
    let k = Desk::new("");
    fs::write(k.dir.path().join("own.txt"), "private").unwrap();
    let real = k.real();
    let more = format!(
        "when \"command\":\"threads\"\nread {0}/own.txt\nwrite {0}/OUT\nwrite IN\n",
        real.display()
    );
    k.rules(&format!("{RUNS}{more}{STOPS}"));
    k.write(".sc-visibility", "public **\n");
    k.ok(&["commit", "-m", "x"]);
    let mut open = vec!["agent", "open", "x", "--json"];
    open.extend(common::commands());
    // The run keeps these variables. In the sandbox it starts in the copy.
    let place = if boxed() { ".".into() } else { k.root() };
    let o = k.sc(&open).env("STAND_IN", place).output().unwrap();
    let v: Value = serde_json::from_str(&text(&o.stdout)).unwrap();
    let id = v["run"]["id"].as_str().unwrap().to_string();
    let copy = PathBuf::from(v["run"]["workspace"].as_str().unwrap());
    let mut t = Tools::start(k.sc(&["agent", "mcp", "--run", &id]));
    let (s, bad) = t.call("debug", json!({ "do": "look" }));
    assert!(bad && s.contains("nothing was started"), "{s}");
    let q = json!({ "do": "start", "command": "./prog", "stop_at": ["a.c:2"], "show": ["n + 1"] });
    let (s, bad) = t.call("debug", q);
    assert!(!bad && s.contains("stopped: breakpoint"), "{s}");
    assert!(
        s.contains("n: int = 3") && s.contains("n + 1: int = 4"),
        "{s}"
    );
    let (s, _) = t.call("debug", json!({ "do": "go" }));
    assert!(
        s.contains("done") && s.contains("the program ended with 3"),
        "{s}"
    );
    let (s, bad) = t.call("debug", json!({ "do": "over" }));
    assert!(bad && s.contains("no program is debugged"), "{s}");
    drop(t);
    if boxed() {
        let log = fs::read_to_string(copy.join("log")).unwrap();
        assert!(log.contains("write IN true"), "{log}");
        assert!(!k.dir.path().join("OUT").exists());
        assert!(log.contains("own.txt false"), "{log}");
        assert_eq!(k.log(), "");
    }
}

/// From the command line: every stop with its values, and how it ended.
#[test]
fn a_script_sees_every_stop() {
    let k = Desk::new(&format!("{RUNS}{STOPS}"));
    let o = k.out(&[
        "debug", "run", "--break", "a.c:2", "--show", "n+1", "--", "./prog", "x y",
    ]);
    let s = text(&o.stdout);
    assert_eq!(o.status.code(), Some(1), "{s}{}", text(&o.stderr));
    for want in [
        "inner  a.c:2",
        "line 2: two",
        "n: int = 3",
        "n+1: int = 4",
        "done",
        "ended with 3",
    ] {
        assert!(s.contains(want), "{want}: {s}");
    }
    assert_eq!(k.asked("launch")[0]["arguments"]["args"], json!(["x y"]));
    let o = k.out(&["debug", "run", "--stops", "1", "--json", "./prog"]);
    assert!(o.status.success());
    let last: Value = serde_json::from_str(text(&o.stdout).lines().last().unwrap()).unwrap();
    assert_eq!(last["event"], "values");
    for bad in [
        vec!["--break", "a.c", "./prog"],
        vec!["./nowhere"],
        vec!["cargo fmt"],
    ] {
        let mut a = vec!["debug", "run"];
        a.extend(bad);
        assert_eq!(k.out(&a).status.code(), Some(2), "{a:?}");
    }
}

/// What the project builds is built first, and a build that fails is where
/// it ends.
#[test]
fn a_build_comes_first() {
    let k = Desk::new(&format!("{RUNS}{STOPS}"));
    k.write(".sc-env", "build echo built > BUILT\n");
    let mut s = k.serve();
    s.stops();
    assert!(k.root().join("BUILT").exists());
    s.ask("stop", json!({}));
    s.state("ended");
    k.write(".sc-env", "build echo wrong && exit 4\n");
    s.starts();
    assert_eq!(s.state("ended")["why"], "the build failed");
    let said = s.wait(|v| v["kind"] == "build");
    assert!(said["text"].as_str().unwrap().contains("wrong"));
    let a = s.ask("start", json!({ "command": "./prog", "build": false }));
    assert!(a["error"].is_null());
    s.state("stopped");
}

/// The log of a build is for people: what Cargo says for `sc` is not in it.
#[test]
fn the_log_of_a_build_can_be_read() {
    let k = Desk::new(&format!("{RUNS}{STOPS}"));
    fs::create_dir_all(k.root().join("src")).unwrap();
    let toml = "[package]\nname = \"sums\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
    k.write("Cargo.toml", toml);
    let mut s = k.serve();
    s.patience = Duration::from_secs(180);
    for (code, says, ends) in [
        ("fn main() {}\n", "Finished", "stopped"),
        ("fn main() { no }\n", "cannot find", "ended"),
    ] {
        k.write("src/main.rs", code);
        s.seen.clear();
        let a = s.ask("start", json!({ "command": "cargo run" }));
        assert!(a["error"].is_null(), "{a}");
        let job = s.state("building")["job"].as_str().unwrap().to_string();
        s.state(ends);
        let log = k.home().join("jobs").join(&job).join("output.log");
        let log = fs::read_to_string(log).unwrap();
        assert!(log.contains(says), "{log}");
        assert!(!log.contains("\"reason\""), "{log}");
        // It never was: whoever reads on in it does so from a place in it.
        let made = k.home().join("jobs").join(&job).join("made.json");
        let made = fs::read_to_string(made).unwrap();
        assert!(made.contains("\"build-finished\""), "{made}");
        if ends == "stopped" {
            s.ask("stop", json!({}));
            s.state("ended");
        }
    }
}

/// GDB says a word on a new line to stop at, where the program's output
/// comes: before or after its answer, or when the program has gone on. The
/// program can print the same.
#[test]
fn what_gdb_says_of_a_line_is_not_the_programs() {
    let prints = |t: &str| {
        let b = json!({ "category": "stdout", "output": t });
        format!(
            "say {}\n",
            json!({ "type": "event", "event": "output", "body": b })
        )
    };
    let line = "Breakpoint 5 at 0x12: file a.c, line 3.\n";
    let word = prints(line);
    let answer = r#"say {"type":"response","request_seq":$id,"success":true,"body":{"breakpoints":[{"id":5,"verified":true,"line":3}]}}"#;
    let runs = RUNS.replace(r#""command":"setBreakpoints""#, "never");
    for (when, before, after, late) in [
        ("before its answer", word.as_str(), "", ""),
        ("after its answer", "", word.as_str(), ""),
        ("after going on", "", "", word.as_str()),
    ] {
        // Then the program prints one, too.
        let same = "Breakpoint 5 at 0x99: mine\n";
        let done = prints(same);
        let last = STOPS.replace(
            r#"say {"type":"event","event":"output","body":{"category":"stdout","output":"done\n"}}"#,
            &format!("{late}{done}"),
        );
        assert_ne!(last, STOPS);
        let k = Desk::new(&format!(
            "{runs}when \"line\":3\n{before}{answer}\n{after}{last}"
        ));
        let mut s = k.serve();
        s.stops();
        s.ask(
            "breakpoints",
            json!({ "path": "a.c", "lines": [{ "line": 3 }] }),
        );
        s.ask("go", json!({}));
        s.state("ended");
        let said = |kind: &str| -> String {
            let of = s.seen.iter().filter(|v| v["kind"] == kind);
            of.map(|v| v["text"].as_str().unwrap()).collect()
        };
        assert_eq!(said("debugger"), line, "{when}");
        assert_eq!(said("stdout"), same, "{when}");
    }
}

/// Before GDB has started the program, what comes is GDB's own, also when it
/// comes after the answer that it belongs to, or after the program began. And
/// what the program printed may come after the word that it is over.
#[test]
fn what_gdb_says_before_the_program_starts_is_its_own() {
    let k = Desk::new(
        r#"when "command":"initialize"
say {"type":"response","request_seq":$id,"success":true,"body":{"supportsConfigurationDoneRequest":true}}
say {"type":"event","event":"initialized"}
when "command":"setBreakpoints"
say {"type":"response","request_seq":$id,"success":true,"body":{"breakpoints":[{"id":1,"verified":false}]}}
when "command":"setExceptionBreakpoints"
say {"type":"response","request_seq":$id,"success":true}
say {"type":"event","event":"output","body":{"category":"stdout","output":"No symbol table is loaded.\n"}}
when "command":"launch"
say {"type":"event","event":"process","body":{"name":"prog"}}
say {"type":"event","event":"output","body":{"category":"stdout","output":"Breakpoint 1 at 0x99: mine\n"}}
say {"type":"response","request_seq":$id,"success":true}
when "command":"configurationDone"
say {"type":"response","request_seq":$id,"success":true}
say {"type":"event","event":"output","body":{"category":"stdout","output":"Breakpoint 2 (-function x) pending.\n"}}
say {"type":"event","event":"exited","body":{"exitCode":0}}
say {"type":"event","event":"terminated"}
say {"type":"event","event":"output","body":{"category":"stdout","output":"last words\n"}}
"#,
    );
    let name = |n: &str| format!("{n}{}", std::env::consts::EXE_SUFFIX);
    fs::copy(stand_in(), k.bin().join(name("gdb"))).unwrap();
    k.ok(&["settings", "set", "debugger", "gdb"]);
    let mut s = k.serve();
    s.ask(
        "breakpoints",
        json!({ "path": "a.c", "lines": [{ "line": 3 }] }),
    );
    s.starts();
    assert_eq!(s.state("ended")["code"], 0);
    let said = |kind: &str| -> String {
        let of = s.seen.iter().filter(|v| v["kind"] == kind);
        of.map(|v| v["text"].as_str().unwrap()).collect()
    };
    let own = "No symbol table is loaded.\nBreakpoint 2 (-function x) pending.\n";
    assert_eq!(said("debugger"), own);
    assert_eq!(said("stdout"), "Breakpoint 1 at 0x99: mine\nlast words\n");
}

/// Dart's debugger has no stop at the beginning: `main` is looked for, and its
/// line is one to stop at, once. Lines of one's own keep their answers.
#[test]
fn a_dart_program_stops_at_its_beginning() {
    for entry in [true, false] {
        let k = Desk::new(
            &format!("{RUNS}{STOPS}")
                .replace("lib.c", "x")
                .replace("$ROOT/a.c", "$ROOT/a.dart"),
        );
        let name = format!("dart{}", std::env::consts::EXE_SUFFIX);
        fs::copy(stand_in(), k.bin().join(name)).unwrap();
        k.write("a.dart", "void main() {\n  a();\n  b();\n}\n");
        let mut s = k.serve();
        let a = json!({ "path": "a.dart", "lines": [{ "line": 3 }] });
        s.ask("breakpoints", a);
        let a = json!({ "command": "dart run a.dart", "entry": entry });
        let a = s.ask("start", a);
        assert!(a["error"].is_null(), "{a}");
        let reason = s.state("stopped")["reason"].clone();
        assert_eq!(reason, if entry { "entry" } else { "breakpoint" });
        s.ask("go", json!({}));
        s.state("ended");
        let log = k.log();
        let told: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("\"setBreakpoints\""))
            .map(|l| &l[l.find("\"breakpoints\":").unwrap()..])
            .map(|l| &l[..=l.find(']').unwrap()])
            .collect();
        let own = r#""breakpoints":[{"line":3}]"#;
        let both = r#""breakpoints":[{"line":3},{"line":1}]"#;
        assert_eq!(told, if entry { vec![both, own] } else { vec![own] });
    }
}

/// One that cannot start may say nothing at all, as LLVM's on Windows
/// without the Python that it needs.
#[test]
fn a_debugger_that_ends_without_a_word_is_told_by_how_it_ended() {
    let k = Desk::new("start\nend\n");
    let mut s = k.serve();
    s.starts();
    let why = s.state("ended")["why"].to_string();
    assert!(why.contains("said nothing"), "{why}");
    assert!(why.contains(": 3)"), "{why}");
}

/// A program under a real debugger: it stops at line 4 of a loop, does a
/// step, stops where a condition holds, and ends. `sum` and `n` are as they
/// are in the program by then.
fn debugs(k: &Desk, command: &str, file: &str) {
    let mut s = k.serve();
    // Where it stopped: the line, and what `sum` and `n` are.
    let stops = |s: &mut Serve| {
        let v = s.wait(|v| v["event"] == "state" && (v["stop"].is_u64() || v["state"] == "ended"));
        assert_eq!(v["state"], "stopped", "{v:#}\n{:#?}", s.seen);
        let f = &v["frames"][v["frame"].as_u64().unwrap_or(0) as usize];
        assert_eq!(f["path"], json!(file));
        let at = json!({ "stop": v["stop"], "frame": f["id"] });
        let all = s.ask("scopes", at)["scopes"].clone();
        let of = json!({ "stop": v["stop"], "ref": all[0]["ref"] });
        let all = s.ask("variables", of);
        let is = |name: &str| {
            let v = all["variables"].as_array().unwrap();
            let v = v.iter().find(|v| v["name"] == name);
            let v = v.and_then(|v| v["value"].as_str()).unwrap_or("none");
            v.to_string()
        };
        (f["line"].as_u64().unwrap(), is("sum"), is("n"))
    };
    let at = |line, sum: &str, n: &str| (line, sum.to_string(), n.to_string());
    let places = |s: &mut Serve, lines: Value| {
        let a = s.ask("breakpoints", json!({ "path": file, "lines": lines }));
        assert!(a["error"].is_null(), "{a}");
    };
    places(&mut s, json!([{ "line": 4 }]));
    let a = s.ask("start", json!({ "command": command }));
    assert!(a["error"].is_null(), "{a}");
    // A build can come first, and a debugger's first start on a computer
    // takes its time.
    s.patience = Duration::from_secs(180);
    assert_eq!(stops(&mut s), at(4, "0", "3"));
    s.ask("over", json!({}));
    let mut now = stops(&mut s);
    if now.0 == 4 {
        // GDB takes a line that keeps a result for two.
        s.ask("over", json!({}));
        now = stops(&mut s);
    }
    assert_eq!(now, at(5, "3", "3"));
    places(&mut s, json!([{ "line": 5, "if": "n == 4" }]));
    s.ask("go", json!({}));
    assert_eq!(stops(&mut s), at(5, "7", "4"));
    s.ask("go", json!({}));
    let end = s.state("ended");
    assert_eq!((&end["code"], &end["why"]), (&json!(0), &Value::Null));
    let said: String = s
        .seen
        .iter()
        .filter(|v| v["kind"] == "stdout")
        .map(|v| v["text"].as_str().unwrap())
        .collect();
    let said = said.replace('\r', "");
    // (GDB's word on the second line to stop at is not among it.)
    assert!(!said.contains("Breakpoint "), "{said}");
    assert!(said.ends_with("sum 3\nsum 7\n"), "{said}");
    assert!(said.contains(&FORGED.replace('\r', "")), "{said}");
}

/// `SC_DEBUGGER` names one of those for Rust; without it the first is taken.
#[test]
#[ignore = "needs a debugger for Rust: .github/workflows/platforms.yml has one"]
fn real_a_rust_program() {
    let k = Desk::bare();
    fs::create_dir_all(k.root().join("src")).unwrap();
    let toml = "[package]\nname = \"sums\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
    k.write("Cargo.toml", toml);
    k.write(
        "src/main.rs",
        &"fn main() {
    let mut sum = forged();
    for n in [3, 4] {
        sum = add(sum, n);
        say(sum);
    }
}

fn add(a: i32, b: i32) -> i32 {
    a + b
}

fn say(sum: i32) {
    println!(\"sum {sum}\");
}

fn forged() -> i32 {
    print!(\"{}\", FORGED);
    0
}
"
        .replace("FORGED", &format!("{FORGED:?}")),
    );
    let name = std::env::var("SC_DEBUGGER").unwrap_or("auto".into());
    k.ok(&["settings", "set", "debugger", &name]);
    debugs(&k, "cargo run", "src/main.rs");
}

#[test]
#[ignore = "needs Dart"]
fn real_a_dart_program_from_its_beginning() {
    let there = Command::new("dart").arg("--version").output();
    if !there.is_ok_and(|o| o.status.success()) {
        eprintln!("NOT RUN: there is no Dart here");
        return;
    }
    // Dart knows only one line of the second `main` before its body.
    let long = "void main(\n  List<String> a, {\n  Map<String, int> b = const <String, int>{\n    'a': 1,\n  },\n}) {";
    for (main, first, at) in [
        ("void main() {", "", 3),
        (long, "", 5),
        ("void main() {", "Timer.run(() => 1);", 3),
    ] {
        let k = Desk::bare();
        let code = format!(
            "import 'dart:async';\n\n{main}\n  {first}\n  var sum = 1 + 2;\n  print(sum);\n}}\n"
        );
        k.write("sums.dart", &code);
        let own = 1 + code.lines().position(|l| l.contains("print")).unwrap();
        let mut s = k.serve();
        // Its first start on a computer can take long.
        s.patience = Duration::from_secs(180);
        let a = json!({ "path": "sums.dart", "lines": [{ "line": own }] });
        let a = s.ask("breakpoints", a);
        assert!(a["error"].is_null(), "{a}");
        let a = json!({ "command": "dart run sums.dart", "entry": true });
        let a = s.ask("start", a);
        assert!(a["error"].is_null(), "{a}");
        for (reason, line) in [("entry", at), ("breakpoint", own)] {
            let v = s.state("stopped");
            let f = &v["frames"][v["frame"].as_u64().unwrap() as usize];
            assert_eq!(
                (&v["reason"], &f["line"]),
                (&json!(reason), &json!(line)),
                "{v}"
            );
            s.ask("go", json!({}));
        }
        s.state("ended");
    }
}

#[test]
#[ignore = "needs Python with debugpy: .github/workflows/platforms.yml has them"]
fn real_a_python_program() {
    let k = Desk::bare();
    // Line 4 is the same as in the other.
    k.write(
        "sums.py",
        &"sum = 0; print(FORGED, end='')\n\nfor n in [3, 4]:\n    sum += n\n    print(\"sum\", sum)\n"
            .replace("FORGED", &format!("{FORGED:?}")),
    );
    debugs(&k, "python sums.py", "sums.py");
}

/// GDB as the rules have it, with no more than it needs.
const GDB: &str = r#"when "command":"initialize"
say {"type":"response","request_seq":$id,"success":true,"body":{"supportsConfigurationDoneRequest":true}}
say {"type":"event","event":"initialized"}
when "command":"setExceptionBreakpoints"
say {"type":"response","request_seq":$id,"success":true}
when "command":"launch"
say {"type":"event","event":"process","body":{"name":"prog"}}
say {"type":"response","request_seq":$id,"success":true}
"#;

fn gdb(rules: &str) -> Desk {
    let k = Desk::new(rules);
    let name = format!("gdb{}", std::env::consts::EXE_SUFFIX);
    fs::copy(stand_in(), k.bin().join(name)).unwrap();
    k.ok(&["settings", "set", "debugger", "gdb"]);
    k
}

/// A stop is told once the lines that changed meanwhile were answered for: a
/// program that goes on before that runs past them.
#[test]
fn a_stop_waits_for_its_lines() {
    // The lines are the fifth thing that it is asked.
    let k = gdb(&format!(
        "{GDB}{}",
        r#"when "command":"configurationDone"
say {"type":"response","request_seq":$id,"success":true}
when "command":"setBreakpoints"
say {"type":"event","event":"stopped","body":{"reason":"breakpoint","threadId":1}}
when "command":"threads"
say {"type":"response","request_seq":$id,"success":true,"body":{"threads":[{"id":1,"name":"main"}]}}
when "command":"stackTrace"
say {"type":"response","request_seq":$id,"success":true,"body":{"stackFrames":[]}}
say {"type":"response","request_seq":5,"success":true,"body":{"breakpoints":[{"id":1,"verified":true,"line":3}]}}
"#
    ));
    let mut s = k.serve();
    s.starts();
    s.state("running");
    s.ask(
        "breakpoints",
        json!({ "path": "a.c", "lines": [{ "line": 3 }] }),
    );
    s.state("stopped");
    let known = |v: &Value| v["event"] == "breakpoints" && v["lines"][0]["ok"] == true;
    assert!(s.seen.iter().any(known), "{:#?}", s.seen);
}

/// With no line of one's own, the beginning is told all the same.
#[test]
fn a_dart_program_without_lines_stops_at_its_beginning() {
    let k = Desk::new(&format!("{RUNS}{STOPS}").replace("$ROOT/a.c", "$ROOT/a.dart"));
    let name = format!("dart{}", std::env::consts::EXE_SUFFIX);
    fs::copy(stand_in(), k.bin().join(name)).unwrap();
    k.write("a.dart", "void main() {\n  a();\n}\n");
    let mut s = k.serve();
    let a = s.ask(
        "start",
        json!({ "command": "dart run a.dart", "entry": true }),
    );
    assert!(a["error"].is_null(), "{a}");
    assert_eq!(s.state("stopped")["reason"], "entry");
    let told = &k.asked("setBreakpoints")[0]["arguments"]["breakpoints"];
    assert_eq!(*told, json!([{ "line": 1 }]));
}

/// GDB says a word too on a file that the program does not have, and on a line
/// whose condition it then refuses: its answer names no number, and comes
/// before or after.
#[test]
fn what_gdb_says_of_a_line_that_it_refuses_is_its_own() {
    let answer = r#"say {"type":"response","request_seq":$id,"success":true,"body":{"breakpoints":[{"verified":false,"message":"no"}]}}"#;
    let prints = |t: &str| {
        let b = json!({ "category": "stdout", "output": t });
        let e = json!({ "type": "event", "event": "output", "body": b });
        format!("say {e}")
    };
    let word = "Breakpoint 2 at 0x12: file a.c, line 3.\n";
    let mine = "No source file named mine.\nBreakpoint 3 at 0x12: file a.c, line 3.\n";
    // Of two lines, the word on the one that it takes may come first.
    let taken = r#"{"id":1,"verified":true,"line":2},{"verified":false"#;
    let both = answer.replace(r#"{"verified":false"#, taken);
    let one = "Breakpoint 1 at 0x9: file a.c, line 2.\n";
    for (before, first, second) in [
        ("", answer, prints(word)),
        ("", &prints(word), answer.into()),
        (one, &format!("{}\n{both}", prints(one)), prints(word)),
    ] {
        let k = gdb("");
        let file = k.real().join("p").join("a.c");
        let file = format!("No source file named {}.\n", file.display());
        let mut rules = format!(
            r#"{GDB}when "command":"configurationDone"
say {{"type":"response","request_seq":$id,"success":true}}
when "command":"setBreakpoints"
{first}
{second}
{}
"#,
            prints(&file)
        );
        for l in mine.split_inclusive('\n') {
            rules += &prints(l);
            rules += "\n";
        }
        rules += r#"say {"type":"event","event":"exited","body":{"exitCode":0}}
say {"type":"event","event":"terminated"}
"#;
        k.rules(&rules);
        let mut s = k.serve();
        s.starts();
        s.state("running");
        let a = json!({ "path": "a.c", "lines": [{ "line": 3 }] });
        s.ask("breakpoints", a);
        s.state("ended");
        let of = |kind: &str| -> String {
            let of = s.seen.iter().filter(|v| v["kind"] == kind);
            of.map(|v| v["text"].as_str().unwrap()).collect()
        };
        assert_eq!(of("debugger"), format!("{before}{word}{file}"));
        assert_eq!(of("stdout"), mine);
    }
}
