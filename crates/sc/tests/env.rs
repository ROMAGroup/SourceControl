//! `sc env`, `sc settings` and the commands that build and test a project
//! (docs/environment.md): the real program. Attack names follow
//! docs/security/threat-model.md.

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Project {
    dir: tempfile::TempDir,
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).replace('\r', "")
}

/// `$NAME` as this system's shell writes it.
fn var(n: &str) -> String {
    if cfg!(windows) {
        format!("%{n}%")
    } else {
        format!("${n}")
    }
}

fn pause(seconds: u32) -> String {
    if cfg!(windows) {
        format!("ping -n {} 127.0.0.1", seconds + 1)
    } else {
        format!("sleep {seconds}")
    }
}

impl Project {
    fn new() -> Project {
        let p = Project {
            dir: tempfile::tempdir().unwrap(),
        };
        fs::create_dir(p.root()).unwrap();
        p.ok(&["init", "."]);
        p.write(".sc-visibility", "public **\n");
        p
    }
    fn root(&self) -> PathBuf {
        self.dir.path().join("p")
    }
    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }
    fn write(&self, f: &str, t: &str) {
        fs::write(self.root().join(f), t).unwrap();
    }
    fn sc_in(&self, dir: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
        c.args(args)
            .current_dir(dir)
            .env("SC_HOME", self.home())
            .env("SC_PERSON", "ada")
            .env_remove("SC_AGENT")
            .env_remove(FOR)
            .env_remove("MAKEFLAGS")
            .stdin(Stdio::null());
        c
    }
    fn sc(&self, args: &[&str]) -> Command {
        self.sc_in(&self.root(), args)
    }
    fn out(&self, args: &[&str]) -> Output {
        self.sc(args).output().unwrap()
    }
    fn ok(&self, args: &[&str]) -> String {
        let o = self.out(args);
        assert!(o.status.success(), "{args:?}: {}", text(&o.stderr));
        text(&o.stdout)
    }
    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.ok(args)).unwrap()
    }
    fn fails(&self, args: &[&str]) -> String {
        let o = self.out(args);
        assert!(!o.status.success(), "{args:?} worked");
        text(&o.stderr)
    }
    fn secret(&self, name: &str, value: &str, agent: Option<&str>) -> Output {
        let mut c = self.sc(&["env", "secret", name]);
        if let Some(a) = agent {
            c.env("SC_AGENT", a);
        }
        let mut c = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(value.as_bytes()).unwrap();
        c.wait_with_output().unwrap()
    }
    /// Every file in the person's own folder, joined.
    fn kept(&self) -> String {
        fn all(d: &Path, s: &mut String) {
            for e in fs::read_dir(d).into_iter().flatten().flatten() {
                if e.path().is_dir() {
                    all(&e.path(), s);
                } else {
                    s.push_str(&String::from_utf8_lossy(&fs::read(e.path()).unwrap()));
                }
            }
        }
        let mut s = String::new();
        all(&self.home(), &mut s);
        s
    }
}

const KEY: &str = "sup3r-s3cret/value";
/// Says for whom `sc` started something: never for a person.
const FOR: &str = "SOURCECONTROL_STARTED_FOR";

#[test]
fn a_command_gets_the_projects_environment() {
    let p = Project::new();
    p.write(
        ".sc-env",
        "# comment\nvar GREETING=hello there\nvar HERE={root}\nvar WHO@other=x\n",
    );
    let e = p.fails(&["env"]);
    assert!(e.contains("line 4"), "{e}");
    p.write(
        ".sc-env",
        &format!(
            "var GREETING=hello there\nvar@windows OS_NAME=win\nvar@unix OS_NAME=unix\nsecret API_KEY\ntask say echo {} {} {}\n",
            var("GREETING"),
            var("OS_NAME"),
            var("LOCAL")
        ),
    );
    p.ok(&["env", "set", "--here", "LOCAL=1"]);
    let os = if cfg!(windows) { "win" } else { "unix" };
    assert_eq!(p.ok(&["task", "say"]).trim(), format!("hello there {os} 1"));
    // This computer's value wins over the project's.
    p.ok(&["env", "set", "--here", "GREETING=hi"]);
    assert_eq!(p.ok(&["task", "say"]).trim(), format!("hi {os} 1"));
    let v = p.json(&["env", "show", "--json"]);
    assert_eq!(v["missing"], serde_json::json!(["API_KEY"]));
    assert!(p.ok(&["env"]).contains("NOT SET"));
    // More arguments reach the command as they are.
    p.ok(&["env", "put", "task", "say", "echo"]);
    assert!(p.ok(&["task", "say", "--", "a b"]).contains("a b"));
}

#[test]
fn entries_are_changed_in_place() {
    let p = Project::new();
    let other = if cfg!(windows) { "unix" } else { "windows" };
    p.write(
        ".sc-env",
        &format!("# keep me\nvar A=1\nvar@{other} A=9\ntest old\n\nsetup one\nsetup two\n"),
    );
    p.ok(&["env", "set", "A=2", "B=3=4"]);
    p.ok(&["env", "put", "test", "cargo", "test", "--all"]);
    p.ok(&["env", "put", "setup three"]);
    p.ok(&["env", "put", "setup two"]);
    p.ok(&["env", "drop", "setup one"]);
    p.ok(&["env", "put", "path tools/bin/"]);
    p.ok(&["env", "put", "path tools/bin"]);
    assert_eq!(
        fs::read_to_string(p.root().join(".sc-env")).unwrap(),
        format!(
            "# keep me\nvar A=2\nvar@{other} A=9\ntest cargo test --all\n\nsetup two\nvar B=3=4\nsetup three\npath tools/bin\n"
        )
    );
    p.ok(&["env", "unset", "B"]);
    assert!(p.fails(&["env", "unset", "B"]).contains("no such entry"));
    // A line that would not be read back leaves the file as it was.
    let was = fs::read_to_string(p.root().join(".sc-env")).unwrap();
    for bad in [
        "path ../up",
        "path /etc",
        "path .git/hooks",
        "var 1A=x",
        "var SC_HOME=/tmp",
        "task BAD x",
        "cache .",
        "nonsense x",
        "test",
        "var A=1\nsetup evil",
    ] {
        p.fails(&["env", "put", bad]);
        assert_eq!(
            fs::read_to_string(p.root().join(".sc-env")).unwrap(),
            was,
            "{bad}"
        );
    }
    p.fails(&["env", "init"]);
}

#[test]
fn the_usual_commands_are_worked_out() {
    let p = Project::new();
    p.write("Cargo.toml", "");
    p.write(
        "package.json",
        r#"{"scripts": {"test": "echo \"Error: no test specified\" && exit 1", "build": "x"}}"#,
    );
    let v = p.json(&["env", "show", "--json"]);
    assert_eq!(v["tasks"]["test"], "cargo test --workspace --no-fail-fast");
    assert_eq!(v["setup"], serde_json::json!(["npm install"]));
    p.write(".sc-env", "test off\n");
    let v = p.json(&["env", "show", "--json"]);
    assert!(v["tasks"]["test"].is_null() && v["tasks"]["build"].is_string());
    assert_eq!(v["off"], serde_json::json!(["test"]));
    assert!(p.ok(&["env"]).contains("test     off"));
    let e = p.fails(&["test"]);
    assert!(e.contains("no test command"), "{e}");
    // `task build X` is `build X`, whichever way it is said.
    p.write(".sc-env", "task build one\n# mine\n");
    p.ok(&["env", "put", "build two"]);
    let text = || fs::read_to_string(p.root().join(".sc-env")).unwrap();
    assert_eq!(text(), "build two\n# mine\n");
    p.ok(&["env", "put", "task build three"]);
    assert_eq!(text(), "build three\n# mine\n");
    p.write(".sc-env", "task build one\n# mine\n");
    p.ok(&["env", "drop", "build"]);
    assert_eq!(text(), "# mine\n");
    fs::remove_file(p.root().join(".sc-env")).unwrap();
    p.ok(&["env", "init"]);
    let v = p.json(&["env", "show", "--json"]);
    assert_eq!(v["guessed"], serde_json::json!([]));
}

#[test]
fn t190_reading_an_environment_runs_nothing() {
    let p = Project::new();
    p.write("Makefile", "$(shell touch ran)\nall:\n\ttouch ran\n");
    p.write(
        ".sc-env",
        "setup touch ran\nvar A=$(touch ran)\nvar B=`touch ran`\nbuild touch ran\n",
    );
    for a in [
        &["env"][..],
        &["env", "show", "--json"],
        &["settings"],
        &["jobs"],
        &["status"],
    ] {
        p.ok(a);
    }
    assert!(!p.root().join("ran").exists());
}

#[cfg(unix)]
#[test]
fn t190_a_pipe_or_link_in_its_place_is_refused() {
    let p = Project::new();
    std::os::unix::fs::symlink("/etc/passwd", p.root().join(".sc-env")).unwrap();
    assert!(p.fails(&["env"]).contains("not a plain file"));
    assert!(p.fails(&["env", "set", "A=1"]).contains("not a plain file"));
    fs::remove_file(p.root().join(".sc-env")).unwrap();
    Command::new("mkfifo")
        .arg(p.root().join(".sc-env"))
        .status()
        .unwrap();
    assert!(p.fails(&["env"]).contains("not a plain file"));
}

#[test]
fn t191_another_repository_does_not_get_this_ones_secrets() {
    let p = Project::new();
    assert!(p.secret("API_KEY", KEY, None).status.success());
    p.ok(&[
        "env",
        "put",
        "task",
        "say",
        "echo",
        &format!("[{}]", var("API_KEY")),
    ]);
    assert_eq!(p.ok(&["task", "say"]).trim(), "[[secret API_KEY]]");
    // The same repository in every way it can say so itself, elsewhere.
    let other = p.dir.path().join("elsewhere").join("p");
    fs::create_dir_all(other.parent().unwrap()).unwrap();
    fn copy(a: &Path, b: &Path) {
        fs::create_dir(b).unwrap();
        for e in fs::read_dir(a).unwrap().flatten() {
            let to = b.join(e.file_name());
            if e.path().is_dir() {
                copy(&e.path(), &to);
            } else {
                fs::copy(e.path(), to).unwrap();
            }
        }
    }
    copy(&p.root(), &other);
    let o = p.sc_in(&other, &["task", "say"]).output().unwrap();
    let said = text(&o.stdout);
    let nothing = if cfg!(windows) { "[%API_KEY%]" } else { "[]" };
    assert_eq!(said.trim(), nothing);
}

#[test]
fn t192_a_secret_is_used_and_never_shown() {
    let p = Project::new();
    assert!(
        p.secret("API_KEY", &format!("{KEY}\n"), None)
            .status
            .success()
    );
    // It is really there: its length is right.
    let len = if cfg!(windows) {
        "powershell -NoProfile -Command \"$env:API_KEY.Length; $env:API_KEY\""
    } else {
        "echo ${#API_KEY}; printf 'a%s' \"$API_KEY\" | base64; echo $API_KEY >&2; exit 1"
    };
    let o = p.out(&["exec", len]);
    let all = text(&o.stdout) + &text(&o.stderr);
    assert!(all.contains(&KEY.len().to_string()), "{all}");
    assert!(
        all.contains("[secret API_KEY]") && !all.contains(KEY),
        "{all}"
    );
    let v = p.json(&["jobs", "list", "--json"]);
    assert!(v[0]["hidden"].as_u64().unwrap() >= 1);
    // Nowhere but in the one file made for it.
    let mut kept = p.kept();
    assert_eq!(kept.matches(KEY).count(), 1);
    for a in [
        &["env", "show", "--json"][..],
        &["env", "changes", "--json"],
        &["env"],
        &["env", "changes"],
        &["jobs", "show", v[0]["id"].as_str().unwrap(), "--json"],
    ] {
        assert!(!p.ok(a).contains(KEY), "{a:?}");
    }
    // A person who removes one means it.
    p.ok(&["env", "secret", "API_KEY", "--remove"]);
    kept = p.kept();
    assert!(!kept.contains(KEY));
    let e = p.fails(&["env", "undo"]);
    assert!(e.contains("was not kept"), "{e}");
    let e = text(&p.secret("PIN", "1234", None).stderr);
    assert!(e.contains("at least 6"), "{e}");
}

#[test]
fn t193_a_kept_secret_does_not_get_into_the_history() {
    let p = Project::new();
    // No shape the scanner knows.
    p.secret("API_KEY", "correct horse battery", None);
    p.write("config.txt", "x = 1\nkey: correct horse battery\n");
    let e = p.fails(&["commit", "-m", "x"]);
    assert!(
        e.contains("config.txt holds the value of API_KEY") && !e.contains("horse"),
        "{e}"
    );
    p.write("config.txt", "x = 1\n");
    p.ok(&["commit", "-m", "x"]);
    // One that looks like a secret is not taken as a plain variable.
    // (Put together here, so that this file holds nothing like one.)
    let pair = format!("DB_PASSWORD={}{}", "hG7k2pQ9", "zXw4Lm8v");
    for a in [&["env", "set", &pair][..], &["env", "set", "--here", &pair]] {
        let e = p.fails(a);
        assert!(
            e.contains("sc env secret DB_PASSWORD") && !e.contains("hG7k2"),
            "{e}"
        );
    }
}

#[test]
fn what_an_agent_changes_is_on_record_and_can_be_undone() {
    let p = Project::new();
    p.secret("API_KEY", "the first value", None);
    assert!(
        p.secret("API_KEY", "the agents value", Some("bot"))
            .status
            .success()
    );
    let mut c = p.sc(&["settings", "set", "jobs", "2"]);
    c.env("SC_AGENT", "bot");
    assert!(c.output().unwrap().status.success());
    p.ok(&["settings", "set", "jobs", "3"]);
    let v = p.json(&["env", "changes", "--json"]);
    assert_eq!(v[1]["agent"], "bot");
    assert_eq!(v[1]["after"], "2");
    assert_eq!(v[2]["after"], "(secret)");
    // An older change waits for the newer one of the same thing.
    let e = p.fails(&["env", "undo", "3"]);
    assert!(e.contains("take that back first"), "{e}");
    p.ok(&["env", "undo"]);
    assert_eq!(p.json(&["env", "show", "--json"])["cores"], 2);
    p.ok(&["env", "undo", "3"]);
    p.fails(&["env", "undo", "3"]);
    // The person's value is back.
    p.ok(&["env", "undo", "2"]);
    let say = if cfg!(windows) {
        "echo %API_KEY:the first=OK%".to_string()
    } else {
        "echo ${API_KEY%value} | rev".to_string()
    };
    let o = p.ok(&["exec", &say]);
    assert!(
        o.contains(if cfg!(windows) { "OK" } else { "tsrif eht" }),
        "{o}"
    );
    // The first change set it: without that it is not set.
    p.ok(&["env", "undo"]);
    assert!(!p.ok(&["env"]).contains("API_KEY"));
    p.fails(&["env", "undo"]);
}

#[test]
fn settings_take_only_what_makes_sense() {
    let p = Project::new();
    for (n, bad) in [
        ("jobs", "0"),
        ("jobs", "many"),
        ("inherit", "some"),
        ("agent.permissions", "root"),
        ("agent.minutes", "0"),
        ("agent.minutes", "nan"),
        ("agent.rounds", "-1"),
        ("agent.merge", "yes"),
        ("agent.model", "--x"),
        ("nonsense", "1"),
    ] {
        p.fails(&["settings", "set", n, bad]);
    }
    p.ok(&["settings", "set", "agent.model", "some-model"]);
    p.ok(&["settings", "reset", "agent.model"]);
    p.fails(&["settings", "reset", "agent.model"]);
}

#[test]
fn builds_use_every_core_unless_told() {
    let p = Project::new();
    let say = format!(
        "echo {}/{}",
        var("CMAKE_BUILD_PARALLEL_LEVEL"),
        var("RUST_TEST_THREADS")
    );
    p.ok(&["env", "put", "build", &say]);
    let n = std::thread::available_parallelism().unwrap().get();
    let unset = if cfg!(windows) {
        "%RUST_TEST_THREADS%"
    } else {
        ""
    };
    assert_eq!(p.ok(&["build"]).trim(), format!("{n}/{unset}"));
    p.ok(&["settings", "set", "jobs", "1"]);
    assert_eq!(p.ok(&["build"]).trim(), "1/1");
    // What the person or project says wins.
    p.ok(&["env", "set", "CMAKE_BUILD_PARALLEL_LEVEL=7"]);
    assert_eq!(p.ok(&["build"]).trim(), "7/1");
}

#[test]
fn a_job_tells_how_it_ended() {
    let p = Project::new();
    p.ok(&["env", "put", "test", "echo broken&& exit 3"]);
    let o = p.out(&["test"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stderr).contains("test FAILED") && text(&o.stderr).contains("exit 3"));
    assert_eq!(p.out(&["exec", "exit 3"]).status.code(), Some(3));
    let o = p.out(&["exec", "--seconds", "0.5", &pause(30)]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stderr).contains("took too long"));
    let v = p.json(&["jobs", "list", "--json"]);
    let states: Vec<&str> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|j| j["state"].as_str().unwrap())
        .collect();
    assert_eq!(states, ["timed-out", "failed", "failed"]);
    // From a folder of the project, a command runs there.
    fs::create_dir(p.root().join("sub")).unwrap();
    let pwd = if cfg!(windows) { "cd" } else { "pwd" };
    let o = p
        .sc_in(&p.root().join("sub"), &["exec", pwd])
        .output()
        .unwrap();
    assert!(text(&o.stdout).trim().ends_with("sub"));
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < until, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_job_in_the_background_can_be_watched_and_stopped() {
    let p = Project::new();
    p.secret("API_KEY", KEY, None);
    let t = Instant::now();
    let long = format!("echo one {}&& {}&& echo two", var("API_KEY"), pause(60));
    // Read to its end: the job must not hold this open.
    let j = p.json(&["exec", "--detach", "--json", &long]);
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    let id = j["id"].as_str().unwrap();
    assert_eq!(j["state"], "running");
    let mut v = Value::Null;
    wait_for("its first words", || {
        v = p.json(&["jobs", "show", id, "--from", "0", "--json"]);
        v["log"]["text"]
            .as_str()
            .unwrap()
            .contains("one [secret API_KEY]")
    });
    assert!(v["log"]["next"].as_u64().unwrap() > 0);
    let j = p.json(&["jobs", "stop", id, "--json"]);
    assert_eq!(j["state"], "stopped");
    assert!(t.elapsed() < Duration::from_secs(40));
    let v = p.json(&["jobs", "show", id, "--json"]);
    assert!(!v["log"]["text"].as_str().unwrap().contains("two"));
    // Its variables were deleted once read.
    assert!(!p.home().join("jobs").join(id).join("extra.json").exists());
    p.fails(&["jobs", "show", "../../p"]);
}

#[cfg(target_os = "linux")]
#[test]
fn t194_a_job_ends_with_all_it_started() {
    let p = Project::new();
    let f = p.root().join("beat");
    let cmd = format!(
        "setsid sh -c 'while :; do date +%N > {0}; sleep 0.05; done' & sleep 60",
        f.display()
    );
    let j = p.json(&["exec", "--detach", "--json", &cmd]);
    wait_for("it runs", || f.exists());
    p.ok(&["jobs", "stop", j["id"].as_str().unwrap()]);
    let was = fs::read_to_string(&f).unwrap();
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(fs::read_to_string(&f).unwrap(), was);
}

#[cfg(unix)]
#[test]
fn t195_what_is_kept_is_for_its_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let p = Project::new();
    p.secret("API_KEY", KEY, None);
    p.ok(&["exec", "echo x"]);
    fn all(d: &Path, v: &mut Vec<PathBuf>) {
        for e in fs::read_dir(d).unwrap().flatten() {
            v.push(e.path());
            if e.path().is_dir() {
                all(&e.path(), v);
            }
        }
    }
    let mut v = vec![];
    all(&p.home(), &mut v);
    assert!(v.iter().any(|f| f.ends_with("state.json")));
    for f in v.iter().filter(|f| f.metadata().unwrap().len() > 0) {
        let m = f.metadata().unwrap().permissions().mode() & 0o077;
        assert_eq!(m, 0, "{}", f.display());
    }
}

/// The same on Windows, where a file takes the rights of its folder: also where
/// that is open to all, and for one that an `sc` before this one left so.
#[cfg(windows)]
#[test]
fn t195_what_is_kept_is_for_its_owner_only_on_windows() {
    let icacls = |p: &Path, to: &str| {
        let mut c = std::process::Command::new("icacls");
        let o = c.arg(p).args(["/grant", to]).output().unwrap();
        assert!(o.status.success(), "{o:?}");
    };
    fn state(d: &Path) -> Option<PathBuf> {
        fs::read_dir(d)
            .unwrap()
            .flatten()
            .find_map(|e| match e.path() {
                p if p.is_dir() => state(&p),
                p => p.ends_with("state.json").then_some(p),
            })
    }
    let others = |p: &Path| {
        let f = fs::File::open(p).unwrap();
        sc_rights::who_else(&f).unwrap().0
    };
    let p = Project::new();
    fs::create_dir_all(p.home()).unwrap();
    icacls(&p.home(), "*S-1-5-32-545:(OI)(CI)R");
    p.secret("API_KEY", KEY, None);
    let at = state(&p.home()).unwrap();
    assert_eq!(others(&at), Vec::<String>::new());
    icacls(&at, "*S-1-1-0:R");
    assert_eq!(others(&at), ["S-1-1-0"]);
    let o = p.sc(&["exec", "echo x"]).output().unwrap();
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        o.status.success() && said.contains("others who use"),
        "{said}"
    );
    assert!(!said.contains(KEY));
    assert_eq!(others(&at), Vec::<String>::new());
}

#[test]
fn t196_sourcecontrols_own_keys_stay_out_of_commands() {
    let p = Project::new();
    let show = if cfg!(windows) { "set" } else { "env" };
    let o = p
        .sc(&["exec", show])
        .env("SC_VAULT_KEY_FILE", "/k/ey")
        .env("SC_GITHUB_TOKEN", "abcdef-not-for-you")
        .env("ORDINARY", "stays")
        .output()
        .unwrap();
    let t = text(&o.stdout);
    assert!(t.contains("ORDINARY=stays"));
    assert!(!t.contains("not-for-you") && !t.contains("/k/ey"), "{t}");
}

#[test]
fn a_damaged_state_is_said_and_kept() {
    let p = Project::new();
    p.ok(&["env", "set", "--here", "A=1"]);
    let d = fs::read_dir(p.home().join("env"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(d.join("state.json"), "{ broken").unwrap();
    for a in [
        &["env"][..],
        &["env", "set", "--here", "A=2"],
        &["settings"],
    ] {
        assert!(p.fails(a).contains("cannot be read"), "{a:?}");
    }
    assert_eq!(
        fs::read_to_string(d.join("state.json")).unwrap(),
        "{ broken"
    );
}

#[test]
fn changes_at_the_same_time_are_all_kept() {
    let p = Project::new();
    let mut all: Vec<_> = (0..12)
        .map(|i| {
            p.sc(&["env", "set", "--here", &format!("V{i}={i}")])
                .stdout(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    for c in &mut all {
        assert!(c.wait().unwrap().success());
    }
    let v = p.json(&["env", "show", "--json"]);
    assert_eq!(v["here"].as_array().unwrap().len(), 12);
    let v = p.json(&["env", "changes", "--json"]);
    assert_eq!(v.as_array().unwrap().len(), 12);
}

/// T199: an editor's save never runs over a change made meanwhile, and
/// reaches nothing outside the project.
#[test]
fn t199_an_editor_works_with_files_through_sc() {
    let p = Project::new();
    fs::create_dir(p.root().join("src")).unwrap();
    p.write("src/a.txt", "one\ntwo\n");
    let save = |path: &str, seen: &str, text: &str| {
        let mut c = p.sc(&["files", "write", path, "--seen", seen, "--json"]);
        let mut c = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        c.wait_with_output().unwrap()
    };
    let l = p.json(&["files", "list", "SRC/", "--json"]);
    assert_eq!(l["files"][0]["path"], "src/a.txt", "{l}");
    let t = p.json(&["files", "read", "src/a.txt", "--json"]);
    let seen = t["hash"].as_str().unwrap();
    assert_eq!((&t["text"], &t["lines"]), (&"one\ntwo\n".into(), &2.into()));
    let o = save("src/a.txt", seen, "one\nzwei\n");
    assert!(o.status.success(), "{}", text(&o.stderr));
    // Someone else's change is not run over.
    let o = save("src/a.txt", seen, "late\n");
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o.stderr).contains("changed by someone else"));
    assert_eq!(p.ok(&["files", "read", "src/a.txt"]), "one\nzwei\n");
    assert!(!save("src/a.txt", "new", "x").status.success());
    assert!(save("src/b.txt", "new", "b\n").status.success());
    for out in ["../x.txt", "/x.txt", ".sc/config", "a/../../x.txt"] {
        assert!(!save(out, "new", "x").status.success(), "{out}");
    }
    let h = p.json(&["files", "search", "z.ei", "--json"]);
    assert_eq!(
        (&h["hits"][0]["line"], &h["more"]),
        (&2.into(), &false.into())
    );
    p.ok(&["files", "delete", "src/b.txt"]);
    assert!(!p.root().join("src/b.txt").exists());
}

#[test]
fn setup_in_the_background_is_one_job() {
    let p = Project::new();
    p.write(".sc-env", "setup echo one> 1.txt\nsetup echo two> 2.txt\n");
    let j = p.json(&["setup", "--detach", "--json"]);
    let id = j["id"].as_str().unwrap();
    p.ok(&["jobs", "show", id, "--follow"]);
    assert!(p.root().join("1.txt").exists() && p.root().join("2.txt").exists());
}

/// How a project reaches one certain computer is a private `.sc-env`: a clone
/// has it only with the key, and so does an agent only where a person says so.
#[test]
fn what_is_about_one_computer_comes_only_with_the_key() {
    let p = Project::new();
    let top = p.dir.path();
    let key = top.join("key");
    let sc = |d: &Path, open: bool, args: &[&str]| {
        let mut c = p.sc_in(d, args);
        for n in ["SC_VAULT_DIR", "SC_VAULT_KEY_FILE", "SC_VAULT_KEY"] {
            c.env_remove(n);
        }
        if open {
            c.env("SC_VAULT_DIR", top.join("vault"));
            c.env("SC_VAULT_KEY_FILE", &key);
        }
        let o = c.output().unwrap();
        assert!(o.status.success(), "{args:?}: {}", text(&o.stderr));
        text(&o.stdout)
    };
    let host = "build-box.studio.example";
    sc(top, false, &["key", "new", key.to_str().unwrap()]);
    sc(top, true, &["vault", "init", "--no-recovery"]);
    p.write(".sc-visibility", "public **\nprivate .sc-env\n");
    p.write("a.txt", "a\n");
    p.write(".sc-env", &format!("var BUILD_HOST={host}\n"));
    sc(&p.root(), true, &["commit", "-m", "start"]);
    let (with, without) = (top.join("with"), top.join("without"));
    let from = p.root();
    let from = from.to_str().unwrap();
    sc(top, true, &["clone", from, with.to_str().unwrap()]);
    sc(top, false, &["clone", from, without.to_str().unwrap()]);
    assert!(sc(&with, true, &["env"]).contains(host));
    assert!(!sc(&without, false, &["env"]).contains(host));
    assert!(without.join("a.txt").exists() && !without.join(".sc-env").exists());
    // Nor in the clear in what it did get.
    let mut left = vec![without];
    while let Some(d) = left.pop() {
        for e in fs::read_dir(d).unwrap().flatten() {
            if e.path().is_dir() {
                left.push(e.path());
            } else {
                assert!(!text(&fs::read(e.path()).unwrap()).contains(host));
            }
        }
    }
    for (more, has) in [(None, false), (Some("--with-private"), true)] {
        let mut args = vec!["agent", "open", "x", "--json", "--whole-computer"];
        args.extend(more);
        let v: Value = serde_json::from_str(&sc(&with, true, &args)).unwrap();
        let copy = Path::new(v["run"]["workspace"].as_str().unwrap());
        assert_eq!(copy.join(".sc-env").exists(), has, "{more:?}");
    }
}

/// T222: nobody sits at a build, a test or another command that `sc` starts,
/// also in the background; what only a person does, `sc` in one does not do.
#[test]
fn t222_what_a_command_runs_is_no_person() {
    let p = Project::new();
    let says = format!("echo for {}", var(FOR));
    p.write(".sc-env", &format!("test {says}\ntask other {says}\n"));
    for (agent, want) in [(None, "for started by sc"), (Some("bot"), "for bot")] {
        for args in [&["exec", "--", &says][..], &["test"], &["task", "other"]] {
            let mut c = p.sc(args);
            if let Some(a) = agent {
                c.env("SC_AGENT", a);
            }
            let o = c.output().unwrap();
            assert!(
                text(&o.stdout).contains(want),
                "{args:?} {:?}",
                text(&o.stdout)
            );
        }
        let mut c = p.sc(&["exec", "--detach", "--json", "--", &says]);
        if let Some(a) = agent {
            c.env("SC_AGENT", a);
        }
        let j: Value = serde_json::from_slice(&c.output().unwrap().stdout).unwrap();
        let shown = p.out(&["jobs", "show", j["id"].as_str().unwrap(), "--follow"]);
        assert!(text(&shown.stdout).contains(want), "{shown:?}");
    }
    // A project does not say otherwise.
    for name in [FOR, "sourcecontrol_started_for"] {
        assert!(
            p.fails(&["env", "set", "--here", &format!("{name}=ada")])
                .contains("own")
        );
        p.write(".sc-env", &format!("var {name}=\n"));
        assert!(p.fails(&["env"]).contains("own"), "{name}");
    }
    // A person may turn this on. From a command nobody may, however deep.
    p.write(".sc-env", "");
    let sc = env!("CARGO_BIN_EXE_sc");
    let on = format!("\"{sc}\" settings set agent.merge on");
    p.write(".sc-env", &format!("task on {on}\n"));
    let deeper = format!("\"{sc}\" task on");
    for run in [&["exec", "--", &on][..], &["exec", "--", &deeper]] {
        let o = p.out(run);
        let e = text(&o.stdout) + &text(&o.stderr);
        assert!(!o.status.success() && e.contains("a person"), "{run:?} {e}");
        let left = p.ok(&["settings"]);
        let l = left.lines().find(|l| l.starts_with("agent.merge")).unwrap();
        assert!(l.split_whitespace().nth(1) == Some("off"), "{run:?} {l}");
    }
    p.ok(&["settings", "set", "agent.merge", "on"]);
}
