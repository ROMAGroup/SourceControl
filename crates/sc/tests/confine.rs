//! What an agent's commands may reach is told to the harness, which holds
//! them, or the run does not start (T170). The harnesses are stand-ins that
//! write down how they were started: whether the real ones obey is theirs,
//! and not tried here.
#![cfg(unix)]

mod common;
use common::hub::{Hub, put};
use common::{fails, ok};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Desk {
    hub: Hub,
    /// The project.
    d: PathBuf,
    /// The person's home folder.
    home: PathBuf,
    bin: PathBuf,
    out: PathBuf,
}

const DONE: [(&str, &str); 3] = [
    (
        "claude",
        r#"{"type":"result","is_error":false,"result":"ok"}"#,
    ),
    ("codex", r#"{"type":"turn.completed","usage":{}}"#),
    ("gemini", r#"{"type":"result","status":"success"}"#),
];

impl Desk {
    fn new() -> Desk {
        let hub = Hub::start();
        let d = hub.sc_repo("game");
        put(&d, &[("a.txt", b"a\n"), ("lib/bin/x", b"x\n")]);
        ok(hub.net.sc(&d).args(["commit", "-m", "start"]));
        let top = hub.net.dir.path().canonicalize().unwrap();
        let me = Desk {
            // The project is in it, as it mostly is.
            home: top.clone(),
            bin: top.join("bin"),
            out: top.join("started"),
            hub,
            d,
        };
        for (name, _) in DONE {
            me.install(name, "stand-in 99.0.0");
        }
        me
    }

    /// Puts a stand-in for `name` on PATH that says `version` of itself.
    fn install(&self, name: &str, version: &str) {
        let end = DONE.iter().find(|(n, _)| *n == name).unwrap().1;
        let s = format!(
            "#!/bin/sh\n[ \"$1\" = --version ] && echo '{version}' && exit\nprintf '%s\\n' \"$@\" > '{0}'\nenv > '{0}.env'\ncat > '{0}.task'\necho '{end}'\n",
            self.out.display()
        );
        put(&self.bin, &[(name, s.as_bytes())]);
        let p = self.bin.join(name);
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn sc(&self, args: &[&str]) -> Command {
        let mut c = self.hub.net.sc(&self.d);
        let tools = self.home.join(".cargo/bin");
        let own = self.home.join("flutter/bin");
        let mine = self.home.join("work/bin");
        let here = self.d.join("lib/bin");
        let path = std::env::var("PATH").unwrap();
        c.env("HOME", &self.home)
            .env(
                "PATH",
                format!(
                    "{}:{}:{}:{}:{}:{path}",
                    self.bin.display(),
                    tools.display(),
                    own.display(),
                    mine.display(),
                    here.display()
                ),
            )
            .env("ANTHROPIC_API_KEY", "zzz")
            .env("ANTHROPIC_BASE_URL", "https://api.example.com")
            .env("OPENAI_API_KEY", "zzz")
            .args(args);
        c
    }

    /// Starts a run; gives how the harness was started, and the run.
    fn run(&self, harness: &str, more: &[&str]) -> (String, Value) {
        let mut c = self.sc(&["agent", "run", "x", "--json", "--harness", harness]);
        let r = serde_json::from_str(&ok(c.args(more))).unwrap();
        (fs::read_to_string(&self.out).unwrap(), r)
    }

    fn refused(&self, harness: &str, more: &[&str]) -> String {
        let _ = fs::remove_file(&self.out);
        let e = fails(
            self.sc(&["agent", "run", "x", "--harness", harness])
                .args(more),
            1,
        );
        assert!(!self.out.exists(), "it was started: {e}");
        assert!(e.contains("--whole-computer"), "{e}");
        let left = fs::read_dir(self.hub.net.home().join("agents")).unwrap();
        assert_eq!(left.count(), 0, "{e}");
        e
    }

    fn sandbox(&self, started: &str) -> Value {
        let f = started
            .lines()
            .find_map(|l| l.strip_prefix("--settings="))
            .unwrap_or_else(|| panic!("no settings: {started}"));
        serde_json::from_slice(&fs::read(f).unwrap()).unwrap()
    }
}

fn has(v: &Value, p: impl AsRef<Path>) -> bool {
    let p = p.as_ref().to_str().unwrap();
    v.as_array().unwrap().iter().any(|x| x == p)
}

#[test]
fn t170_claudes_commands_are_kept_from_the_persons_files() {
    let k = Desk::new();
    put(
        &k.home,
        &[
            (".cargo/bin/cargo", b""),
            (".cargo/registry/x", b""),
            (".cargo/credentials.toml", b"zzz"),
            ("flutter/bin/flutter", b""),
            ("flutter/packages/x", b""),
            ("work/bin/mine", b""),
            (".local/share/uv/credentials/x", b"zzz"),
            (".local/share/uv/python/x", b""),
            ("notes/a", b""),
            (".ssh/id", b"zzz"),
        ],
    );
    let vault = k.hub.vault();
    k.hub
        .net
        .access("web open\nhost docs.example.com\ndeny-host pypi.org\n");
    let mut c = k.sc(&["agent", "run", "x", "--json", "--harness", "claude"]);
    // Kept, to look at what it was given.
    let r: Value =
        serde_json::from_str(&ok(c.args(["--shell", "--keep"]).envs(vault.clone()))).unwrap();
    let started = fs::read_to_string(&k.out).unwrap();
    let v = k.sandbox(&started);
    let s = &v["sandbox"];
    for (what, want) in [
        ("/enabled", true),
        ("/failIfUnavailable", true),
        ("/allowUnsandboxedCommands", false),
        ("/filesystem/disabled", false),
        ("/network/strictAllowlist", true),
    ] {
        assert_eq!(s.pointer(what), Some(&json!(want)), "{what}: {v}");
    }
    let own = &v["permissions"];
    assert_eq!(own["blockReadsOutsideWorkingDirectories"], true, "{v}");
    assert_eq!(own["blockWritesOutsideWorkingDirectories"], true, "{v}");

    let (deny, read) = (&s["filesystem"]["denyRead"], &s["filesystem"]["allowRead"]);
    assert!(has(deny, &k.home) && has(deny, k.hub.net.home()), "{deny}");
    assert!(has(deny, &k.d), "the project itself: {deny}");
    for (name, at) in &vault {
        assert!(has(deny, at), "{name} {deny}");
    }
    assert!(has(read, r["workspace"].as_str().unwrap()), "{read}");
    for tool in [
        ".cargo/bin",
        ".cargo/registry",
        ".local/share/uv/python",
        "flutter",
        "work/bin",
    ] {
        assert!(has(read, k.home.join(tool)), "{tool} {read}");
    }
    let open: Vec<&str> = read
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    for no in [
        ".cargo/credentials.toml",
        ".local/share/uv/credentials/x",
        "notes/a",
        ".ssh/id",
        "work/plan",
        // Not even when a folder in the project is on PATH.
        "in the project",
    ] {
        let no = match no {
            "in the project" => k.d.join("lib/bin/x"),
            no => k.home.join(no),
        };
        assert!(!open.iter().any(|p| no.starts_with(p)), "{no:?} {read}");
    }
    // Its own cache, so that nothing it fetches gets into the person's builds.
    let run = k
        .hub
        .net
        .home()
        .join("agents")
        .join(r["id"].as_str().unwrap());
    let write = s["filesystem"]["allowWrite"].as_array().unwrap();
    assert_eq!(write.len(), 1, "{write:?}");
    assert!(Path::new(write[0].as_str().unwrap()).ends_with("cache"));
    let env = fs::read_to_string(k.out.with_extension("env")).unwrap();
    let cargo = format!("CARGO_HOME={}", run.join("cache/cargo").display());
    assert!(env.contains(&cargo), "{env}");
    assert!(
        !env.contains("SC_HOME=") && !env.contains("SC_VAULT"),
        "{env}"
    );
    // Its sign-in is for the harness, not for what the agent runs.
    let keys = s["credentials"]["envVars"].to_string();
    assert!(
        keys.contains("ANTHROPIC_API_KEY") && !keys.contains("BASE_URL"),
        "{keys}"
    );
    let net = &s["network"];
    let hosts = &net["allowedDomains"];
    assert!(has(hosts, "static.crates.io") && has(hosts, "github.com"));
    assert!(has(hosts, "docs.example.com"), "{net}");
    assert!(has(&net["deniedDomains"], "pypi.org"), "{net}");
    let task = fs::read_to_string(k.out.with_extension("task")).unwrap();
    assert!(
        task.contains("You can run commands") && task.contains("package registries"),
        "{task}"
    );
}

/// Less of the web, or of GitHub, is also less for its commands; more of the
/// disk is only what the person names.
#[test]
fn t170_a_runs_limits_hold_for_its_commands_too() {
    let k = Desk::new();
    put(&k.home, &[("sdk/x", b"")]);
    let sdk = k.home.join("sdk");
    let hosts = |more: &[&str]| {
        let mut a = vec!["--shell", "--keep"];
        a.extend(more);
        let v = k.sandbox(&k.run("claude", &a).0);
        (
            v["sandbox"]["network"]["allowedDomains"].clone(),
            v["sandbox"]["filesystem"]["allowRead"].clone(),
        )
    };
    assert_eq!(hosts(&["--web", "off"]).0, json!([]));
    let h = hosts(&["--github", "off"]).0;
    assert!(has(&h, "crates.io") && !has(&h, "github.com"), "{h}");
    assert!(!has(&hosts(&[]).1, &sdk));
    assert!(has(&hosts(&["--see", sdk.to_str().unwrap()]).1, &sdk));
    // Without commands there is nothing to hold, and it takes any version.
    k.install("claude", "1.0.0");
    let s = k.run("claude", &["--confined"]).0;
    assert!(
        !s.contains("--settings=") && s.contains("--restricted"),
        "{s}"
    );
}

#[test]
fn t170_codexs_commands_are_kept_from_the_persons_files() {
    let k = Desk::new();
    put(&k.home, &[(".rustup/x", b"")]);
    let set = |s: &str, name: &str| {
        let p = format!("{name}=");
        let v = s.lines().find_map(|l| l.strip_prefix(&p));
        v.unwrap_or_else(|| panic!("{name}: {s}")).to_string()
    };
    let (s, _) = k.run("codex", &["--confined"]);
    assert!(!s.contains("--sandbox"), "it would not count: {s}");
    assert_eq!(set(&s, "default_permissions"), "'sourcecontrol'");
    let p = set(&s, "permissions.sourcecontrol");
    for (at, how) in [
        (k.home.clone(), "deny"),
        (k.hub.net.home(), "deny"),
        (k.d.clone(), "deny"),
        (k.home.join(".rustup"), "read"),
    ] {
        let want = format!("'{}'='{how}'", at.display());
        assert!(p.contains(&want), "{want} {p}");
    }
    assert!(p.contains("':workspace_roots'={'.'='write'}"), "{p}");
    assert!(p.contains("network={enabled=false}"), "{p}");
    let env = set(&s, "shell_environment_policy");
    assert!(env.contains("exclude=['OPENAI_API_KEY']"), "{env}");
    let task = fs::read_to_string(k.out.with_extension("task")).unwrap();
    assert!(
        task.contains("You can run commands") && task.contains("or reach the network"),
        "{task}"
    );
    // To build: registries, and a cache to put things in.
    let p = set(&k.run("codex", &["--shell"]).0, "permissions.sourcecontrol");
    assert!(
        p.contains("enabled=true,domains={'crates.io'='allow'") && p.contains("/cache'='write'"),
        "{p}"
    );
}

/// T237: the harness is told of the computer's own secrets, and of what was
/// closed by name, too.
#[test]
fn t237_a_harness_is_told_what_this_computer_keeps_closed() {
    let k = Desk::new();
    let keys = k.home.parent().unwrap().join("studio-keys");
    fs::create_dir_all(&keys).unwrap();
    fs::create_dir_all(k.hub.net.home()).unwrap();
    let list = k.hub.net.home().join("closed");
    fs::write(&list, format!("{}\n", keys.display())).unwrap();
    let mut all = vec![keys];
    let usual = ["/etc/shadow", "/etc/ssh", "/var/log"].map(PathBuf::from);
    all.extend(usual.into_iter().filter(|p| p.is_absolute() && p.exists()));
    let mut c = k.sc(&["agent", "run", "x", "--harness", "claude", "--shell"]);
    ok(c.arg("--keep"));
    let v = k.sandbox(&fs::read_to_string(&k.out).unwrap());
    let deny = v.pointer("/sandbox/filesystem/denyRead").unwrap();
    let (codex, _) = k.run("codex", &["--shell"]);
    for p in all {
        assert!(has(deny, &p), "{p:?} {deny}");
        let want = format!("'{}'='deny'", p.display());
        assert!(codex.contains(&want), "{want} {codex}");
    }
}

/// A harness clears or picks what its commands and tools get of the
/// environment, so each is told to leave in who runs them.
#[test]
fn t222_commands_and_tools_are_told_that_an_agent_runs_them() {
    let k = Desk::new();
    // The one list that this cannot open again.
    let keep = |how: &str| {
        let s = format!("[shell_environment_policy.filters]\nPATH = \"{how}\"\n");
        put(&k.home, &[(".codex/config.toml", s.as_bytes())]);
    };
    keep("include");
    assert!(k.refused("codex", &[]).contains("filters"));
    keep("exclude");
    k.run("codex", &[]);
    let line = |f: &str, l: &str| {
        let s = fs::read_to_string(k.out.with_extension(f)).unwrap();
        assert!(s.lines().any(|x| x == l), "{l}: {s}");
    };
    for h in ["claude", "codex", "gemini"] {
        let (_, r) = k.run(h, &["--whole-computer"]);
        line("env", &format!("SOURCECONTROL_STARTED_FOR={h}"));
        let run = k
            .hub
            .net
            .home()
            .join("agents")
            .join(r["id"].as_str().unwrap());
        let mcp: Value = serde_json::from_slice(&fs::read(run.join("mcp.json")).unwrap()).unwrap();
        let env = &mcp["mcpServers"]["sourcecontrol"]["env"];
        assert_eq!(env["SOURCECONTROL_STARTED_FOR"], h, "{env}");
    }
    // The project's variables may follow, in the same table: a second one
    // could replace it.
    let who = "set={SOURCECONTROL_STARTED_FOR='codex',SC_AGENT='codex'";
    let once = |s: &str| {
        let l = s.lines().filter(|l| l.contains("shell_environment_policy"));
        let l = l.filter(|l| l.contains("set={")).collect::<Vec<_>>();
        assert!(l.len() == 1 && l[0].contains(who), "{l:?}");
        assert_eq!(l[0].matches("SC_AGENT").count(), 1, "{l:?}");
        assert_eq!(l[0].matches("SOURCECONTROL_STARTED_FOR").count(), 1);
    };
    let (s, _) = k.run("codex", &["--whole-computer"]);
    once(&s);
    let all = "shell_environment_policy.include_only=['*']";
    assert!(s.lines().any(|l| l == all), "{s}");
    let tools = s
        .lines()
        .find(|l| l.starts_with("mcp_servers.sourcecontrol.env="));
    assert!(
        tools.is_some_and(|l| l.ends_with(",SOURCECONTROL_STARTED_FOR='codex'}")),
        "{s}"
    );
    for (args, end) in [
        (
            &["--confined"][..],
            format!("],{who}}},include_only=['*']}}"),
        ),
        (&[], "},include_only=['*']}".into()),
    ] {
        let (s, _) = k.run("codex", args);
        once(&s);
        let policy = s
            .lines()
            .find(|l| l.starts_with("shell_environment_policy="));
        assert!(policy.is_some_and(|l| l.ends_with(&end)), "{s}");
    }
}

/// A harness that would ignore what it is told, or has no sandbox for it, is
/// not started; the person can say that it may go without.
#[test]
fn t170_a_harness_that_cannot_hold_its_commands_is_not_started() {
    let k = Desk::new();
    assert!(k.refused("gemini", &["--shell"]).contains("no sandbox"));
    k.install("claude", "2.1.340 (Claude Code)");
    assert!(
        k.refused("claude", &["--shell"])
            .contains("2.1.341 or newer")
    );
    k.install("claude", "hello");
    assert!(k.refused("claude", &["--shell"]).contains("does not say"));
    k.install("claude", "2.1.341 (Claude Code)");
    put(
        &k.home,
        &[(
            ".claude/settings.json",
            br#"{"sandbox":{"excludedCommands":["docker *"]}}"#,
        )],
    );
    let e = k.refused("claude", &["--shell"]);
    assert!(e.contains("excludedCommands"), "{e}");
    k.install("codex", "codex-cli 0.137.9");
    assert!(k.refused("codex", &[]).contains("0.138.0 or newer"));
    k.install("codex", "codex-cli 0.138.0");
    put(
        &k.home,
        &[(
            ".codex/config.toml",
            b"model = \"x\"\nsandbox_mode = \"read-only\"\n",
        )],
    );
    assert!(k.refused("codex", &[]).contains("sandbox_mode"));
    put(&k.home, &[(".codex/config.toml", b"# sandbox_mode\n")]);
    k.run("codex", &[]);

    // On the person's word, and on record.
    let (s, _) = k.run("codex", &["--whole-computer"]);
    assert!(
        s.lines().any(|l| l == "danger-full-access") && !s.contains("default_permissions"),
        "{s}"
    );
    let (s, r) = k.run("claude", &["--whole-computer"]);
    assert!(s.contains("Bash") && !s.contains("--settings="), "{s}");
    assert_eq!(
        (&r["shell"], &r["whole_computer"]),
        (&json!(true), &json!(true))
    );
    let env = fs::read_to_string(k.out.with_extension("env")).unwrap();
    assert!(
        !env.contains("/cache/cargo") && !env.contains("SC_HOME="),
        "{env}"
    );
    let show = ok(&mut k.sc(&["agent", "show", r["id"].as_str().unwrap()]));
    assert!(show.contains("all that your account can reach"), "{show}");
}
