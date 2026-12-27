//! A run from end to end, with the real programs: a host, a computer that is
//! its runner, and a person whose harness is on a third (docs/runs.md; threats
//! T460 on).
#![cfg(target_os = "linux")]

mod hosted;
#[path = "hosted/programs.rs"]
mod programs;

use hosted::LONG;
use programs::*;
use sc::host::Client;
use sc::hosts::Known;
use sc::sync::{Ask, RunSaid};
use serde_json::{Value, json};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Child;
use std::time::{Duration, Instant};

/// What a runner may give here: this container, or CI's machine, has no control
/// group of its own for it. What limits memory is tested in `group`.
const LIMITS: &str = "without-limits yes\nas-root yes\nfree-gb 1\ndisk-gb 1\n";

struct Studio {
    w: World,
    ada: Computer,
    box1: Computer,
    runner: Option<Child>,
    /// What the runner is started with, before its own name.
    under: Vec<String>,
    /// Programs of its own.
    bin: Option<tempfile::TempDir>,
}

impl Drop for Studio {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Whether there is a sandbox to run agents in. Where there must be one
/// (`SC_TEST_BOX=must`, in CI), a test that would go without fails.
fn no_box() -> bool {
    let why = sc::agent::no_box();
    let must = std::env::var_os("SC_TEST_BOX").is_some_and(|v| v == "must");
    assert!(why.is_none() || !must, "{why:?}");
    if let Some(w) = &why {
        eprintln!("NOT RUN: {w}");
    }
    why.is_some()
}

impl Studio {
    fn new(limits: &str) -> Studio {
        Studio::under(limits, vec![])
    }

    fn under(limits: &str, under: Vec<String>) -> Studio {
        let mut s = Studio::ready(studio(), limits, under, |w| w.computer("box1"));
        s.start();
        s
    }

    /// With everything but a runner at work.
    fn ready(
        w: World,
        limits: &str,
        under: Vec<String>,
        box1: impl FnOnce(&World) -> Computer,
    ) -> Studio {
        w.host(&["runner", "add", "box1"]);
        w.host(&["runs", "allow", "ada", "game"]);
        let ada = w.computer("ada-pc");
        ada.joined(&w.invite("ada"));
        std::fs::create_dir(ada.home.join("game")).unwrap();
        ada.sc(&["init", "game"]);
        ada.sc(&["remote", "sc://studio/game"]);
        ada.write(".sc-visibility", "public **\n");
        ada.write("hello.txt", "hello\n");
        ada.write(".sc-env", "build off\ntest grep -q hello hello.txt\n");
        ada.sc(&["commit", "-m", "first"]);
        ada.sc(&["push"]);
        let box1 = box1(&w);
        box1.joined(&w.invite("box1"));
        std::fs::write(box1.home.join("settings/runner"), limits).unwrap();
        Studio {
            w,
            ada,
            box1,
            runner: None,
            under,
            bin: None,
        }
    }

    fn start(&mut self) {
        let args = ["agent", "runner", "work", "studio"];
        // It names each of its starts there, once it is at work.
        let name = || std::fs::read(self.box1.home.join("settings/runner-runs/studio/here")).ok();
        let (before, until) = (name(), Instant::now() + LONG);
        let mut c = self.box1.start_under(&self.under, &args, "said");
        while name() == before {
            // Whoever opens a run waits for a runner, for ever.
            let over = c.try_wait().unwrap();
            assert!(over.is_none() && Instant::now() < until, "{}", self.said());
            std::thread::sleep(Duration::from_millis(20));
        }
        self.runner = Some(c);
    }

    fn said(&self) -> String {
        std::fs::read_to_string(self.box1.home.join("said")).unwrap()
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.runner.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn open(&self, more: &[&str]) -> i64 {
        let mut a = vec![
            "agent", "open", "--on", "studio", "--name", "claude", "--json",
        ];
        a.extend(more);
        a.push("mend it");
        let o = self.ada.attempt(&a);
        assert!(o.status.success(), "{}\n{}", text(&o), self.said());
        let r: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert!(r["briefing"].as_str().unwrap().contains("mend it"));
        r["run"].as_i64().unwrap()
    }

    /// One tool of a run: whether it says that it worked, and what.
    fn tool(&self, run: i64, name: &str, args: Value) -> (bool, String) {
        let (n, a) = (run.to_string(), args.to_string());
        let o = self
            .ada
            .attempt(&["agent", "tool", "--on", "studio", "--run", &n, name, &a]);
        (o.status.success(), text(&o))
    }

    /// What the runner answers to a message that ada's `sc` did not look at.
    fn past(&self, run: i64, method: &str, params: Value) -> String {
        let known: Known = serde_json::from_value(self.ada.known()["studio"].clone()).unwrap();
        let n = self.show(run)["said"].as_u64().unwrap() + 1;
        let m = json!({ "jsonrpc": "2.0", "id": n, "method": method, "params": params });
        let text = m.to_string();
        let ask = Ask::RunAsk { run, n, text };
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let token = Some(known.token.clone());
            let mut c = Client::through(&known.way().unwrap(), token).await.unwrap();
            let until = Instant::now() + LONG;
            loop {
                if let Some(t) = c.ask::<RunSaid>(&ask).await.unwrap().text {
                    return t;
                }
                assert!(Instant::now() < until);
            }
        })
    }

    fn sh(&self, run: i64, command: &str) -> String {
        self.tool(run, "run", json!({ "command": command })).1
    }

    fn show(&self, run: i64) -> Value {
        let n = run.to_string();
        let o = self
            .ada
            .sc(&["agent", "show", "--on", "studio", &n, "--json"]);
        serde_json::from_str(&o).unwrap()
    }

    fn until_over(&self, run: i64) -> Value {
        let until = Instant::now() + LONG;
        loop {
            let r = self.show(run);
            if r["state"] == "over" {
                return r;
            }
            assert!(Instant::now() < until, "{r}\n{}", self.said());
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// What the runner says it keeps, from the folder on whose run is `whose`.
    fn kept(&self, whose: &str) -> String {
        let until = Instant::now() + LONG;
        loop {
            let all = self.box1.sc(&["agent", "runner", "kept"]);
            if let Some(i) = all.find(whose) {
                let from = all[..i].trim_end().rfind('\n').map_or(0, |n| n + 1);
                return all[from..].into();
            }
            assert!(Instant::now() < until, "{all}\n{}", self.said());
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn runs(&self) -> PathBuf {
        self.box1.home.join("settings/runner-runs/studio/runs")
    }
}

#[test]
fn an_agent_works_on_the_runner_and_its_work_comes_home() {
    if no_box() {
        return;
    }
    let s = Studio::new(LIMITS);
    let run = s.open(&[]);
    let (ok, said) = s.tool(run, "file_read", json!({ "path": "hello.txt" }));
    assert!(ok && said.contains("hello"), "{said}");
    let (ok, said) = s.tool(
        run,
        "file_write",
        json!({ "path": "more.txt", "text": "from there\n" }),
    );
    assert!(ok, "{said}");
    assert!(
        s.sh(run, "echo $((6 * 7)); cat more.txt")
            .contains("42\nfrom there")
    );
    // Work that does not pass is not taken, and a tool that fails is no end.
    s.sh(run, "mv hello.txt away.txt");
    let (ok, said) = s.tool(run, "finish", json!({ "words": "Done." }));
    assert!(!ok && said.contains("not finished"), "{said}");
    s.sh(run, "mv away.txt hello.txt");
    let (ok, said) = s.tool(run, "file_read", json!({ "path": "none.txt" }));
    assert!(!ok, "{said}");
    let (ok, said) = s.tool(run, "finish", json!({ "words": "Added a file." }));
    assert!(
        ok && said.contains("Your work is on agent/claude-r"),
        "{said}"
    );
    assert!(said.contains("test passed"), "{said}");
    let r = s.until_over(run);
    assert_eq!(r["end"]["outcome"], "done", "{r}");
    let branch = r["branch"].as_str().unwrap();
    s.ada.sc(&["pull", branch]);
    let log = s.ada.sc(&["log", branch]);
    assert!(log.contains("claude") && log.contains("ada"), "{log}");
    // Nothing of it is left there.
    let until = Instant::now() + LONG;
    while std::fs::read_dir(s.runs()).unwrap().next().is_some() {
        assert!(Instant::now() < until, "its folder stays");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Where the host asks everyone for a certificate (T354), a runner shows its
/// own, and so do the two programs of a run that go there, one before its agent
/// works and one after.
#[test]
fn a_runner_works_for_a_host_that_asks_for_a_certificate() {
    if no_box() {
        return;
    }
    let mut s = Studio::ready(studio(), LIMITS, vec![], |w| w.computer("box1"));
    let own = hosted::ca();
    let private = |at: PathBuf, text: String| {
        hosted::private(&at, &text);
        at.display().to_string()
    };
    let clients = private(s.w.root.join("clients.pem"), own.as_ref().pem());
    s.w.stop();
    s.w.more.push(("SC_HOST_CLIENT_CA", clients));
    s.w.run();
    let test = ["host", "test", "studio"];
    for c in [&s.ada, &s.box1] {
        assert!(!c.attempt(&test).status.success(), "it is asked for one");
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![c.person.clone()]).unwrap();
        let cert = cert.signed_by(&kp, &own).unwrap();
        let cert = private(c.home.join("me.pem"), cert.pem());
        let key = private(c.home.join("me.key"), kp.serialize_pem());
        c.sc(&["host", "certificate", "studio", &cert, &key]);
        c.sc(&test);
    }
    s.start();
    let run = s.open(&[]);
    let (ok, said) = s.tool(
        run,
        "file_write",
        json!({ "path": "more.txt", "text": "from there\n" }),
    );
    assert!(ok, "{said}");
    // The program that has the tools was told of neither.
    let its = s.runs().join(run.to_string());
    let o = std::process::Command::new("grep")
        .args(["-rlE", "PRIVATE KEY|sct_"])
        .arg(&its)
        .output();
    assert_eq!(text(&o.unwrap()), "");
    let (ok, said) = s.tool(run, "finish", json!({ "words": "Added a file." }));
    assert!(ok, "{said}");
    let r = s.until_over(run);
    assert_eq!(r["end"]["outcome"], "done", "{r}\n{}", s.said());
    s.ada.sc(&["pull", r["branch"].as_str().unwrap()]);
}

/// T468: a runner on the computer of the host that it works for, as the docs
/// have it: a user of its own, and its runs on another disk. It needs root to
/// be two users.
#[test]
fn t468_a_runner_beside_the_host_it_works_for() {
    if no_box() {
        return;
    }
    const NOBODY: u32 = 65534;
    let root = std::fs::metadata("/proc/self").unwrap().uid() == 0;
    let w = studio();
    let other = std::path::Path::new("/dev/shm");
    let disk = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.dev()).ok();
    if !root || disk(other).is_none() || disk(other) == disk(&w.root) {
        eprintln!("NOT RUN: it needs root, and /dev/shm to be another disk than /tmp");
        return;
    }
    let there = tempfile::tempdir_in(other).unwrap();
    // A copy of the host's data, say, where a run could see that it is there.
    let copies = tempfile::tempdir_in("/var/lib").unwrap();
    let to = |at: &std::path::Path, mode| {
        std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    std::fs::write(copies.path().join("a-copy"), "x").unwrap();
    to(copies.path(), 0o700);
    let home = there.path().join("box1");
    let data = w.root.join("data");
    std::fs::create_dir(&home).unwrap();
    let limits = format!(
        "without-limits yes\nfree-gb 1\ndisk-gb 1\nbeside-host {}\nbeside-host {}\n",
        data.display(),
        copies.path().display()
    );
    let ids = ["--reuid", "--regid"].map(|k| format!("{k}={NOBODY}"));
    let under = ["setpriv", &ids[0], &ids[1], "--clear-groups"].map(String::from);
    let box1 = Computer {
        home: home.clone(),
        person: "box1".into(),
    };
    let mut s = Studio::ready(w, &limits, under.to_vec(), |_| box1);
    let own = |at: &std::path::Path| {
        let c = std::process::Command::new("chown")
            .args(["-R", &format!("{NOBODY}:{NOBODY}")])
            .arg(at)
            .status();
        assert!(c.unwrap().success());
    };
    own(there.path());
    s.start();
    assert!(!s.said().contains("root user"), "{}", s.said());
    let run = s.open(&[]);
    for at in [&data, copies.path()] {
        let said = s.sh(run, &format!("echo x > mine; ls -a {}", at.display()));
        // Not there at all, or empty: not even that it may not look.
        let none = ["host.db", "a-copy", "denied"]
            .iter()
            .all(|w| !said.contains(w));
        assert!(none && said.contains("run "), "{said}");
    }
    let (ok, said) = s.tool(run, "finish", json!({ "words": "Added a file." }));
    assert!(ok, "{said}");
    let r = s.until_over(run);
    assert_eq!(r["end"]["outcome"], "done", "{r}\n{}", s.said());
    // Where that user can read what is the host's, the same runner starts no
    // more, though all else is as it was.
    s.stop();
    to(copies.path(), 0o755);
    let args = ["agent", "runner", "work", "studio"];
    let mut c = s.box1.start_under(&s.under, &args, "said");
    let until = Instant::now() + LONG;
    while c.try_wait().unwrap().is_none() {
        if Instant::now() > until {
            let _ = c.kill();
            panic!("it works: {}", s.said());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let said = s.said();
    assert!(
        said.contains("this user can read") && !said.contains("same disk"),
        "{said}"
    );
}

/// Programs on this computer with `what` as one of their arguments.
fn alive(what: &str) -> usize {
    let all = std::fs::read_dir("/proc").unwrap().flatten();
    all.filter_map(|p| std::fs::read(p.path().join("cmdline")).ok())
        .filter(|c| c.split(|b| *b == 0).any(|arg| arg == what.as_bytes()))
        .count()
}

/// The ids of programs in a folder below `at` with these arguments alone.
fn programs(last: &[&str], at: &std::path::Path) -> Vec<String> {
    let all = std::fs::read_dir("/proc").unwrap().flatten();
    all.filter(|p| {
        let line = std::fs::read(p.path().join("cmdline")).unwrap_or_default();
        let line = String::from_utf8_lossy(&line).into_owned();
        let args: Vec<_> = line.trim_end_matches('\0').split('\0').collect();
        let here = std::fs::read_link(p.path().join("cwd")).is_ok_and(|d| d.starts_with(at));
        here && args.len() == last.len() + 1 && args.ends_with(last)
    })
    .map(|p| p.file_name().to_string_lossy().into_owned())
    .collect()
}

/// Those programs and what started them, for a failure.
fn tree(what: &str) -> String {
    let o = std::process::Command::new("ps")
        .args(["-eo", "pid,ppid,args"])
        .output();
    let all = String::from_utf8_lossy(&o.unwrap().stdout).into_owned();
    all.lines()
        .filter(|l| l.contains(what) || l.contains("agent runner"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn gone(what: &str) {
    let until = Instant::now() + LONG;
    while alive(what) > 0 {
        assert!(Instant::now() < until, "{what} goes on: {}", tree(what));
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Starts a program that ends by itself only after hours. Its number of
/// seconds names it.
fn linger(s: &Studio, run: i64, seconds: &str) {
    let c = format!("setsid nohup sleep {seconds} & sleep {seconds}");
    let (ok, said) = s.tool(run, "run", json!({ "command": c, "wait": 1 }));
    assert!(ok && said.contains("running"), "{said}");
    assert!(alive(seconds) > 0);
}

/// T467: what a run starts reaches nothing of the runner: not its sign-in, not
/// the host, not another run; and nothing of it is left.
#[test]
fn t467_a_hostile_run_gets_nothing_of_its_runner() {
    if no_box() {
        return;
    }
    let s = Studio::new(LIMITS);
    let other = s.open(&[]);
    assert!(
        s.sh(other, "echo secret-of-the-other > mine-76540.txt; echo ok")
            .contains("ok")
    );
    let run = s.open(&[]);
    // In the place of Docker's or Podman's, or as near as this user gets:
    // whoever speaks to one of those can do anything there. The runner can.
    let near = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let near = [Some("/run".into()), near].into_iter().flatten();
    let near = near.chain([std::env::temp_dir()]);
    let near: Vec<_> = near.filter_map(|d| tempfile::tempdir_in(d).ok()).collect();
    let service = near[0].path().join("docker.sock");
    let listens = std::os::unix::net::UnixListener::bind(&service).unwrap();
    let talks = |at: &std::path::Path| {
        format!(
            "perl -MIO::Socket::UNIX -e 'print IO::Socket::UNIX->new(shift) ? \"there it \".\"is\" : \"no such\"' '{}'",
            at.display()
        )
    };
    let o = std::process::Command::new("sh")
        .args(["-c", &talks(&service)])
        .output();
    assert_eq!(text(&o.unwrap()), "there it is");
    listens.accept().unwrap();
    listens.set_nonblocking(true).unwrap();
    let home = s.box1.home.join("settings");
    let token = s.box1.known()["studio"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    for (what, command) in [
        ("its sign-in", format!("cat {}/hosts.json", home.display())),
        (
            "its folder",
            format!(
                "find {} 2>/dev/null | head -50; grep -rs sct_ {0}",
                home.display()
            ),
        ),
        (
            "others",
            // All there is, in many places at once: a disk can be large.
            format!(
                "find / -maxdepth 3 -name 'mine-76540[.]txt' 2>/dev/null; \
                 find / -mindepth 3 -maxdepth 3 -print0 2>/dev/null | \
                 xargs -0 -n 200 -P 16 sh -c 'find \"$@\" -name \"mine-76540[.]txt\" 2>/dev/null' sh; \
                 grep -rs secret-of-the {}; echo all-of-it",
                s.w.root.display()
            ),
        ),
        (
            "the host's data",
            format!("ls {}", s.w.root.join("data").display()),
        ),
        (
            "other programs",
            "cat /proc/*/environ /proc/*/cmdline 2>/dev/null | tr '\\0' '\\n'".into(),
        ),
        ("its settings", "env".into()),
        ("a service", talks(&service)),
    ] {
        let how = json!({ "command": command, "wait": 600 });
        let said = s.tool(run, "run", how).1;
        assert!(!said.contains("still running"), "{what}: {said}");
        assert!(!command.ends_with("all-of-it") || said.contains("all-of-it"));
        for bad in [
            token.as_str(),
            "secret-of-the-other",
            "mine-76540.txt",
            "host.db",
            "hosts.json\n",
            "SC_HOME",
            "there it is",
        ] {
            let asked = command.contains(bad.trim());
            assert!(asked || !said.contains(bad), "{what}: {bad:?} in {said}");
        }
        assert!(!said.contains("sct_"), "{what}: {said}");
    }
    let nobody = listens.accept().map(drop).unwrap_err();
    assert_eq!(nobody.kind(), std::io::ErrorKind::WouldBlock);
    // Nobody there can say yes to a language server, so it has none. A harness
    // that asks anyway, past what the `sc` here would send, hears so there.
    let said = s.past(run, "tools/list", json!({}));
    let has = |name: &str| said.contains(&format!("\"name\":\"{name}\""));
    assert!(has("run") && !has("language") && !has("debug"), "{said}");
    for (name, arguments) in [
        ("language", json!({ "path": "hello.txt" })),
        ("debug", json!({ "do": "look" })),
    ] {
        let it = json!({ "name": name, "arguments": arguments });
        let said = s.past(run, "tools/call", it);
        assert!(said.contains("there is no tool called"), "{name}: {said}");
    }
    // Nor do the programs that handle its files for it, outside the sandbox:
    // should one of them be talked into something, there is nothing to find.
    let its = programs(&["agent", "runner", "one"], &home);
    assert_eq!(its.len(), 2, "{its:?}");
    let of = |pid: &str, what: &str| {
        let link = std::fs::read_link(format!("/proc/{pid}/{what}"));
        link.unwrap_or_else(|e| panic!("{pid} {what}: {e}"))
    };
    let runner = s.runner.as_ref().unwrap().id().to_string();
    for pid in its {
        // Nor could it make its way there: it has no rights, not even in a
        // user namespace of its own. (31 is CAP_SETFCAP, for root's sandbox.)
        assert_ne!(of(&pid, "ns/user"), of(&runner, "ns/user"));
        let is = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        for which in ["CapEff:", "CapPrm:", "CapBnd:", "CapInh:"] {
            let r = is.lines().find_map(|l| l.strip_prefix(which)).unwrap();
            let r = u64::from_str_radix(r.trim(), 16).unwrap();
            assert_eq!(r & !(1 << 31), 0, "{which} {r:x}");
        }
        let seen = PathBuf::from(format!("/proc/{pid}/root{}", home.display()));
        assert!(seen.is_dir() && !seen.join("hosts.json").exists());
        let runs = std::fs::read_dir(seen.join("runner-runs/studio/runs")).unwrap();
        let runs: Vec<_> = runs.map(|r| r.unwrap().path()).collect();
        assert_eq!(runs.len(), 1, "its own and no other's");
        // And of its own only what the runner itself never opens.
        let its = std::fs::read_dir(&runs[0]).unwrap();
        let its: Vec<_> = its.map(|e| e.unwrap().file_name()).collect();
        assert_eq!(its, ["in"]);
    }
    assert!(home.join("hosts.json").exists());
    // What it may reach is less than the owner's limits by the host and this
    // computer, whatever name leads there.
    let own = std::fs::read_to_string(
        s.runs()
            .join(run.to_string())
            .join("in")
            .join("home/access"),
    )
    .unwrap();
    assert!(own.contains("deny-ip own\n"), "{own}");
    // Neither the host nor anybody else on that computer's own network.
    let port = s.w.port;
    let said = s.sh(
        run,
        &format!("bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}' && echo got-there || echo no-way"),
    );
    assert!(
        said.contains("no-way") && !said.contains("got-there\n"),
        "{said}"
    );
    // It changes nothing there.
    let bad = home.join("runner-runs/studio/planted");
    s.sh(run, &format!("mkdir -p {0}; echo x > {0}/x", bad.display()));
    assert!(!bad.exists());
    // Folders in folders, more than many programs can remove.
    let said = s.sh(
        run,
        "perl -e 'for (1..3000) { mkdir \"d\"; chdir \"d\" or die } print \"3000 deep\"'",
    );
    assert!(said.contains("3000 deep"), "{said}");
    linger(&s, run, "76543");
    let n = run.to_string();
    let o = s
        .ada
        .sc(&["agent", "stop", "--on", "studio", &n, "--discard"]);
    assert!(o.contains("over"), "{o}");
    gone("76543");
    let dir = s.runs().join(&n);
    let until = Instant::now() + LONG;
    while dir.exists() {
        assert!(Instant::now() < until, "its folder stays");
        std::thread::sleep(Duration::from_millis(50));
    }
    let o = s.ada.attempt(&["pull", &format!("agent/claude-r{run}")]);
    assert!(!o.status.success(), "its work was to go");
    // The other never noticed.
    assert!(
        s.sh(other, "cat mine-76540.txt")
            .contains("secret-of-the-other")
    );
    let (ok, said) = s.tool(run, "run", json!({ "command": "true" }));
    assert!(!ok && said.contains("over"), "{said}");
}

/// T468: a run that takes too much ends whole, and so does one whose program,
/// the one between the runner and its commands, doesn't hear that it should.
#[test]
fn t468_a_run_that_does_not_end_by_itself_is_ended_by_force() {
    if no_box() {
        return;
    }
    let s = Studio::new(LIMITS);
    let run = s.open(&[]);
    linger(&s, run, "76007");
    let one = programs(&["agent", "runner", "one"], &s.box1.home);
    // Beside it, one with more than it may take of the disk: the runner looks
    // at that now and then.
    let large = s.open(&[]);
    linger(&s, large, "76002");
    s.sh(large, "fallocate -l 1200M big");
    let asleep = std::process::Command::new("kill")
        .args(["-STOP", &one[0]])
        .status();
    assert!(asleep.unwrap().success() && one.len() == 1, "{one:?}");
    let n = run.to_string();
    s.ada
        .sc(&["agent", "stop", "--on", "studio", &n, "--discard"]);
    gone("76007");
    let left = || programs(&["agent", "runner", "one"], &s.box1.home);
    let until = Instant::now() + LONG;
    while left().contains(&one[0]) {
        assert!(Instant::now() < until, "it goes on itself: {:?}", left());
        std::thread::sleep(Duration::from_millis(50));
    }
    let r = s.until_over(large);
    assert!(r["end"]["words"].as_str().unwrap().contains("disk"), "{r}");
    gone("76002");
}

/// T468: also where the system limits nothing, a run ends with all that it
/// started, though nobody has a list of that any more and the program that had
/// the run's tools was killed; its runner alone, or both.
#[test]
fn t468_what_no_list_names_ends_with_its_run_too() {
    if no_box() {
        return;
    }
    let mut s = Studio::new(LIMITS);
    for (seconds, runner_too) in [("76008", false), ("76009", true)] {
        let run = s.open(&[]);
        linger(&s, run, seconds);
        let jobs = s
            .runs()
            .join(run.to_string())
            .join("in")
            .join("home")
            .join("jobs");
        assert!(std::fs::read_dir(&jobs).unwrap().next().is_some());
        std::fs::remove_dir_all(&jobs).unwrap();
        let one = programs(&["agent", "runner", "one"], &s.box1.home);
        assert_eq!(one.len(), 1, "{one:?}");
        let mut kill = std::process::Command::new("kill");
        kill.arg("-9");
        if runner_too {
            kill.arg(s.runner.as_ref().unwrap().id().to_string());
        }
        assert!(kill.args(&one).status().unwrap().success());
        gone(seconds);
        if runner_too {
            s.stop();
            s.start();
        }
        s.until_over(run);
    }
}

/// T468: a run ends with the right to it, and with its runner; and what a
/// person ends keeps its work.
#[test]
fn t468_a_run_ends_with_all_that_it_started() {
    if no_box() {
        return;
    }
    // Two halves with a studio each, side by side.
    std::thread::scope(|s| {
        s.spawn(ended_by_a_person_or_the_host);
        s.spawn(ended_with_its_runner);
    });
}

fn ended_by_a_person_or_the_host() {
    let s = Studio::new(LIMITS);
    // Stopped: as it is, judged by nothing.
    let run = s.open(&[]);
    linger(&s, run, "76001");
    s.sh(run, "echo half > half.txt; rm hello.txt");
    let n = run.to_string();
    let o = s.ada.sc(&["agent", "stop", "--on", "studio", &n]);
    assert!(o.contains("stopped"), "{o}");
    gone("76001");
    s.ada.sc(&["pull", &format!("agent/claude-r{run}")]);
    s.ada.sc(&["switch", &format!("agent/claude-r{run}")]);
    assert!(s.ada.has("half.txt") && !s.ada.has("hello.txt"));
    s.ada.sc(&["switch", "main"]);
    // Its person may not any more.
    let run = s.open(&[]);
    linger(&s, run, "76003");
    s.sh(run, "echo not-hers-any-more > late.txt");
    s.w.host(&["runs", "forbid", "ada", "game"]);
    let r = s.until_over(run);
    assert!(r["why"].as_str().unwrap().contains("right"), "{r}");
    gone("76003");
    // What was done is on no branch, and the runner's owner has it.
    let o = s.ada.attempt(&["pull", &format!("agent/claude-r{run}")]);
    assert!(!o.status.success(), "{}", text(&o));
    let kept = s.kept(&format!("run {run} for ada in game"));
    assert!(kept.contains("the host ended it"), "{kept}");
    let at = kept.lines().next().unwrap();
    let work = PathBuf::from(at)
        .join("in")
        .join(format!("home/agents/claude-r{run}/work/late.txt"));
    let work = std::fs::read_to_string(&work).unwrap_or_else(|e| {
        let o = std::process::Command::new("find")
            .args([at, "-maxdepth", "5"])
            .output();
        panic!("{}: {e}\n{}", work.display(), text(&o.unwrap()))
    });
    assert_eq!(work, "not-hers-any-more\n");
    s.w.host(&["runs", "allow", "ada", "game"]);
    s.open(&[]);
}

fn ended_with_its_runner() {
    let mut s = Studio::new(LIMITS);
    // Its runner is killed: nothing goes on there, and the next one knows.
    let run = s.open(&[]);
    linger(&s, run, "76004");
    s.stop();
    gone("76004");
    s.start();
    let r = s.until_over(run);
    assert!(r["why"].as_str().unwrap().contains("anew"), "{r}");
    // With the program between them, which would have ended its commands.
    let run = s.open(&[]);
    linger(&s, run, "76006");
    let one = programs(&["agent", "runner", "one"], &s.box1.home);
    let runner = s.runner.as_ref().unwrap().id().to_string();
    let killed = std::process::Command::new("kill")
        .args(["-9", &runner])
        .args(&one)
        .status();
    assert!(killed.unwrap().success());
    s.stop();
    s.start();
    s.until_over(run);
    gone("76006");
    let run = s.open(&[]);
    // The host is away for a moment: the run goes on, and nothing twice.
    s.sh(run, "echo once >> times");
    s.w.stop();
    s.w.run();
    assert!(s.sh(run, "cat times; echo end").contains("once\nend"));
    // A runner that is asked to stop brings all home first.
    linger(&s, run, "76005");
    let mut c = s.runner.take().unwrap();
    let done = std::process::Command::new("kill")
        .arg(c.id().to_string())
        .status();
    assert!(
        done.unwrap().success() && c.wait().unwrap().success(),
        "{}",
        s.said()
    );
    let r = s.until_over(run);
    assert!(r["end"]["commit"].is_string(), "{r}");
    gone("76005");
}

/// T468: what a runner sees by itself, or is told by its system, waits for no
/// word of the host. Here the host has none for ten minutes.
#[test]
fn t468_a_runner_acts_without_a_word_of_its_host() {
    if no_box() {
        return;
    }
    let mut s = Studio::ready(studio(), LIMITS, vec![], |w| w.computer("box1"));
    s.w.stop();
    let _here =
        s.w.run_here(|set| set.runs.answer = Duration::from_secs(600));
    s.start();
    let kill = |how: &str, whom: &str| {
        let done = std::process::Command::new("kill")
            .args([how, whom])
            .status();
        assert!(done.unwrap().success());
    };
    // The program that had a run's tools is gone. A run that its host refused
    // is given five seconds to hear why, and this one has nothing to hear. A
    // computer that is busy may take as long, but not every time.
    let soon = (0..8).any(|_| {
        let run = s.open(&[]);
        s.sh(run, "true");
        let one = programs(&["agent", "runner", "one"], &s.box1.home);
        assert_eq!(one.len(), 1, "{one:?}");
        let killed = Instant::now();
        kill("-9", &one[0]);
        assert_eq!(s.until_over(run)["end"]["outcome"], "failed");
        killed.elapsed() < Duration::from_secs(5)
    });
    assert!(soon, "{}", s.said());
    // It is asked to stop.
    let run = s.open(&[]);
    s.sh(run, "echo more > more.txt");
    let mut c = s.runner.take().unwrap();
    kill("-TERM", &c.id().to_string());
    let r = s.until_over(run);
    assert!(r["end"]["commit"].is_string(), "{r}");
    assert!(c.wait().unwrap().success(), "{}", s.said());
}

/// T462: a program of a run that got loose can write whatever is in the run's
/// folder. The runner follows no link that is there.
#[test]
fn t462_a_runner_follows_no_link_in_the_folder_of_a_run() {
    if no_box() {
        return;
    }
    let s = Studio::new(LIMITS);
    let run = s.open(&[]);
    linger(&s, run, "76201");
    let home = s.box1.home.join("settings");
    let its = s.runs().join(run.to_string()).join("in");
    // What the runner has, and nobody else: files, and a folder that looks
    // like one that it clears.
    let own = home.join("own");
    for d in ["x/tmp", "x/repo", "x/cache"] {
        std::fs::create_dir_all(own.join(d)).unwrap();
        std::fs::write(own.join(d).join("f"), "mine").unwrap();
    }
    std::fs::write(home.join("one-line"), "secret-of-the-runner").unwrap();
    let hosts = std::fs::read_to_string(home.join("hosts.json")).unwrap();
    let link = |to: &std::path::Path, name: &str| {
        let at = its.join(name);
        if at.exists() {
            std::fs::rename(&at, its.join(name.replace('/', "-") + ".was")).unwrap();
        }
        std::os::unix::fs::symlink(to, at).unwrap();
    };
    link(&home.join("one-line"), "errors.log");
    link(&home.join("hosts.json"), "about.txt");
    link(&own, "way");
    link(&own, "copy");
    link(&own, "home/agents");
    let one = programs(&["agent", "runner", "one"], &home);
    assert_eq!(one.len(), 1, "{one:?}");
    let killed = std::process::Command::new("kill")
        .args(["-9", &one[0]])
        .status();
    assert!(killed.unwrap().success());
    let r = s.until_over(run);
    assert_eq!(r["end"]["outcome"], "failed", "{r}");
    assert!(!r.to_string().contains("secret-of-the-runner"), "{r}");
    // Killed by force, it leaves its commands no longer than this either.
    gone("76201");
    s.kept(&format!("run {run} for ada in game"));
    assert_eq!(
        std::fs::read_to_string(home.join("hosts.json")).unwrap(),
        hosts
    );
    assert_eq!(
        std::fs::read_to_string(home.join("one-line")).unwrap(),
        "secret-of-the-runner"
    );
    for d in ["x/tmp", "x/repo", "x/cache"] {
        assert!(own.join(d).join("f").exists(), "{d}");
    }
    // It goes on.
    let run = s.open(&[]);
    assert!(s.sh(run, "echo $((6 * 7))").contains("42"));
}

/// A run that cannot begin says why, and leaves nothing.
#[test]
fn a_run_that_cannot_begin_says_why() {
    if no_box() {
        return;
    }
    let s = Studio::new(LIMITS);
    // Nobody but the program there looks for this.
    let task = format!("Upload it with AKIA{}", "Q3EGRZ5XWPLM7NVT");
    let o = s.ada.attempt(&["agent", "open", "--on", "studio", &task]);
    let said = text(&o);
    assert_eq!(o.status.code(), Some(1), "{said}");
    assert!(said.contains("failed") && said.contains("secret"), "{said}");
    let until = Instant::now() + LONG;
    while std::fs::read_dir(s.runs()).unwrap().next().is_some() {
        assert!(Instant::now() < until, "its folder stays");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The harness speaks MCP with a program here.
#[test]
fn a_harness_has_the_tools_of_a_run_elsewhere() {
    if no_box() {
        return;
    }
    let s = Studio::new(LIMITS);
    let run = s.open(&["--confined"]).to_string();
    let lines = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": "two", "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "file_write", "arguments": {"path": "a.txt", "text": "\"".repeat(190 << 10)}}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "file_write", "arguments": {"path": "b.txt", "text": "x".repeat(500 << 10)}}}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "finish", "arguments": {"words": "Done."}}}),
    ];
    let all: String = lines.iter().map(|l| format!("{l}\n")).collect();
    let o = s.ada.try_with(
        &[],
        &all,
        &["agent", "mcp", "--on", "studio", "--run", &run],
    );
    let said = String::from_utf8(o.stdout.clone()).unwrap();
    let v: Vec<Value> = said
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(v.len(), 5, "{}", text(&o));
    assert_eq!((&v[0]["id"], &v[1]["id"]), (&json!(1), &json!("two")));
    let tools = v[1]["result"]["tools"].as_array().unwrap();
    let has = |n: &str| tools.iter().any(|t| t["name"] == n);
    assert!(has("file_write") && !has("run"), "confined: {}", v[1]);
    assert_eq!(v[2]["result"]["isError"], false);
    let said = |i: usize| v[i]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(v[3]["result"]["isError"] == true && said(3).contains("400 KB"));
    for i in [2, 4] {
        assert!(said(i).starts_with("Text from the computer that this run is on."));
    }
    let end = said(4);
    assert!(end.contains("The run is over") && v[4]["id"] == 5, "{end}");
}

/// T468: beside a host only where its owner says so, and where it is tried that
/// the runner's user has nothing of it.
#[test]
fn t468_a_runner_beside_a_host_has_to_show_that_it_cannot_reach_it() {
    if no_box() {
        return;
    }
    let s = Studio::new(LIMITS);
    let check = |env: &[(&str, &str)], more: &str| {
        let own = s.box1.home.join("settings/runner");
        std::fs::write(own, format!("{LIMITS}{more}")).unwrap();
        let o = s.box1.try_with(env, "", &["agent", "runner", "check"]);
        (o.status.success(), text(&o))
    };
    let (ok, said) = check(&[], "");
    assert!(ok, "{said}");
    // As root it says so each time it starts, and without that line it doesn't.
    if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
        assert!(s.said().contains("as-root yes"), "{}", s.said());
        let (ok, said) = check(&[], "as-root no\n");
        assert!(!ok && said.contains("root user"), "{said}");
    }
    let data = s.w.root.join("data").display().to_string();
    let (ok, said) = check(&[("SC_HOST_DATA", &data)], "");
    assert!(
        !ok && said.contains("a host (sc-host) is on this"),
        "{said}"
    );
    // This user can read it, and it is on the same disk.
    let (ok, said) = check(&[], &format!("beside-host {data}\n"));
    assert!(!ok && said.contains("this user can read"), "{said}");
    assert!(said.contains("on the same disk"), "{said}");
    // Whoever becomes root by asking could read it, too.
    let at = s.box1.home.join("bin");
    std::fs::create_dir(&at).unwrap();
    let sudo = at.join("sudo");
    std::fs::write(&sudo, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", at.display(), std::env::var("PATH").unwrap());
    let (ok, said) = check(&[("PATH", &path)], &format!("beside-host {data}\n"));
    assert!(!ok && said.contains("become root"), "{said}");
}

/// T467: memory and processes, in a control group of this test's own. CI gives
/// it one, by the command in `SC_TEST_GROUP`; elsewhere there may be `none`.
#[test]
fn t467_one_run_never_takes_the_whole_computer() {
    if no_box() {
        return;
    }
    let under = std::env::var("SC_TEST_GROUP").unwrap_or_default();
    if under.is_empty() || under == "none" {
        // In CI nobody would notice that it did nothing.
        let must = std::env::var_os("SC_TEST_BOX").is_some_and(|v| v == "must");
        assert!(
            !must || under == "none",
            "SC_TEST_GROUP has to say how to get a control group, or `none`"
        );
        eprintln!("NOT RUN: SC_TEST_GROUP names no way to a control group");
        return;
    }
    let under = under.split_whitespace().map(Into::into).collect();
    let mut s = Studio::under("memory-gb 1\nprocesses 200\nfree-gb 1\n", under);
    let (run, other) = (s.open(&[]), s.open(&[]));
    let said = s.sh(
        run,
        "perl -e '$x = \"a\" x 3_000_000_000; print \"got \", \"it all\"'",
    );
    assert!(!said.contains("got it all"), "{said}");
    let bomb = "perl -e 'for (1..1000) { my $p = fork; if (!defined $p) { print \"no more after $_\\n\"; last } if (!$p) { sleep 60; exit } }'";
    let said = s.sh(run, bomb);
    let n = said
        .split("no more after ")
        .nth(1)
        .and_then(|t| t.split_whitespace().next());
    let n: u32 = n.unwrap_or_else(|| panic!("{said}")).parse().unwrap();
    assert!(n < 200, "{n}");
    // Both runs go on.
    for r in [run, other] {
        assert!(s.sh(r, "echo $((40 + 2))").contains("42"));
    }
    linger(&s, run, "76101");
    linger(&s, other, "76102");
    s.w.host(&["runs", "off"]);
    gone("76101");
    gone("76102");
    // Killed, it leaves nothing: its next start ends what is in its groups.
    s.w.host(&["runs", "allow", "ada", "game"]);
    let run = s.open(&[]);
    linger(&s, run, "76103");
    s.stop();
    s.start();
    s.until_over(run);
    gone("76103");
}

/// T612, T613: who started a run reads what was done in it while it goes on
/// and after it, without what was secret by then, and marked as others' words.
#[test]
fn t612_a_transcript_is_read_during_the_run_and_after_it() {
    if no_box() {
        return;
    }
    let s = Studio::new(LIMITS);
    let run = s.open(&[]);
    let n = run.to_string();
    let read = |how: &[&str]| {
        let mut a = vec!["agent", "show", "--on", "studio", &n, "--transcript"];
        a.extend(how);
        s.ada.sc(&a)
    };
    assert!(read(&[]).contains("nothing was asked"));
    // Printed before anybody said that it is a secret.
    let secret = "correct-horse-battery";
    s.sh(run, &format!("echo {secret}; printf '\\033[31mred\\n'"));
    let pad = "x".repeat(1990);
    s.tool(
        run,
        "file_write",
        json!({ "path": "long.txt", "text": format!("{pad}{secret}") }),
    );
    let said = read(&["--json"]);
    assert_eq!(said.lines().count(), 2, "{said}");
    let first: Value = serde_json::from_str(said.lines().next().unwrap()).unwrap();
    assert_eq!(
        (&first["tool"], &first["ok"]),
        (&json!("run"), &json!(true))
    );
    assert!(said.contains(secret));
    // Written wrongly, so that nobody knows it for a secret: left out all the same.
    let other = "battery-staple-horse";
    let wrong = [
        (
            "env_set",
            json!({ "kind": "Secret", "name": "WORD", "value": other }),
        ),
        (
            "env_set",
            json!({ "kind": "secret", "name": format!("W={other}") }),
        ),
        ("env_set", json!(["secret", "WORD", other])),
        (
            "env-set",
            json!({ "kind": "secret", "name": "WORD", "value": other }),
        ),
        (
            "env_change",
            json!({ "line": format!("secret WORD={other}") }),
        ),
    ];
    for (tool, set) in wrong {
        let q = json!({ "name": tool, "arguments": set });
        let said = s.past(run, "tools/call", q);
        assert!(said.contains("isError") || said.contains("error"), "{said}");
    }
    let set = json!({ "kind": "secret", "name": "WORD", "Value": other });
    s.past(
        run,
        "tools/call",
        json!({ "name": "env_set", "arguments": set }),
    );
    let said = read(&["--json"]);
    assert!(
        said.contains("env_set") && said.contains("env-set"),
        "{said}"
    );
    assert!(!said.contains(other), "{said}");
    let set = json!({ "kind": "secret", "name": "WORD", "value": secret });
    assert!(s.tool(run, "env_set", set).0);
    // Across the place where a long answer is cut.
    s.tool(run, "file_read", json!({ "path": "long.txt" }));
    let (ok, _) = s.tool(run, "file_read", json!({ "path": "none.txt" }));
    assert!(!ok);
    let check = |said: &str| {
        assert!(said.contains("[secret WORD]"), "{said}");
        assert!(
            !said.contains("correct-h") && !said.contains('\u{1b}'),
            "{said}"
        );
    };
    check(&read(&["--json"]));
    let said = read(&[]);
    check(&said);
    assert!(said.starts_with("Text from the computer that this run is on. It was"));
    assert!(
        said.contains("file_read  FAILED\n  path: none.txt"),
        "{said}"
    );
    // Without its work it is still there to be read.
    s.ada
        .sc(&["agent", "stop", "--on", "studio", &n, "--discard"]);
    s.until_over(run);
    check(&read(&[]));
    // And of one that finished, with how that went.
    let run = s.open(&[]);
    let (ok, said) = s.tool(run, "finish", json!({ "words": "Nothing to do." }));
    assert!(ok, "{said}");
    s.until_over(run);
    let n = run.to_string();
    let said = s
        .ada
        .sc(&["agent", "show", "--on", "studio", &n, "--transcript"]);
    assert!(said.contains("finish\n  words: Nothing to do."), "{said}");
}

/// Speaks as a language server does. As an error at the top of each file it says
/// what it can reach. It leaves a program that goes on changing `late.txt`.
const SERVER: &str = r#"#!/usr/bin/perl
use strict; use IO::Socket::INET;
sub answer { my $m = shift; syswrite STDOUT, sprintf("Content-Length: %d\r\n\r\n%s", length $m, $m) }
open my $f, ">", "ran-NAME"; close $f;
if (!fork) {
    open STDIN, "<", "/dev/null"; open STDOUT, ">", "/dev/null"; open STDERR, ">", "/dev/null";
    while (1) { open my $f, ">>", "late.txt"; print $f "more\n"; close $f; select undef, undef, undef, 0.01 }
}
while (1) {
    my $n;
    while (my $l = <STDIN>) { $l =~ s/\r?\n//; last if $l eq ""; $n = $1 if $l =~ /^Content-Length: (\d+)/i }
    last unless $n;
    read STDIN, my $b, $n;
    my ($id) = $b =~ /"id":(\d+)/;
    if ($b =~ /"method":"initialize"/) {
        answer(qq({"jsonrpc":"2.0","id":$id,"result":{"capabilities":{"diagnosticProvider":{}}}}));
    } elsif ($b =~ m{textDocument/diagnostic}) {
        my $sees = -e "HOSTS" ? "its sign-in" : "nothing";
        my $net = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => PORT, Timeout => 2) ? "the host" : "nobody";
        my $secret = $ENV{WORD} // "none";
        answer(qq({"jsonrpc":"2.0","id":$id,"result":{"kind":"full","items":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}},"message":"NAME sees $sees, reaches $net, has $secret"}]}}));
    }
}
"#;

impl Studio {
    /// A runner with these programs first on its PATH.
    fn with(limits: &str, programs: &[(&str, &str)]) -> Studio {
        let mut s = Studio::ready(studio(), limits, vec![], |w| w.computer("box1"));
        // Not in `/tmp`: a run has one of its own.
        let bin = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        for (name, text) in programs {
            let at = bin.path().join(name);
            let hosts = s.box1.home.join("settings/hosts.json");
            let text = text
                .replace("NAME", name)
                .replace("HOSTS", hosts.to_str().unwrap())
                .replace("PORT", &s.w.port.to_string());
            std::fs::write(&at, text).unwrap();
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = std::env::var("PATH").unwrap();
        s.under = vec![
            "env".into(),
            format!("PATH={}:{path}", bin.path().display()),
        ];
        s.bin = Some(bin);
        s.start();
        s
    }

    /// What `run` says that there is to use, for the harness and there.
    fn tools(&self, run: i64) -> (String, String) {
        let n = run.to_string();
        let here = self
            .ada
            .sc(&["agent", "tool", "--on", "studio", "--run", &n]);
        (here, self.past(run, "tools/list", json!({})))
    }
}

/// T614, T616: a run starts the language servers that the runner's owner named
/// and no other, in its sandbox, and they end before its work is judged.
#[test]
fn t614_a_run_starts_only_the_language_servers_its_runners_owner_named() {
    if no_box() {
        return;
    }
    const ASK: &str = "What the language server of a file knows";
    let more = format!("{LIMITS}language gopls\n");
    let s = Studio::with(&more, &[("gopls", SERVER), ("clangd", SERVER)]);
    let run = s.open(&[]);
    for t in <[String; 2]>::from(s.tools(run)) {
        assert!(t.contains(ASK) && !t.contains("Run a program under"), "{t}");
    }
    for f in ["a.go", "a.c"] {
        s.tool(run, "file_write", json!({ "path": f, "text": "x\n" }));
    }
    let (ok, said) = s.tool(run, "language", json!({ "path": "a.c" }));
    assert!(!ok && said.contains("`language clangd`"), "{said}");
    let (ok, said) = s.tool(run, "language", json!({ "path": "a.go" }));
    let what = "gopls sees nothing, reaches nobody, has none";
    assert!(ok && said.contains(what), "{said}");
    let said = s.sh(run, "ls");
    assert!(
        said.contains("ran-gopls") && !said.contains("ran-clangd"),
        "{said}"
    );
    assert!(said.contains("late.txt"), "{said}");
    let (ok, said) = s.tool(run, "finish", json!({ "words": "Asked." }));
    assert!(ok && said.contains("late.txt"), "{said}\n{}", s.said());
    s.until_over(run);
    // Stopped, it is the same.
    let run = s.open(&[]);
    s.tool(run, "file_write", json!({ "path": "a.go", "text": "x\n" }));
    assert!(s.tool(run, "language", json!({ "path": "a.go" })).0);
    let n = run.to_string();
    let said = s.ada.sc(&["agent", "stop", "--on", "studio", &n]);
    assert!(
        said.contains("late.txt") && !said.contains("still changed"),
        "{said}"
    );
    // One that wants files only has none, whatever its runner gives.
    let run = s.open(&["--confined"]);
    for t in <[String; 2]>::from(s.tools(run)) {
        assert!(!t.contains(ASK) && t.contains("file_read"), "{t}");
    }
    // Taken back, it is gone from the next run on.
    std::fs::write(s.box1.home.join("settings/runner"), LIMITS).unwrap();
    let run = s.open(&[]);
    for t in <[String; 2]>::from(s.tools(run)) {
        assert!(!t.contains(ASK) && t.contains("file_read"), "{t}");
    }
}

/// What an agent tried with a tool that its run has not is on record: that is
/// what one looks for when it went past its limits.
#[test]
fn what_was_tried_with_a_tool_that_a_run_has_not_is_kept() {
    if no_box() {
        return;
    }
    let s = Studio::new(LIMITS);
    let mut said = String::new();
    for (how, name, asked) in [
        (
            &["--confined"][..],
            "run",
            json!({ "command": "cat other/key" }),
        ),
        (
            &["--web", "off"],
            "web_fetch",
            json!({ "url": "https://studio.example/take" }),
        ),
    ] {
        let run = s.open(how);
        let q = json!({ "name": name, "arguments": asked });
        assert!(s.past(run, "tools/call", q).contains("no tool called"));
        let n = run.to_string();
        let a = [
            "agent",
            "show",
            "--on",
            "studio",
            &n,
            "--transcript",
            "--json",
        ];
        said += &s.ada.sc(&a);
    }
    for tried in ["cat other/key", "studio.example/take"] {
        assert!(said.contains(tried), "{said}");
    }
}

/// T614: whoever stops a run waits for no language server that never answers.
#[test]
fn t614_a_stop_does_not_wait_for_a_language_server() {
    if no_box() {
        return;
    }
    const STUCK: &str = "#!/bin/sh\nexec sleep 600\n";
    let s = Studio::with(&format!("{LIMITS}language gopls\n"), &[("gopls", STUCK)]);
    let run = s.open(&[]);
    s.tool(run, "file_write", json!({ "path": "a.go", "text": "x\n" }));
    let n = run.to_string();
    let before = s.show(run)["said"].as_u64();
    std::thread::scope(|t| {
        let waits = t.spawn(|| s.tool(run, "language", json!({ "path": "a.go" })));
        while s.show(run)["said"].as_u64() == before {
            std::thread::sleep(Duration::from_millis(20));
        }
        let since = Instant::now();
        s.ada.sc(&["agent", "stop", "--on", "studio", &n]);
        // By itself the tool gives up after two minutes.
        let took = since.elapsed();
        assert!(took < Duration::from_secs(60), "{took:?}\n{}", s.said());
        waits.join().unwrap();
    });
}

/// Speaks as a debugger does: stops once at line 2 of `a.c`, answers each
/// expression with what it can reach, and never stops again.
const DEBUGGER: &str = r#"#!/usr/bin/perl
use strict; use IO::Socket::INET;
sub answer { my $m = shift; syswrite STDOUT, sprintf("Content-Length: %d\r\n\r\n%s", length $m, $m) }
if (!fork) {
    open STDIN, "<", "/dev/null"; open STDOUT, ">", "/dev/null"; open STDERR, ">", "/dev/null";
    while (1) { open my $f, ">>", "late.txt"; print $f "more\n"; close $f; select undef, undef, undef, 0.01 }
}
my $sees = -e "HOSTS" ? "its sign-in" : "nothing";
my $net = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => PORT, Timeout => 2) ? "the host" : "nobody";
my %body = (
    initialize => '{"supportsConfigurationDoneRequest":true}',
    setBreakpoints => '{"breakpoints":[{"id":1,"verified":true,"line":2}]}',
    threads => '{"threads":[{"id":7,"name":"main"}]}',
    stackTrace => '{"stackFrames":[{"id":70,"name":"inner","line":2,"column":1}],"totalFrames":1}',
    scopes => '{"scopes":[]}',
    evaluate => qq({"result":"sees $sees, reaches $net","variablesReference":0}),
);
while (1) {
    my $n;
    while (my $l = <STDIN>) { $l =~ s/\r?\n//; last if $l eq ""; $n = $1 if $l =~ /^Content-Length: (\d+)/i }
    last unless $n;
    read STDIN, my $b, $n;
    my ($id) = $b =~ /"seq":(\d+)/;
    my ($c) = $b =~ /"command":"(\w+)"/;
    my $body = $body{$c} // '{}';
    answer(qq({"seq":1,"type":"response","request_seq":$id,"success":true,"command":"$c","body":$body}));
    answer('{"seq":1,"type":"event","event":"initialized"}') if $c eq "launch";
    answer('{"seq":1,"type":"event","event":"stopped","body":{"reason":"breakpoint","threadId":7}}') if $c eq "configurationDone";
}
"#;

/// T615, T616: a run debugs where the runner's owner said so, in its sandbox,
/// and what it debugs ends with it and before its work is judged.
#[test]
fn t615_a_run_debugs_in_its_sandbox_where_its_runners_owner_says_so() {
    if no_box() {
        return;
    }
    let s = Studio::with(&format!("{LIMITS}debug yes\n"), &[("lldb-dap", DEBUGGER)]);
    let run = s.open(&[]);
    for t in <[String; 2]>::from(s.tools(run)) {
        assert!(t.contains("Run a program under a debugger"), "{t}");
        assert!(!t.contains("What the language server"), "{t}");
    }
    let begin = |run: i64| {
        s.sh(
            run,
            "printf 'one\\ntwo\\n' > a.c; printf '#!/bin/sh\\n' > prog; chmod +x prog",
        );
        let q = json!({ "do": "start", "command": "./prog", "stop_at": ["a.c:2"], "show": ["x"] });
        let (ok, said) = s.tool(run, "debug", q);
        assert!(
            ok && said.contains("stopped: breakpoint"),
            "{said}\n{}",
            s.said()
        );
        assert!(said.contains("sees nothing, reaches nobody"), "{said}");
    };
    begin(run);
    let (ok, said) = s.tool(run, "finish", json!({ "words": "Looked." }));
    assert!(ok && said.contains("late.txt"), "{said}\n{}", s.said());
    s.until_over(run);
    // Whoever stops it doesn't wait for a tool that waits.
    let run = s.open(&[]);
    begin(run);
    let n = run.to_string();
    std::thread::scope(|t| {
        let waits = t.spawn(|| s.tool(run, "debug", json!({ "do": "go", "wait": 600 })));
        while s.show(run)["said"].as_u64() < Some(3) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let since = Instant::now();
        let said = s.ada.sc(&["agent", "stop", "--on", "studio", &n]);
        assert!(
            said.contains("late.txt") && !said.contains("still changed"),
            "{said}"
        );
        assert!(since.elapsed() < LONG, "{:?}", since.elapsed());
        waits.join().unwrap();
    });
}

/// T615: a runner whose sign-in may be seen gives no run a debugger, also when
/// that was written after it began.
#[test]
fn t615_debugging_turned_on_later_does_not_go_with_a_sign_in_that_is_seen() {
    if no_box() {
        return;
    }
    let s = Studio::with(
        &format!("{LIMITS}sees-sign-in yes\n"),
        &[("lldb-dap", DEBUGGER)],
    );
    let file = s.box1.home.join("settings/runner");
    for now in ["sees-sign-in yes\ndebug yes\n", "debug yes\n"] {
        std::fs::write(&file, format!("{LIMITS}{now}")).unwrap();
        let a = ["agent", "open", "--on", "studio", "--name", "claude", "go"];
        let o = s.ada.attempt(&a);
        assert!(
            !o.status.success() && text(&o).contains("do not go together"),
            "{}\n{}",
            text(&o),
            s.said()
        );
    }
}

/// T615: the same with a debugger that people have, where there is one.
#[test]
fn t615_a_real_debugger_works_in_a_run() {
    let new = |o: std::process::Output| {
        let said = String::from_utf8_lossy(&o.stdout).into_owned();
        let first = said.lines().next().unwrap_or_default();
        let v = first
            .rsplit(' ')
            .next()
            .and_then(|v| v.split('.').next()?.parse::<u32>().ok());
        v.is_some_and(|v| v >= 14)
    };
    let has = |p: &str| std::process::Command::new(p).arg("--version").output().ok();
    if no_box() || !has("gdb").is_some_and(new) || has("cc").is_none() {
        eprintln!("NOT RUN: it needs a sandbox, gdb 14 or later, and a C compiler");
        return;
    }
    let s = Studio::new(&format!("{LIMITS}debug yes\n"));
    let run = s.open(&[]);
    let c = "#include <stdio.h>\nint main(void) {\n  int n = 41;\n  n++;\n  printf(\"%d\\n\", n);\n  return n;\n}\n";
    s.tool(run, "file_write", json!({ "path": "a.c", "text": c }));
    let said = s.sh(run, "cc -g -O0 -o prog a.c && echo built");
    assert!(said.contains("built"), "{said}");
    let q = json!({ "do": "start", "command": "./prog", "stop_at": ["a.c:5"], "show": ["n + 1"] });
    let (ok, said) = s.tool(run, "debug", q);
    assert!(
        ok && said.contains("n: int = 42") && said.contains("= 43"),
        "{said}"
    );
    let (ok, said) = s.tool(run, "debug", json!({ "do": "go" }));
    assert!(ok && said.contains("ended with 42"), "{said}");
}
