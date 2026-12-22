//! Whatever way a command ends, all it started ends with it (T177), on every
//! system: this program itself is what the commands start. What Linux alone
//! can show is in `rt_env.rs` and `rv_agent.rs`.

mod common;
use common::hub::Hub;
use common::ok;
use common::robot::{game, harness};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Not a test. With `SHOW_LIFE` it writes to that file for as long as it
/// lives, a minute at most. With `LEAVE` one that does is left without its
/// parent, and this one ends or stays.
#[test]
#[allow(clippy::zombie_processes)] // To leave it is the point.
fn a_program() {
    let on = |n: &str| std::env::var_os(n);
    let Some(f) = on("SHOW_LIFE") else { return };
    if on("LEAVE").is_some() {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["a_program", "--exact"]).stdout(Stdio::null());
        if on("LEAVE").is_some_and(|l| l == "and end") {
            c.env_remove("LEAVE");
        } else {
            c.env("LEAVE", "and end");
        }
        c.spawn().unwrap();
        let until = Instant::now() + Duration::from_secs(20);
        while size(Path::new(&f)) == 0 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    if on("LEAVE").is_some_and(|l| l == "and end") {
        return;
    }
    for _ in 0..3000 {
        if on("LEAVE").is_none() {
            use std::io::Write;
            let f = fs::OpenOptions::new().append(true).create(true).open(&f);
            f.unwrap().write_all(b".").unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn size(f: &Path) -> u64 {
    fs::metadata(f).map_or(0, |m| m.len())
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < until, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Nothing writes to `f` any more.
fn over(f: &Path) {
    assert!(size(f) > 0, "it never lived");
    let mut last = (size(f), Instant::now());
    wait_for("it lives on", || {
        if size(f) != last.0 {
            last = (size(f), Instant::now());
        }
        last.1.elapsed() > Duration::from_secs(1)
    });
}

struct Place {
    hub: Hub,
    d: PathBuf,
    program: PathBuf,
    life: PathBuf,
}

impl Place {
    fn new() -> Place {
        let hub = Hub::start();
        let d = game(&hub);
        // A name that needs quotes.
        let own = hub.net.dir.path().join("a program & more");
        fs::create_dir_all(&own).unwrap();
        let me = std::env::current_exe().unwrap();
        let program = own.join(me.file_name().unwrap());
        fs::copy(&me, &program).unwrap();
        let life = own.join("life");
        Place {
            hub,
            d,
            program,
            life,
        }
    }

    /// `sc exec` of the program, which leaves another one behind.
    fn exec(&self, leave: &str, more: &[&str]) -> Command {
        let _ = fs::remove_file(&self.life);
        let mut c = self.hub.net.sc(&self.d);
        c.arg("exec")
            .args(more)
            .arg("--")
            .arg(&self.program)
            .args(["a_program", "--exact", "--skip", "two words"])
            .env("SHOW_LIFE", &self.life)
            .env("LEAVE", leave)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        c
    }

    fn lives(&self) {
        wait_for("it starts", || size(&self.life) > 0);
    }

    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&ok(self.hub.net.sc(&self.d).args(args))).unwrap()
    }
}

/// It is done, and what it left has no parent any more.
#[test]
fn t177_what_a_finished_command_left_ends() {
    let p = Place::new();
    assert!(p.exec("and end", &[]).status().unwrap().success());
    over(&p.life);
}

#[test]
fn t177_a_time_limit_ends_all_of_a_command() {
    let p = Place::new();
    let s = p.exec("and stay", &["--seconds", "4"]).status().unwrap();
    assert!(!s.success());
    over(&p.life);
}

#[test]
fn t177_a_stop_ends_all_of_a_command_in_the_background() {
    let p = Place::new();
    assert!(
        p.exec("and stay", &["--detach"])
            .status()
            .unwrap()
            .success()
    );
    p.lives();
    let j = p.json(&["jobs", "list", "--json"]);
    let j = p.json(&["jobs", "stop", j[0]["id"].as_str().unwrap(), "--json"]);
    assert_eq!(j["state"], "stopped", "{j}");
    over(&p.life);
}

/// One command puts another in the background and ends: that one was asked
/// for, so it lives, and whoever waits for the first one's output has it.
#[test]
fn t177_a_command_put_in_the_background_by_another_lives() {
    let p = Place::new();
    let mut c = p.hub.net.sc(&p.d);
    c.arg("exec")
        .arg("--")
        .arg(env!("CARGO_BIN_EXE_sc"))
        .args(["exec", "--detach", "--"])
        .arg(&p.program)
        .args(["a_program", "--exact"])
        .env("SHOW_LIFE", &p.life)
        .stdin(Stdio::null());
    let t = Instant::now();
    ok(&mut c);
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    p.lives();
    std::thread::sleep(Duration::from_millis(500));
    let was = size(&p.life);
    wait_for("it goes on", || size(&p.life) > was);
    let all = p.json(&["jobs", "list", "--json"]);
    let j = all.as_array().unwrap().iter();
    let j: Vec<_> = j.filter(|j| j["state"] == "running").collect();
    assert_eq!(j.len(), 1, "{all}");
    p.json(&["jobs", "stop", j[0]["id"].as_str().unwrap(), "--json"]);
    over(&p.life);
}

/// Nothing of `sc` runs then but its second self.
#[test]
fn t177_a_command_ends_when_sc_is_killed() {
    let p = Place::new();
    let mut c = p.exec("and stay", &[]).spawn().unwrap();
    p.lives();
    c.kill().unwrap();
    c.wait().unwrap();
    over(&p.life);
}

/// The harness of an agent's run, and a program that it left.
#[test]
fn t177_a_harness_ends_when_sc_is_killed() {
    let p = Place::new();
    harness(&p.hub, &[("robot", json!([]))]);
    let f = p.hub.net.home().join("harnesses.json");
    let mut h: Value = serde_json::from_slice(&fs::read(&f).unwrap()).unwrap();
    h["robot"]["program"] = p.program.to_str().unwrap().into();
    h["robot"]["args"] = json!(["a_program", "--exact"]);
    fs::write(&f, h.to_string()).unwrap();
    let mut c = p.hub.net.sc(&p.d);
    c.args(["agent", "run", "x", "--harness", "robot"])
        .args(["--env", "SHOW_LIFE", "--env", "LEAVE"])
        .env("SHOW_LIFE", &p.life)
        .env("LEAVE", "and stay")
        .stdout(Stdio::null());
    let mut c = c.spawn().unwrap();
    p.lives();
    c.kill().unwrap();
    c.wait().unwrap();
    over(&p.life);
}
