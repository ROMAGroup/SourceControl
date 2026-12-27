//! Second red team of following GitHub: the fixes for rv_follow.rs. Each test
//! asserts the wanted behaviour.
#![cfg(unix)]
mod beside;
mod common;
use beside::{pairs, side_by_side};
use common::hub::{Hub, git, put};
use common::{ok, text};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

type Said = (Option<i32>, String);

fn run(c: &mut Command) -> Said {
    let o = c.output().unwrap();
    let (a, b) = text(&o);
    (o.status.code(), a + &b)
}

struct World {
    hub: Hub,
    top: PathBuf,
    w: PathBuf,
}

impl World {
    fn new(files: &[(&str, &[u8])]) -> World {
        let hub = Hub::start();
        let w = hub.repo("ann/engine", files);
        let top = hub.net.dir.path().to_path_buf();
        World { hub, top, w }
    }
    fn at(&self, d: &Path, a: &[&str]) -> String {
        ok(self.hub.net.sc(d).args(a))
    }
    fn go(&self, d: &Path, a: &[&str]) -> Said {
        let mut r = run(self.hub.net.sc(d).args(a));
        r.1 = format!("$ sc {}  -> {:?}\n{}\n", a.join(" "), r.0, r.1);
        if std::env::var_os("SAY").is_some() {
            eprintln!("{}: {}", d.file_name().unwrap().to_string_lossy(), r.1);
        }
        r
    }
    fn story(&self, d: &Path, all: &[&[&str]]) -> String {
        all.iter().map(|a| self.go(d, a).1).collect()
    }
    fn fresh(&self, name: &str, bare: bool) -> PathBuf {
        let d = self.top.join(name);
        fs::create_dir_all(&d).unwrap();
        self.at(&d, if bare { &["init", "--bare"] } else { &["init"] });
        d
    }
    /// Following, first pull done.
    fn following(&self, name: &str, bare: bool) -> PathBuf {
        let d = self.fresh(name, bare);
        self.at(&d, &["github", "connect", "ann/engine"]);
        self.at(&d, &["github", "pull"]);
        d
    }
    fn theirs(&self, files: &[(&str, &[u8])], msg: &str) {
        put(&self.w, files);
        self.hub.commit("ann/engine", msg);
    }
    /// A force push: the last commit replaced by one with `files` changed.
    fn rewrite(&self, files: &[(&str, &[u8])], msg: &str) {
        put(&self.w, files);
        git(&self.w, &["add", "-A", "-f"]);
        git(
            &self.w,
            &["commit", "-q", "--amend", "--allow-empty", "-m", msg],
        );
        self.hub.publish("ann/engine");
    }
}

fn drop_last(w: &World) {
    git(&w.w, &["reset", "-q", "--hard", "HEAD~1"]);
    w.hub.publish("ann/engine");
}
fn has(w: &World, d: &Path, f: &str) -> bool {
    w.go(d, &["cat", "main", f]).0 == Some(0)
}

/// `git reset --hard HEAD~1; git push --force`: the plainest rewrite.
#[test]
fn g1_dropping_the_last_commit_is_followed_or_said() {
    let mut bad = vec![];
    for bare in [false, true] {
        for more in [false, true] {
            let w = World::new(&[("a.rs", b"a\n")]);
            w.theirs(&[("password.txt", b"oops\n")], "oops");
            let d = w.following("mine", bare);
            drop_last(&w);
            let mut said = w.go(&d, &["github", "pull"]).1;
            if more {
                w.theirs(&[("b.rs", b"b\n")], "two");
                said += &w.go(&d, &["github", "pull"]).1;
            }
            if has(&w, &d, "password.txt") && !said.contains("dropped commits") {
                bad.push(format!("--- bare {bare} more {more}\n{said}"));
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The same with work of mine on top: said, and the way out works.
#[test]
fn g1_dropping_the_last_commit_under_my_work_is_said() {
    let w = World::new(&[("a.rs", b"a\n")]);
    w.theirs(&[("password.txt", b"oops\n")], "oops");
    let d = w.following("mine", false);
    put(&d, &[("mine.txt", b"mine\n")]);
    w.at(&d, &["commit", "-m", "mine"]);
    drop_last(&w);
    let said = w.go(&d, &["github", "pull"]).1;
    assert!(said.contains("dropped commits"), "{said}");
}

/// Mine is behind what last came in when the rewrite comes.
#[test]
fn g2_a_rewrite_while_mine_was_behind() {
    let w = World::new(&[("a.rs", b"a\n")]);
    w.theirs(&[("password.txt", b"oops\n")], "oops");
    let d = w.following("mine", false);
    w.theirs(&[("b.rs", b"b\n")], "two");
    let mut said = w.go(&d, &["github", "pull", "--no-merge"]).1;
    git(&w.w, &["reset", "-q", "--hard", "HEAD~2"]);
    w.theirs(&[("b.rs", b"b\n")], "two, clean");
    said += &w.story(&d, &[&["github", "pull"], &["log"]]);
    assert!(
        !has(&w, &d, "password.txt") || said.contains("dropped commits"),
        "{said}"
    );
}

/// A damaged entry in the link: what is said, and whether connect helps.
#[test]
fn g3_a_damaged_entry_has_a_way_out() {
    let zero = "0".repeat(64);
    let cases = pairs(
        &[
            (
                "rewrites",
                r#"{"main":{"old":"zz","new":null}}"#.to_string(),
            ),
            (
                "rewrites",
                format!(r#"{{"main":{{"old":"{zero}","new":null}}}}"#),
            ),
            ("tips", r#"{"main":"zz"}"#.to_string()),
            ("tips", format!(r#"{{"main":"{zero}"}}"#)),
            ("tips", r#"{"main":""}"#.to_string()),
        ],
        &[false, true],
    );
    let bad = side_by_side(cases, |((what, val), bare)| {
        let mut bad = vec![];
        let w = World::new(&[("a.rs", b"a\n")]);
        let d = w.following("mine", bare);
        let p = d.join(".sc/local/github.json");
        let mut j: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        j[what] = serde_json::from_str(&val).unwrap();
        fs::write(&p, j.to_string()).unwrap();
        w.theirs(&[("b.rs", b"b\n")], "two");
        let said = w.story(
            &d,
            &[
                &["github", "pull"],
                &["github", "pull"],
                &["github", "connect", "ann/engine"],
                &["github", "pull"],
            ],
        );
        if !has(&w, &d, "b.rs") {
            bad.push(format!("--- {what} {val} bare {bare}\n{said}"));
        }
        bad
    })
    .concat();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Both ways out after a rewrite over my own work, the root commit too.
#[test]
fn g4_the_ways_out_with_work_of_mine() {
    let cases = pairs(&[false, true], &["merge", "take", "join"]);
    let bad = side_by_side(cases, |(root, way)| {
        let mut bad = vec![];
        let w = World::new(&[("a.rs", b"a\n")]);
        if !root {
            w.theirs(&[("x.rs", b"x\n")], "x");
        }
        let d = w.following("mine", false);
        put(&d, &[("mine.txt", b"mine\n")]);
        w.at(&d, &["commit", "-m", "mine"]);
        let mut said = String::new();
        for n in 0..2 {
            w.rewrite(&[("x.rs", format!("{n}\n").as_bytes())], "again");
            said += &w.go(&d, &["github", "pull"]).1;
        }
        if way == "merge" {
            said += &w.go(&d, &["merge", "github/main"]).1;
            if said.contains("conflict(s)") {
                said += &w.story(
                    &d,
                    &[
                        &["resolve", "x.rs", "--take", "theirs"],
                        &["commit", "-m", "joined"],
                    ],
                );
            }
        } else {
            let flag = if way == "take" {
                "--take-github"
            } else {
                "--join"
            };
            said += &w.go(&d, &["github", "pull", flag]).1;
            if said.contains("changed the same lines") {
                said += &w.story(
                    &d,
                    &[
                        &["resolve", "x.rs", "--take", "theirs"],
                        &["commit", "-m", "joined"],
                    ],
                );
            }
            if way == "take" && !w.at(&d, &["branch"]).contains("backup/main-") {
                bad.push(format!("no backup\n{said}"));
            }
        }
        w.theirs(&[("later.rs", b"l\n")], "later");
        said += &w.story(&d, &[&["github", "pull"], &["status"]]);
        if !d.join("later.rs").exists() {
            bad.push(format!("--- root {root} {way}\n{said}"));
        }
        bad
    })
    .concat();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The same for the shared one, with our own rules on main.
#[test]
fn g5_the_way_out_in_a_shared_repository_and_on() {
    let mut bad = vec![];
    for root in [false, true] {
        let w = World::new(&[("a.rs", b"a\n")]);
        if !root {
            w.theirs(&[("x.rs", b"x\n")], "x");
        }
        let host = w.following("host", true);
        w.at(&w.top, &["clone", "host", "mine"]);
        let mine = w.top.join("mine");
        put(&mine, &[(".sc-governance", b"agent-deny * art/**\n")]);
        w.at(&mine, &["commit", "-m", "our rules"]);
        w.at(&mine, &["push"]);
        let mut said = String::new();
        for n in 0..2 {
            w.rewrite(&[("x.rs", format!("{n}\n").as_bytes())], "again");
            said += &w.go(&host, &["github", "pull"]).1;
        }
        said += &w.story(
            &mine,
            &[
                &["pull", "github/main", "--take-remote"],
                &["merge", "github/main"],
                &["resolve", "x.rs", "--take", "theirs"],
                &["commit", "-m", "joined"],
                &["push"],
            ],
        );
        w.theirs(&[("later.rs", b"l\n")], "later");
        said += &w.go(&host, &["github", "pull"]).1;
        if !has(&w, &host, "later.rs") || !has(&w, &host, ".sc-governance") {
            bad.push(format!("--- root {root}\n{said}"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Rules that stand on our main alone still hold for an agent's pull, and
/// for what may be public.
#[test]
fn g6_our_rules_hold_for_a_landing() {
    let cases = pairs(
        &[
            (".sc-governance", &b"agent-deny * art/**\n"[..], true),
            (
                ".sc-governance",
                b"freeze main 2020-01-01 2099-01-01\n",
                false,
            ),
            (".sc-governance", b"branch main\n", false),
            (
                ".sc-visibility",
                b"public *.rs\npublic .sc-*\nprivate art/**\n",
                false,
            ),
            (".sc-visibility", b"public **\nnever art/**\n", false),
        ],
        &[false, true],
    );
    let bad = side_by_side(cases, |((file, rule, agent), old)| {
        let mut bad = vec![];
        let w = World::new(&[("a.rs", b"a\n")]);
        if old && file == ".sc-governance" {
            w.theirs(&[("art/x.txt", b"0\n")], "art");
        }
        let host = w.following("host", true);
        w.at(&w.top, &["clone", "host", "mine"]);
        let mine = w.top.join("mine");
        put(&mine, &[(file, rule)]);
        let mut said = w.story(&mine, &[&["commit", "-m", "our rules"], &["push"]]);
        w.theirs(&[("art/x.txt", b"theirs\n")], "theirs");
        said += &w
            .go(
                &host,
                if agent {
                    &["--agent", "bot", "github", "pull"]
                } else {
                    &["github", "pull"]
                },
            )
            .1;
        let now = w.go(&host, &["cat", "main", "art/x.txt"]).1;
        if now.contains("theirs") || !said.contains("pushed") {
            bad.push(format!(
                "--- {} old {old}\n{said}{now}",
                String::from_utf8_lossy(rule)
            ));
        }
        bad
    })
    .concat();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

fn start(w: &World, d: &Path, a: &[&str]) -> std::process::Child {
    w.hub
        .net
        .sc(d)
        .args(a)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Two pulls at once, with a rewrite.
#[test]
fn g7_two_pulls_at_once() {
    let mut bad = vec![];
    for n in (0..8u64).step_by(3) {
        let w = World::new(&[("a.rs", b"a\n")]);
        w.theirs(&[("password.txt", b"oops\n")], "oops");
        let d = w.following("mine", n % 2 == 1);
        fs::remove_file(w.w.join("password.txt")).unwrap();
        w.rewrite(&[("b.rs", b"b\n")], "without");
        let one = start(&w, &d, &["github", "pull"]);
        std::thread::sleep(std::time::Duration::from_millis(n * 25));
        let two = start(&w, &d, &["github", "pull"]);
        let a = one.wait_with_output().unwrap();
        let b = two.wait_with_output().unwrap();
        let mut said = format!("{:?}\n{:?}\n", text(&a), text(&b));
        said += &w.story(&d, &[&["github", "pull"], &["branch"], &["status"]]);
        if has(&w, &d, "password.txt") || !has(&w, &d, "b.rs") || said.contains("backup/") {
            bad.push(format!("--- {n}\n{said}"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Killed at any moment of a pull that follows a rewrite.
#[test]
fn g8_a_rewrite_pull_killed_anywhere() {
    let mut cut = 0;
    let w = World::new(&[("a.rs", b"a\n")]);
    w.theirs(&[("password.txt", b"oops\n")], "oops");
    let ds = side_by_side(0..9, |n| w.following(&format!("m{n}"), n % 2 == 1));
    fs::remove_file(w.w.join("password.txt")).unwrap();
    w.rewrite(&[("b.rs", b"b\n")], "without");
    let t = std::time::Instant::now();
    start(&w, &ds[0], &["github", "pull"])
        .wait_with_output()
        .unwrap();
    let full = t.elapsed().as_millis() as u64;
    for (n, d) in ds.iter().enumerate().skip(1) {
        let mut ch = start(&w, d, &["github", "pull"]);
        std::thread::sleep(std::time::Duration::from_millis(
            full / 2 + full * n as u64 / 16,
        ));
        let _ = ch.kill();
        if !ch.wait().unwrap().success() {
            cut += 1;
        }
    }
    // Only the pulls that are killed are timed: what comes after each is not.
    let bad = side_by_side(ds.iter().enumerate().skip(1), |(n, d)| {
        let mut bad = vec![];
        let said = w.story(
            d,
            &[&["status"], &["github", "pull"], &["branch"], &["status"]],
        );
        if has(&w, d, "password.txt") || !has(&w, d, "b.rs") || said.contains("backup/") {
            bad.push(format!("--- {n}\n{said}"));
        }
        bad
    })
    .concat();
    eprintln!("{cut} cut of {full} ms");
    assert!(bad.is_empty(), "{cut} cut\n{}", bad.join("\n"));
}

/// The git that a killed pull started goes on for a moment. The next pull waits
/// for it, or does without the copy that it writes in: both at once and git
/// failed with "cannot lock ref".
#[test]
fn g8_a_pull_does_not_meet_the_git_of_a_killed_one() {
    use std::os::unix::fs::PermissionsExt;
    let w = World::new(&[("a.rs", b"a\n")]);
    let d = w.following("mine", false);
    w.theirs(&[("b.rs", b"b\n")], "two");
    // A git that takes its time to fetch, and says which copy is written in.
    let bin = w.top.join("slow");
    fs::create_dir(&bin).unwrap();
    let script = r#"#!/bin/sh
PATH="$REAL"
case " $* " in *" fetch "*) ;; *) exec git "$@";; esac
if mkdir "$NOTES/first" 2>/dev/null; then
    echo "$3" > "$NOTES/where" # git --no-replace-objects -C WHERE
    until [ -e "$NOTES/go" ]; do sleep 0.02; done
    git "$@"
    touch "$NOTES/done"
    exit
fi
[ -e "$NOTES/done" ] || [ "$3" != "$(cat "$NOTES/where")" ] || touch "$NOTES/met"
exec git "$@"
"#;
    fs::write(bin.join("git"), script).unwrap();
    fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
    let real = std::env::var("PATH").unwrap();
    let pull = |notes: &Path, wait: &str| {
        let mut c = w.hub.net.sc(&d);
        c.args(["github", "pull"])
            .env("PATH", format!("{}:{real}", bin.display()))
            .env("REAL", &real)
            .env("NOTES", notes)
            .env("SC_LOCK_WAIT", wait)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    };
    for (n, wait) in ["60", "0"].into_iter().enumerate() {
        let notes = w.top.join(format!("notes{n}"));
        fs::create_dir(&notes).unwrap();
        w.theirs(&[("c.rs", wait.as_bytes())], "more");
        let mut killed = pull(&notes, wait).spawn().unwrap();
        while !notes.join("where").exists() {
            assert!(killed.try_wait().unwrap().is_none(), "no fetch");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        killed.kill().unwrap();
        killed.wait().unwrap();
        let at = fs::read_to_string(notes.join("where")).unwrap();
        assert!(at.contains("kept"), "{at}");
        let next = pull(&notes, wait).spawn().unwrap();
        if wait == "0" {
            // It is done while that git still has the copy.
            let o = next.wait_with_output().unwrap();
            assert!(o.status.success(), "{:?}", text(&o));
            fs::write(notes.join("go"), "").unwrap();
        } else {
            std::thread::sleep(std::time::Duration::from_millis(400));
            fs::write(notes.join("go"), "").unwrap();
            let o = next.wait_with_output().unwrap();
            assert!(o.status.success(), "{:?}", text(&o));
        }
        assert!(!notes.join("met").exists(), "both wrote in one copy");
        assert_eq!(w.at(&d, &["cat", "main", "c.rs"]), wait);
        let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !notes.join("done").exists() && std::time::Instant::now() < end {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    // And the copy is there for the next one.
    assert!(w.hub.kept().is_some());
    w.at(&d, &["github", "pull"]);
}

/// Connected again to the same repository, spelled otherwise.
#[test]
fn g9_connect_again_then_a_rewrite() {
    let mut bad = vec![];
    for how in ["same", "damaged"] {
        let w = World::new(&[("a.rs", b"a\n")]);
        w.theirs(&[("password.txt", b"oops\n")], "oops");
        let d = w.following("mine", false);
        if how == "damaged" {
            fs::write(d.join(".sc/local/github.json"), "{").unwrap();
        }
        let mut said = w.go(&d, &["github", "pull"]).1;
        said += &w.go(&d, &["github", "connect", "ann/engine"]).1;
        said += &w.go(&d, &["github", "pull"]).1;
        fs::remove_file(w.w.join("password.txt")).unwrap();
        w.rewrite(&[("b.rs", b"b\n")], "without");
        said += &w.story(&d, &[&["github", "pull"], &["branch"]]);
        if has(&w, &d, "password.txt") {
            bad.push(format!("--- {how}\n{said}"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// A person connects to another one while a pull runs.
#[test]
fn g10_connect_during_a_pull_holds() {
    let mut bad = vec![];
    for n in (0..6u64).step_by(3) {
        let w = World::new(&[("a.rs", b"a\n")]);
        w.hub.repo("ann/other", &[("z.rs", b"z\n")]);
        let d = w.following("mine", false);
        w.theirs(&[("b.rs", b"b\n")], "two");
        let p = start(&w, &d, &["github", "pull"]);
        std::thread::sleep(std::time::Duration::from_millis(20 + n * 40));
        let mut said = w.go(&d, &["github", "connect", "ann/other"]).1;
        said += &format!("{:?}", text(&p.wait_with_output().unwrap()));
        let l = fs::read_to_string(d.join(".sc/local/github.json")).unwrap();
        if !l.contains("ann/other") {
            bad.push(format!("--- {n}\n{said}\n{l}"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// GitHub's branch `fix` is deleted there and `fix/one` made.
#[test]
fn g11_a_branch_gives_way_to_one_below_its_name() {
    let mut bad = vec![];
    for all in [false, true] {
        let w = World::new(&[("a.rs", b"a\n")]);
        git(&w.w, &["checkout", "-q", "-b", "fix"]);
        w.theirs(&[("f.rs", b"f\n")], "fix");
        git(&w.w, &["checkout", "-q", "main"]);
        w.hub.publish("ann/engine");
        let mut said = w
            .go(
                &w.top,
                &["github", "clone", "ann/engine", "c", "--all-branches"],
            )
            .1;
        let d = w.top.join("c");
        git(&w.w, &["branch", "-m", "fix", "gone"]);
        git(&w.w, &["branch", "fix/one", "gone"]);
        git(&w.w, &["branch", "-D", "gone"]);
        git(
            &w.hub.root.join("ann/engine"),
            &["update-ref", "-d", "refs/heads/fix"],
        );
        w.theirs(&[("b.rs", b"b\n")], "two");
        if all {
            said += &w
                .go(&d, &["github", "connect", "ann/engine", "--all-branches"])
                .1;
        }
        said += &w.story(&d, &[&["github", "pull"], &["github", "pull"], &["branch"]]);
        if !d.join("b.rs").exists() || all && !said.contains("github/fix/one") {
            bad.push(format!("--- all {all}\n{said}"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Cut off between the import's move and the link: then another rewrite.
#[test]
fn g12_what_github_threw_away_is_not_called_somebodys_work() {
    let w = World::new(&[("a.rs", b"a\n")]);
    w.theirs(&[("password.txt", b"oops\n")], "oops");
    let d = w.following("mine", false);
    let p = d.join(".sc/local/github.json");
    let mut j: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    fs::remove_file(w.w.join("password.txt")).unwrap();
    w.rewrite(&[("b.rs", b"b\n")], "without");
    w.at(&d, &["github", "pull", "--no-merge"]);
    // As that pull had left it, killed right before it was done.
    let a = j["tips"]["main"].clone();
    j["rewrites"] = serde_json::json!({"main": {"old": a, "new": null}});
    fs::write(&p, j.to_string()).unwrap();
    w.rewrite(&[("b.rs", b"c\n")], "again");
    let said = w.story(&d, &[&["github", "pull"], &["branch"]]);
    assert!(
        !has(&w, &d, "password.txt") && !said.contains("backup/"),
        "{said}"
    );
}

/// Two branches rewritten, each dealt with when I get to it; undo between.
#[test]
fn g13_several_branches_rewritten() {
    let w = World::new(&[("a.rs", b"a\n")]);
    git(&w.w, &["checkout", "-q", "-b", "next"]);
    w.theirs(&[("password.txt", b"oops\n")], "oops");
    git(&w.w, &["checkout", "-q", "main"]);
    w.theirs(&[("password.txt", b"oops\n")], "oops too");
    w.at(
        &w.top,
        &["github", "clone", "ann/engine", "c", "--all-branches"],
    );
    let d = w.top.join("c");
    let mut said = w.story(
        &d,
        &[
            &["switch", "github/next"],
            &["switch", "-c", "next"],
            &["switch", "main"],
        ],
    );
    for b in ["next", "main"] {
        git(&w.w, &["checkout", "-q", b]);
        fs::remove_file(w.w.join("password.txt")).unwrap();
        w.rewrite(&[("b.rs", b"b\n")], "without");
    }
    said += &w.story(&d, &[&["github", "pull"], &["undo"], &["undo"]]);
    w.theirs(&[("c.rs", b"c\n")], "more");
    said += &w.story(
        &d,
        &[
            &["github", "pull"],
            &["github", "pull"],
            &["switch", "next"],
            &["github", "pull"],
            &["branch"],
            &["status"],
        ],
    );
    let next = w.go(&d, &["cat", "next", "password.txt"]).0 == Some(0);
    assert!(!next && !d.join("password.txt").exists(), "{said}");
}

/// Private files of ours on the shared main: GitHub's files come in beside
/// them only where that is safe, and ours stay.
#[test]
fn g14_private_files_of_ours_on_the_shared_main() {
    let w = World::new(&[("a.rs", b"a\n")]);
    let host = w.following("host", true);
    w.at(&w.top, &["clone", "host", "mine"]);
    let mine = w.top.join("mine");
    let v = w.hub.vault();
    let go = |d: &Path, a: &[&str]| {
        let mut c = w.hub.net.sc(d);
        c.envs(v.clone());
        let r = run(c.args(a));
        format!("$ sc {} -> {:?}\n{}\n", a.join(" "), r.0, r.1)
    };
    put(
        &mine,
        &[
            (".sc-visibility", b"public *.rs\npublic .sc-*\n"),
            ("plan.txt", b"SECRETPLAN\n"),
        ],
    );
    let mut said = go(&mine, &["commit", "-m", "ours"]);
    said += &go(&mine, &["push"]);
    w.theirs(&[("a.rs", b"a2\n")], "changed");
    said += &w.go(&host, &["github", "pull"]).1;
    let one = go(&host, &["cat", "main", "a.rs"]);
    w.theirs(&[("plan.txt", b"theirs\n")], "same name");
    said += &w.go(&host, &["github", "pull"]).1;
    said += &go(&host, &["github", "pull"]);
    said += &go(&host, &["cat", "main", "plan.txt"]);
    assert!(
        one.contains("a2") && !go(&host, &["cat", "main", "plan.txt"]).contains("theirs"),
        "{said}"
    );
    // What it says then works.
    said += &go(&mine, &["pull"]);
    said += &go(&mine, &["pull", "github/main"]);
    said += &go(&mine, &["merge", "github/main"]);
    said += &go(&mine, &["conflicts"]);
    said += &go(&mine, &["resolve", "plan.txt", "--take", "ours"]);
    said += &go(&mine, &["commit", "-m", "joined"]);
    let push = go(&mine, &["push"]);
    said += &push;
    let as_told = !push.contains("Some(1)");
    said += &go(&mine, &["pull"]);
    said += &go(&mine, &["conflicts"]);
    said += &go(&mine, &["branch"]);
    said += &go(&mine, &["push"]);
    w.theirs(&[("a.rs", b"a3\n")], "on");
    said += &w.go(&host, &["github", "pull"]).1;
    let now = go(&host, &["cat", "main", "a.rs"]);
    assert!(now.contains("a3"), "{said}{now}");
    assert!(
        go(&host, &["cat", "main", "plan.txt"]).contains("SECRETPLAN"),
        "{said}"
    );
    assert!(as_told, "the three commands it names do not do: {said}");
}

/// A new path from GitHub does not come in beside private files, whose names
/// the shared repository cannot read, even where our rules make it public.
#[test]
fn g15_a_new_path_does_not_land_beside_private_files() {
    let w = World::new(&[("a.rs", b"a\n")]);
    let host = w.following("host", true);
    w.at(&w.top, &["clone", "host", "mine"]);
    let mine = w.top.join("mine");
    let rules = b"public **\nprivate plan.rs\n";
    put(
        &mine,
        &[(".sc-visibility", rules), ("plan.rs", b"SECRET\n")],
    );
    let vault = w.hub.vault();
    for a in [&["commit", "-m", "ours"][..], &["push"]] {
        let mut c = w.hub.net.sc(&mine);
        let r = run(c.envs(vault.clone()).args(a));
        assert_eq!(r.0, Some(0), "{}", r.1);
    }
    w.theirs(&[("Plan.rs", b"theirs\n")], "same name on Windows");
    let (code, said) = w.go(&host, &["github", "pull"]);
    assert!(
        code == Some(1) && said.contains("Plan.rs is new, and main holds private files"),
        "{code:?} {said}"
    );
    assert!(
        !w.go(&host, &["cat", "main", "Plan.rs"])
            .1
            .contains("theirs")
    );
}

/// After a rewrite on GitHub, an agent's pull does not move a branch along,
/// with no rule that names agents either.
#[test]
fn g16_an_agent_does_not_move_a_branch_along() {
    for bare in [false, true] {
        let w = World::new(&[("a.rs", b"a\n")]);
        w.theirs(&[("b.rs", b"b\n")], "dropped later");
        let d = w.following("mine", bare);
        w.rewrite(&[("c.rs", b"c\n")], "instead");
        let (_, said) = w.go(&d, &["--agent", "bot", "github", "pull"]);
        assert_eq!(w.go(&d, &["cat", "main", "b.rs"]).0, Some(0), "{said}");
        assert_ne!(w.go(&d, &["cat", "main", "c.rs"]).0, Some(0), "{said}");
        // A person's does.
        let (_, said) = w.go(&d, &["github", "pull"]);
        assert_eq!(w.go(&d, &["cat", "main", "c.rs"]).0, Some(0), "{said}");
    }
}

/// A pull stopped after it wrote the files and before the branch moved: the
/// next one goes on. Anything of ours among those files still stops it.
#[test]
fn g17_a_pull_stopped_between_the_files_and_the_branch_goes_on() {
    let cases = pairs(
        &[false, true],
        &["none", "other text", "a file more", "back again"],
    );
    side_by_side(cases, |(rewrite, ours)| {
        let w = World::new(&[("a.rs", b"a\n")]);
        w.theirs(&[("password.txt", b"oops\n")], "oops");
        let d = w.following("mine", false);
        fs::remove_file(w.w.join("password.txt")).unwrap();
        if rewrite {
            w.rewrite(&[("b.rs", b"b\n")], "without");
        } else {
            w.theirs(&[("b.rs", b"b\n")], "without");
        }
        // As it was left.
        fs::remove_file(d.join("password.txt")).unwrap();
        put(&d, &[("b.rs", b"b\n")]);
        match ours {
            "other text" => put(&d, &[("b.rs", b"mine\n")]),
            "a file more" => put(&d, &[("c.rs", b"mine\n")]),
            "back again" => put(&d, &[("password.txt", b"mine\n")]),
            _ => {}
        }
        let (code, said) = w.go(&d, &["github", "pull"]);
        let moved = w.go(&d, &["cat", "main", "b.rs"]).0 == Some(0);
        assert_eq!(moved, ours == "none", "{rewrite} {ours}: {said}");
        assert_eq!(code, Some(i32::from(!moved)), "{rewrite} {ours}: {said}");
        if moved {
            assert!(!has(&w, &d, "password.txt"), "{said}");
            let status = w.go(&d, &["status"]).1;
            assert!(
                status.contains("nothing") || status.contains("clean"),
                "{status}"
            );
        } else {
            let name = match ours {
                "other text" => "b.rs",
                "a file more" => "c.rs",
                _ => "password.txt",
            };
            assert_eq!(fs::read(d.join(name)).unwrap(), b"mine\n", "{said}");
        }
    });
}

/// A file somebody locked holds a branch where it is when GitHub rewrites
/// its history, as it does for any change.
#[test]
fn g18_a_rewrite_does_not_take_a_locked_file() {
    // `seen`: it came in before the lock, and only the branch is behind.
    let cases = [(false, false), (false, true), (true, false), (true, true)];
    side_by_side(cases, |(bare, seen)| {
        let w = World::new(&[("a.rs", b"a\n"), (".sc-visibility", b"public **\n")]);
        let d = w.following("mine", bare);
        let at = if bare {
            // Locks of a shared repository are taken from a copy of it.
            w.at(&w.top, &["clone", "mine", "copy"]);
            w.top.join("copy")
        } else {
            d.clone()
        };
        if seen {
            w.rewrite(&[("a.rs", b"b\n")], "again");
            w.at(&d, &["github", "pull", "--no-merge"]);
        }
        w.at(&at, &["lock", "a.rs"]);
        if !seen {
            w.rewrite(&[("a.rs", b"b\n")], "again");
        }
        let (_, said) = w.go(&d, &["--person", "bob", "github", "pull"]);
        let now = w.at(&d, &["cat", "main", "a.rs"]);
        assert_eq!(now, "a\n", "bare {bare} seen {seen}: {said}");
        assert!(said.contains("lock"), "bare {bare} seen {seen}: {said}");
        w.at(&at, &["unlock", "a.rs"]);
        let (_, said) = w.go(&d, &["github", "pull"]);
        let now = w.at(&d, &["cat", "main", "a.rs"]);
        assert_eq!(now, "b\n", "bare {bare} seen {seen}: {said}");
    });
}

/// Going on from GitHub's is refused while a merge waits: what was settled
/// in it would be lost.
#[test]
fn g19_no_going_on_from_githubs_during_a_merge() {
    let w = World::new(&[("a.rs", b"a\n")]);
    let d = w.following("mine", false);
    w.at(&d, &["switch", "-c", "x"]);
    put(&d, &[("a.rs", b"x\n")]);
    w.at(&d, &["commit", "-m", "x"]);
    w.at(&d, &["switch", "main"]);
    put(&d, &[("a.rs", b"mine\n")]);
    w.at(&d, &["commit", "-m", "mine"]);
    w.rewrite(&[("b.rs", b"b\n")], "again");
    assert_eq!(w.go(&d, &["merge", "x"]).0, Some(1));
    put(&d, &[("a.rs", b"settled\n")]);
    let (code, said) = w.go(&d, &["github", "pull", "--take-github"]);
    assert!(
        code != Some(0) && said.contains("a merge is in progress"),
        "{said}"
    );
    assert_eq!(fs::read(d.join("a.rs")).unwrap(), b"settled\n");
    assert_eq!(w.at(&d, &["cat", "main", "a.rs"]), "mine\n");
}

/// Uncommitted files that are as the other side has them are only a stopped
/// move where the branch would just move along. In a real merge they are
/// changes like any other.
#[test]
fn g20_a_merge_does_not_take_uncommitted_files_for_its_own() {
    let w = World::new(&[("a.rs", b"a\n")]);
    let d = w.following("mine", false);
    w.at(&d, &["switch", "-c", "x"]);
    put(&d, &[("b.rs", b"b\n")]);
    w.at(&d, &["commit", "-m", "x"]);
    w.at(&d, &["switch", "main"]);
    put(&d, &[("c.rs", b"c\n")]);
    w.at(&d, &["commit", "-m", "mine"]);
    put(&d, &[("b.rs", b"b\n")]);
    let (code, said) = w.go(&d, &["merge", "x"]);
    assert!(code == Some(1) && said.contains("uncommitted"), "{said}");
}

/// A private repository does not come in where our own rules would make its
/// files public: that is a person's to say.
#[test]
fn g21_our_open_rules_do_not_open_a_private_repository() {
    let w = World::new(&[("plan.rs", b"SECRETPLAN\n")]);
    w.hub.make_private("ann/engine");
    let mut login = w.hub.net.sc(&w.top);
    login
        .args(["github", "login", "--with-token"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null());
    let mut login = login.spawn().unwrap();
    use std::io::Write;
    let token = common::hub::TOKEN.as_bytes();
    login.stdin.take().unwrap().write_all(token).unwrap();
    assert!(login.wait().unwrap().success());
    let d = w.fresh("own", false);
    put(&d, &[(".sc-visibility", b"public **\n"), ("a.rs", b"a\n")]);
    w.at(&d, &["commit", "-m", "ours"]);
    let v = w.hub.vault();
    let mut said = String::new();
    for a in [
        &["github", "connect", "ann/engine"][..],
        &["github", "pull"],
    ] {
        let mut c = w.hub.net.sc(&d);
        said += &format!("{:?}\n", run(c.envs(v.clone()).args(a)));
    }
    assert!(said.contains("--as-marked"), "{said}");
    let mut st = vec![d.join(".sc")];
    while let Some(x) = st.pop() {
        for e in fs::read_dir(&x).unwrap().flatten() {
            if e.path().is_dir() {
                st.push(e.path());
            } else {
                let raw = fs::read(e.path()).unwrap();
                assert!(
                    !raw.windows(10).any(|w| w == b"SECRETPLAN"),
                    "{:?}\n{said}",
                    e.path()
                );
            }
        }
    }
}

/// A shared repository with nothing of its own takes what GitHub adds, but
/// not GitHub's rules: what is public here is a person's to say.
#[test]
fn g22_new_rules_from_github_do_not_land_in_the_shared_repository() {
    let w = World::new(&[("a.rs", b"a\n")]);
    let host = w.following("host", true);
    w.theirs(&[("b.rs", b"b\n")], "two");
    w.at(&host, &["github", "pull"]);
    assert!(has(&w, &host, "b.rs"));
    w.theirs(&[(".sc-visibility", b"public **\n# theirs\n")], "rules");
    let (_, said) = w.go(&host, &["github", "pull"]);
    let rules = w.go(&host, &["cat", "main", ".sc-visibility"]).1;
    assert!(!rules.contains("theirs"), "{said}");
    assert!(said.contains(".sc-visibility changed"), "{said}");
}

/// Found in review (RV96-39): a branch with nothing of ours moves along with
/// a rewrite, but not in the middle of a merge: what it is merged into would
/// be another commit.
#[test]
fn g23_no_moving_along_with_a_rewrite_during_a_merge() {
    let w = World::new(&[("a.rs", b"a\n")]);
    let d = w.following("mine", false);
    w.at(&d, &["switch", "-c", "x"]);
    put(&d, &[("a.rs", b"x\n")]);
    w.at(&d, &["commit", "-m", "x"]);
    w.at(&d, &["switch", "main"]);
    w.theirs(&[("a.rs", b"theirs\n")], "two");
    w.at(&d, &["github", "pull"]);
    assert_eq!(w.go(&d, &["merge", "x"]).0, Some(1));
    // Settled on what main has, so no file here is changed.
    w.at(&d, &["resolve", "a.rs", "--take", "ours"]);
    let before = w.at(&d, &["log", "--json"]);
    w.rewrite(&[("b.rs", b"b\n")], "again");
    let (_, said) = w.go(&d, &["github", "pull"]);
    assert_eq!(w.at(&d, &["log", "--json"]), before, "{said}");
    assert!(!d.join("b.rs").exists(), "{said}");
    w.at(&d, &["commit", "-m", "joined"]);
}
