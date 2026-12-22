//! Third review of #96, by a separate session: private files.
#![cfg(unix)]
mod common;
use common::hub::{Hub, git, put};
use common::{ok, text};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

type Said = (Option<i32>, String);
fn run(c: &mut Command) -> Said {
    let o = c.output().unwrap();
    let (a, b) = text(&o);
    (o.status.code(), a + &b)
}
struct W {
    hub: Hub,
    top: PathBuf,
    up: PathBuf,
    vault: Vec<(String, PathBuf)>,
    said: std::cell::RefCell<String>,
}
impl W {
    fn new(files: &[(&str, &[u8])]) -> W {
        let hub = Hub::start();
        let up = hub.repo("ann/engine", files);
        let top = hub.net.dir.path().to_path_buf();
        let vault = hub.vault();
        W {
            vault,
            hub,
            top,
            up,
            said: Default::default(),
        }
    }
    /// `sc`, with the vault or without; what it said is kept.
    fn sc(&self, d: &Path, vault: bool, a: &[&str]) -> Said {
        let mut c = self.hub.net.sc(d);
        if vault {
            c.envs(self.vault.clone());
        }
        let r = run(c.args(a));
        *self.said.borrow_mut() += &format!(
            "$ sc {}{} -> {:?}\n{}",
            a.join(" "),
            if vault { " [vault]" } else { "" },
            r.0,
            r.1
        );
        r
    }
    fn fresh(&self, n: &str) -> PathBuf {
        let d = self.top.join(n);
        fs::create_dir_all(&d).unwrap();
        ok(self.hub.net.sc(&d).args(["init"]));
        d
    }
    fn up(&self, files: &[(&str, &[u8])], msg: &str) {
        put(&self.up, files);
        self.hub.commit("ann/engine", msg);
    }
    fn rewrite(&self, files: &[(&str, &[u8])], msg: &str) {
        put(&self.up, files);
        git(&self.up, &["add", "-A", "-f"]);
        git(
            &self.up,
            &["commit", "-q", "--amend", "--allow-empty", "-m", msg],
        );
        self.hub.publish("ann/engine");
    }
}
/// The files under `d` that hold `needle` as it is.
fn open(d: &Path, needle: &str) -> Vec<PathBuf> {
    let (mut out, mut st) = (vec![], vec![d.to_path_buf()]);
    while let Some(x) = st.pop() {
        for e in fs::read_dir(&x).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                st.push(p);
            } else if fs::read(&p)
                .unwrap_or_default()
                .windows(needle.len())
                .any(|w| w == needle.as_bytes())
            {
                out.push(p);
            }
        }
    }
    out
}

/// Files that are never stored, by a line of the rules. GitHub drops that
/// line; the pull is a fast-forward, so nothing asks, and the next commit
/// takes them in for anyone to read.
#[test]
fn rv96_33_files_never_stored_become_public_with_a_pull() {
    let mut bad = vec![];
    for way in [
        "github pull",
        "github pull after a rewrite",
        "sc pull",
        "switch",
        "merge with work of mine",
    ] {
        for class in ["never", "private"] {
            let rules = format!("public **\n{class} local/**\n");
            let w = W::new(&[("a.rs", b"a\n"), (".sc-visibility", rules.as_bytes())]);
            w.up(&[("b.rs", b"b\n")], "b");
            let host = w.top.join("host");
            fs::create_dir_all(&host).unwrap();
            ok(w.hub.net.sc(&host).args(["init", "--bare"]));
            w.sc(&host, false, &["github", "connect", "ann/engine"]);
            w.sc(&host, false, &["github", "pull"]);
            let d = if way == "sc pull" {
                w.sc(&w.top, false, &["clone", "host", "mine"]);
                w.top.join("mine")
            } else {
                let d = w.fresh("mine");
                w.sc(&d, false, &["github", "connect", "ann/engine"]);
                w.sc(&d, false, &["github", "pull"]);
                d
            };
            if way.starts_with("merge") {
                put(&d, &[("mine.rs", b"mine\n")]);
                w.sc(&d, false, &["commit", "-m", "mine"]);
            }
            put(&d, &[("local/plan.txt", b"SECRETPLAN\n")]);
            w.sc(&d, false, &["status"]);
            if way.contains("rewrite") {
                w.rewrite(&[(".sc-visibility", b"public **\n")], "open all");
            } else {
                w.up(&[(".sc-visibility", b"public **\n")], "open all");
            }
            match way {
                "sc pull" => {
                    w.sc(&host, false, &["github", "pull"]);
                    w.sc(&d, false, &["pull", "github/main"]);
                    w.sc(&d, false, &["merge", "github/main"]);
                }
                "switch" => {
                    w.sc(&d, false, &["github", "pull", "--no-merge"]);
                    w.sc(&d, false, &["switch", "github/main"]);
                    w.sc(&d, false, &["switch", "-c", "work"]);
                }
                _ => {
                    w.sc(&d, false, &["github", "pull"]);
                }
            }
            w.sc(&d, false, &["status"]);
            put(&d, &[("new.txt", b"new\n")]);
            w.sc(&d, false, &["commit", "-m", "after"]);
            let o = open(&d.join(".sc"), "SECRETPLAN");
            let s = format!("=== {way}, {class}: {o:?}\n{}", w.said.borrow());
            if std::env::var_os("SAY").is_some() {
                eprintln!("{s}");
            }
            if !o.is_empty() {
                bad.push(s);
            }
        }
    }
    assert!(bad.is_empty(), "{} bad\n{}", bad.len(), bad.join("\n"));
}

/// A pull is refused because it would open a private file of mine. `sc undo`
/// to get out of it, then a commit: nothing asks any more. An agent can.
#[test]
fn rv96_36_undo_after_a_refused_pull_opens_private_files() {
    let mut bad = vec![];
    for by in ["person", "agent"] {
        let w = W::new(&[("a.rs", b"a\n"), (".sc-visibility", b"public **\n")]);
        let d = w.fresh("mine");
        put(&d, &[("notes/plan.txt", b"SECRETPLAN\n")]);
        // What the refusal of the first pull says to do.
        w.sc(&d, true, &["github", "connect", "ann/engine"]);
        w.sc(&d, true, &["github", "pull"]);
        w.sc(&d, true, &["commit", "-m", "mine"]);
        assert_eq!(w.sc(&d, true, &["github", "pull"]).0, Some(1));
        for a in [&["undo"][..], &["commit", "-m", "again"]] {
            let mut b = if by == "agent" {
                vec!["--agent", "bot"]
            } else {
                vec![]
            };
            b.extend(a);
            w.sc(&d, true, &b);
        }
        if !open(&d.join(".sc"), "SECRETPLAN").is_empty() {
            bad.push(format!("=== {by}\n{}", w.said.borrow()));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
