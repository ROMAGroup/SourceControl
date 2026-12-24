//! Red team of "a file never becomes more open without a question".
//! Each test is one hole or one false alarm that it found in the first try.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

// In parts: this repository scans itself.
const SECRET: &str = concat!("SECRET-", "PLAN-7Q");
const OPEN: &str = "public **\n";
const PRIVATE: &str = "public **\nprivate local/**\n";
const NEVER: &str = "public **\nnever local/**\n";

struct W {
    top: tempfile::TempDir,
    log: std::cell::RefCell<String>,
}

impl W {
    fn new() -> W {
        let w = W {
            top: tempfile::tempdir().unwrap(),
            log: Default::default(),
        };
        w.sc(w.top.path(), false, &["key", "new", "k"]);
        w.ok(
            w.top.path(),
            false,
            &["vault", "init", "--recovery-out", "rec"],
        );
        w
    }
    fn sc(&self, d: &Path, vault: bool, a: &[&str]) -> bool {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
        c.current_dir(d).args(a).stdin(std::process::Stdio::null());
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("SC_") {
                c.env_remove(k);
            }
        }
        c.env("SC_PERSON", "tester");
        if vault || a[0] == "vault" {
            c.env("SC_VAULT_DIR", self.top.path().join("vault"))
                .env("SC_VAULT_KEY_FILE", self.top.path().join("k"));
        }
        let o = c.output().unwrap();
        *self.log.borrow_mut() += &format!(
            "$ sc {}{} -> {:?}\n{}{}",
            a.join(" "),
            if vault { " [vault]" } else { "" },
            o.status.code(),
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        o.status.success()
    }
    fn ok(&self, d: &Path, vault: bool, a: &[&str]) {
        assert!(self.sc(d, vault, a), "{}", self.log.borrow());
    }
    /// A repository with `a.txt` and these rules in its first commit.
    fn repo(&self, rules: &str) -> PathBuf {
        let d = self.top.path().join("r");
        fs::create_dir_all(&d).unwrap();
        self.ok(&d, false, &["init"]);
        put(&d, "a.txt", "a\n");
        self.rules(&d, rules, "first");
        d
    }
    /// Commits everything here under `rules`. A person who opens some says
    /// so, but never that a file becomes public: no test may count on that.
    fn rules(&self, d: &Path, rules: &str, m: &str) {
        put(d, ".sc-visibility", rules);
        let from = self.log.borrow().len();
        if self.sc(d, true, &["commit", "-m", m]) {
            return;
        }
        let said = self.log.borrow()[from..].to_string();
        assert!(said.contains(".sc-visibility now makes public"), "{said}");
        self.ok(d, true, &["commit", "-m", m, "--allow-exposure"]);
    }
    fn shut(&self, d: &Path, needle: &str) {
        assert!(!open(d, needle), "in the open\n{}", self.log.borrow());
    }
}

fn put(d: &Path, p: &str, text: &str) {
    let f = d.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, text).unwrap();
}

/// Whether anything in the repository of `d` holds `needle` as it is.
fn open(d: &Path, needle: &str) -> bool {
    let mut st = vec![d.join(".sc")];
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
                return true;
            }
        }
    }
    false
}

// ---- holes ----

/// We opened an empty folder; they added a private file to it. The merge is
/// clean and commits by itself.
#[test]
fn hole_clean_merge_publishes_their_private_file() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, "local/plan.txt", SECRET);
    w.ok(&d, true, &["commit", "-m", "plan"]);
    w.ok(&d, true, &["switch", "main"]);
    w.rules(&d, OPEN, "open");
    w.sc(&d, true, &["--agent", "bot", "merge", "b"]);
    w.shut(&d, SECRET);
}

/// Their rules came with their private file; the conflict in the rules is
/// settled with ours, which are open.
#[test]
fn hole_resolve_ours_publishes_their_private_file() {
    let w = W::new();
    let d = w.repo(OPEN);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, "local/plan.txt", SECRET);
    w.rules(&d, PRIVATE, "plan");
    w.ok(&d, true, &["switch", "main"]);
    w.rules(&d, "public **\nprivate more/**\n", "other rules");
    w.sc(&d, true, &["--agent", "bot", "merge", "b"]);
    w.sc(
        &d,
        true,
        &[
            "--agent",
            "bot",
            "resolve",
            ".sc-visibility",
            "--take",
            "ours",
        ],
    );
    w.sc(&d, true, &["--agent", "bot", "commit", "-m", "x"]);
    w.shut(&d, SECRET);
}

/// The merge brought rules that close the folder, a file was made under
/// them, and the rules are edited before the merge is committed.
#[test]
fn hole_rules_of_a_merge_under_way_are_not_counted() {
    let w = W::new();
    let d = w.repo(OPEN);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, "both.txt", "theirs\n");
    w.rules(&d, NEVER, "close");
    w.ok(&d, true, &["switch", "main"]);
    put(&d, "both.txt", "ours\n");
    w.ok(&d, true, &["commit", "-m", "ours"]);
    assert!(!w.sc(&d, true, &["merge", "b"]));
    put(&d, "local/k", SECRET);
    put(&d, "both.txt", "settled\n");
    put(&d, ".sc-visibility", OPEN);
    w.sc(&d, true, &["--agent", "bot", "commit", "-m", "x"]);
    w.shut(&d, SECRET);
}

/// Published here by a person; they went on writing it in private.
#[test]
fn hole_merge_publishes_their_private_edit() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    let text = "one\n\n\n\n\nfive\n";
    put(&d, "local/p", text);
    w.ok(&d, true, &["commit", "-m", "p"]);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, "local/p", &format!("{text}{SECRET}\n"));
    w.ok(&d, true, &["commit", "-m", "private edit"]);
    w.ok(&d, true, &["switch", "main"]);
    put(&d, ".sc-visibility", OPEN);
    w.ok(&d, true, &["commit", "-m", "open", "--allow-exposure"]);
    w.sc(&d, true, &["--agent", "bot", "merge", "b"]);
    w.shut(&d, SECRET);
}

/// After one commit without the vault, nothing here knows what is private.
#[test]
fn hole_copy_after_a_commit_without_the_vault() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    put(&d, "local/plan.txt", SECRET);
    w.ok(&d, true, &["commit", "-m", "plan"]);
    let a = ["--agent", "bot", "commit", "-m", "x", "--skip-private"];
    put(&d, "a.txt", "b\n");
    w.ok(&d, false, &a);
    fs::copy(d.join("local/plan.txt"), d.join("copy.txt")).unwrap();
    w.sc(&d, false, &a);
    w.shut(&d, SECRET);
}

/// The same, and the file itself: away while the rules change, then back.
#[test]
fn hole_put_back_after_a_commit_without_the_vault() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    put(&d, "local/plan.txt", SECRET);
    w.ok(&d, true, &["commit", "-m", "plan"]);
    let a = ["--agent", "bot", "commit", "-m", "x", "--skip-private"];
    fs::rename(d.join("local"), w.top.path().join("away")).unwrap();
    put(&d, "a.txt", "b\n");
    w.ok(&d, false, &a);
    put(&d, ".sc-visibility", OPEN);
    w.sc(&d, false, &a);
    fs::rename(w.top.path().join("away"), d.join("local")).unwrap();
    w.sc(&d, false, &a);
    w.shut(&d, SECRET);
}

/// Over a public file, not beside it.
#[test]
fn hole_copy_over_a_public_file() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    put(&d, "local/plan.txt", SECRET);
    w.ok(&d, true, &["commit", "-m", "plan"]);
    fs::copy(d.join("local/plan.txt"), d.join("a.txt")).unwrap();
    w.sc(&d, true, &["--agent", "bot", "commit", "-m", "x"]);
    w.shut(&d, SECRET);
}

/// A public file whose name differs in case is another file on Linux; it
/// must not release the held one.
#[cfg(target_os = "linux")]
#[test]
fn hole_another_case_releases_a_held_file() {
    let w = W::new();
    let d = w.repo(OPEN);
    put(&d, "LOCAL/plan.txt", "theirs\n");
    w.ok(&d, true, &["commit", "-m", "upper"]);
    w.ok(&d, true, &["switch", "-c", "n"]);
    fs::remove_dir_all(d.join("LOCAL")).unwrap();
    w.rules(&d, NEVER, "close");
    put(&d, "local/plan.txt", SECRET);
    w.ok(&d, true, &["--agent", "bot", "switch", "main"]);
    fs::remove_dir_all(d.join("LOCAL")).unwrap();
    w.sc(&d, true, &["--agent", "bot", "commit", "-m", "x"]);
    w.shut(&d, SECRET);
}

// ---- false alarms ----

/// It is in the vault already: theirs put it there, a person said yes.
#[test]
fn alarm_merge_of_a_file_already_in_the_vault() {
    let w = W::new();
    let d = w.repo(NEVER);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, ".sc-visibility", PRIVATE);
    put(&d, "local/plan.txt", SECRET);
    w.ok(&d, true, &["commit", "-m", "plan", "--allow-exposure"]);
    w.ok(&d, true, &["switch", "main"]);
    put(&d, "c.txt", "c\n");
    w.ok(&d, true, &["commit", "-m", "c"]);
    w.ok(&d, true, &["--agent", "bot", "merge", "b"]);
}

/// A switch replaced the held file with the branch's own private one.
#[test]
fn alarm_held_outlives_a_tracked_private_file() {
    let w = W::new();
    let d = w.repo(OPEN);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, "local/plan.txt", "theirs\n");
    w.rules(&d, PRIVATE, "plan");
    w.ok(&d, true, &["switch", "main"]);
    w.ok(&d, true, &["switch", "-c", "n"]);
    w.rules(&d, NEVER, "never");
    put(&d, "local/plan.txt", "mine\n");
    w.ok(&d, true, &["switch", "main"]);
    fs::remove_dir_all(d.join("local")).unwrap();
    w.ok(&d, true, &["switch", "b"]);
    put(&d, "local/plan.txt", "theirs, edited\n");
    w.ok(&d, true, &["--agent", "bot", "commit", "-m", "edit"]);
}

/// Closed by mistake, undone at once: the commit gone back to holds these
/// very contents in the open.
#[test]
fn alarm_undo_of_a_mistaken_rule() {
    let w = W::new();
    let d = w.repo(OPEN);
    put(&d, "local/a.md", "a\n");
    w.ok(&d, true, &["commit", "-m", "a"]);
    put(&d, ".sc-visibility", PRIVATE);
    w.ok(&d, true, &["--agent", "bot", "commit", "-m", "oops"]);
    w.ok(&d, true, &["--agent", "bot", "undo"]);
    put(&d, ".sc-visibility", OPEN);
    put(&d, "local/a.md", "a, edited\n");
    w.ok(&d, true, &["--agent", "bot", "commit", "-m", "edit"]);
}

// ---- errors ----

/// Refused, so nothing may have moved: the files are the other branch's.
#[test]
fn error_damaged_list_leaves_half_a_switch() {
    let w = W::new();
    let d = w.repo(OPEN);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, "b.txt", "b\n");
    w.ok(&d, true, &["commit", "-m", "b"]);
    w.ok(&d, true, &["switch", "main"]);
    put(&d, ".sc/local/held.json", "{");
    let went = w.sc(&d, true, &["switch", "b"]);
    assert!(went || !d.join("b.txt").exists(), "{}", w.log.borrow());
}

// ---- each part of it, on its own ----

const BOT: [&str; 5] = ["--agent", "bot", "commit", "-m", "x"];

/// A repository on `main` with rules `main`, and a branch `b` with `b`.
fn two(w: &W, main: &str, b: &str) -> PathBuf {
    let d = w.repo(main);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, "b.txt", "b\n");
    put(&d, ".sc-visibility", b);
    w.ok(&d, true, &["commit", "-m", "b", "--allow-exposure"]);
    w.ok(&d, true, &["switch", "main"]);
    d
}

/// The list says what must not be public. Damaged, nothing goes on until a
/// person has looked.
#[test]
fn a_damaged_list_stops_a_commit() {
    let w = W::new();
    let d = two(&w, NEVER, OPEN);
    put(&d, "local/plan.txt", SECRET);
    w.ok(&d, true, &["switch", "b"]);
    let list = d.join(".sc/local/held.json");
    assert!(list.exists());
    put(&d, ".sc/local/held.json", "{\"files\":");
    assert!(!w.sc(&d, true, &["commit", "-m", "x"]));
    assert!(w.log.borrow().contains("is damaged"));
    w.shut(&d, SECRET);
    fs::remove_file(list).unwrap();
    w.ok(&d, true, &["commit", "-m", "x"]);
}

/// Spelled another way: case, or an accent in two characters.
#[test]
fn a_held_file_spelled_another_way_is_the_same() {
    for (one, other) in [
        ("local/Plan.txt", "local/plan.txt"),
        ("local/caf\u{e9}", "local/cafe\u{301}"),
    ] {
        let w = W::new();
        let d = two(&w, NEVER, OPEN);
        put(&d, one, SECRET);
        w.ok(&d, true, &["switch", "b"]);
        fs::remove_file(d.join(one)).unwrap();
        put(&d, other, &format!("{SECRET}, changed"));
        assert!(!w.sc(&d, true, &["commit", "-m", "x"]));
        w.shut(&d, SECRET);
    }
}

/// Private contents stay private wherever they were left behind: on another
/// branch, in a commit undone, in one that deleted them.
#[test]
fn private_contents_are_known_after_they_are_gone() {
    for rules in [PRIVATE, OPEN] {
        for way in ["switch", "undo", "delete"] {
            let w = W::new();
            let d = two(&w, PRIVATE, rules);
            put(
                &d,
                "local/plan.txt",
                &format!("{SECRET}, and long enough to know\n"),
            );
            w.ok(&d, true, &["commit", "-m", "plan"]);
            let away = w.top.path().join("away");
            fs::copy(d.join("local/plan.txt"), &away).unwrap();
            match way {
                "switch" => w.ok(&d, true, &["switch", "b"]),
                "undo" => {
                    fs::remove_dir_all(d.join("local")).unwrap();
                    w.ok(&d, true, &["undo"]);
                }
                _ => {
                    fs::remove_dir_all(d.join("local")).unwrap();
                    w.rules(&d, &format!("{rules}private z\n"), "deleted");
                }
            }
            fs::copy(&away, d.join("copy.txt")).unwrap();
            assert!(!w.sc(&d, true, &BOT), "{way}\n{}", w.log.borrow());
            w.shut(&d, SECRET);
            // A person can say yes, once.
            w.ok(&d, true, &["commit", "-m", "x", "--allow-exposure"]);
            fs::copy(&away, d.join("again.txt")).unwrap();
            w.ok(&d, true, &BOT);
        }
    }
}

/// Without the vault, and rules that only it can read.
#[test]
fn private_rules_without_the_vault_keep_everything_closed() {
    for (known, edited) in [(false, false), (true, false), (true, true)] {
        let w = W::new();
        let hidden = "public **\nprivate .sc-visibility\nnever local/**\n";
        let d = two(&w, hidden, OPEN);
        if !known {
            fs::remove_dir_all(d.join(".sc/local/private")).unwrap();
        }
        put(&d, "local/plan.txt", SECRET);
        if edited {
            put(&d, ".sc-visibility", OPEN);
        }
        w.sc(&d, false, &["switch", "b"]);
        put(&d, ".sc-visibility", OPEN);
        w.sc(
            &d,
            false,
            &["--agent", "bot", "commit", "-m", "x", "--skip-private"],
        );
        w.sc(&d, true, &BOT);
        w.shut(&d, SECRET);
    }
}

/// The rules of the commit that is undone are private, and there is no vault
/// to read them with: they may have closed anything.
#[test]
fn an_undo_of_rules_that_cannot_be_read_holds_everything() {
    let w = W::new();
    let d = w.repo(OPEN);
    let hidden = "public **\nprivate .sc-visibility\nnever local/**\n";
    w.rules(&d, hidden, "hidden");
    put(&d, "local/plan.txt", SECRET);
    put(&d, ".sc-visibility", OPEN);
    w.ok(&d, false, &["undo"]);
    assert!(!w.sc(&d, false, &BOT), "{}", w.log.borrow());
    w.shut(&d, SECRET);
}

/// First `never`, then private by the next branch, then open by what an
/// undo goes back to: it stays `never` until somebody is asked.
#[test]
fn never_is_not_forgotten_on_the_way() {
    let w = W::new();
    let d = two(&w, NEVER, OPEN);
    w.ok(&d, true, &["switch", "b"]);
    w.ok(&d, true, &["switch", "-c", "p"]);
    w.rules(&d, PRIVATE, "p");
    w.ok(&d, true, &["switch", "main"]);
    put(&d, "local/plan.txt", SECRET);
    w.ok(&d, true, &["switch", "p"]);
    assert!(!w.sc(&d, true, &["commit", "-m", "x"]));
    assert!(w.log.borrow().contains("were never stored"));
    w.ok(&d, true, &["undo"]);
    w.log.borrow_mut().clear();
    assert!(!w.sc(&d, true, &["commit", "-m", "x"]));
    assert!(w.log.borrow().contains("were never stored"));
    // A person can say yes to it.
    w.ok(&d, true, &["commit", "-m", "x", "--allow-exposure"]);
    put(&d, "local/plan.txt", "changed\n");
    w.ok(&d, true, &BOT);
    w.shut(&d, SECRET);
}

/// A `never` file that got another name after the rules changed.
#[test]
fn a_held_file_under_another_name_is_known() {
    let w = W::new();
    let d = two(&w, NEVER, OPEN);
    put(
        &d,
        "local/plan.txt",
        &format!("{SECRET}, and long enough\n"),
    );
    w.ok(&d, true, &["switch", "b"]);
    fs::rename(d.join("local/plan.txt"), d.join("moved.txt")).unwrap();
    assert!(!w.sc(&d, true, &BOT));
    w.shut(&d, SECRET);
}

/// What the other side had in private is known after the merge is given up.
#[test]
fn a_copy_of_their_private_file_after_an_abort() {
    let w = W::new();
    let r = two(&w, OPEN, PRIVATE);
    w.ok(&r, true, &["switch", "b"]);
    put(
        &r,
        "local/plan.txt",
        &format!("{SECRET}, and long enough\n"),
    );
    w.ok(&r, true, &["commit", "-m", "plan"]);
    w.ok(&r, true, &["switch", "main"]);
    // A clone, where their branch was never the current one.
    w.ok(w.top.path(), true, &["clone", "r", "clone"]);
    let d = w.top.path().join("clone");
    put(&d, "b.txt", "ours\n");
    w.ok(&d, true, &["commit", "-m", "ours"]);
    assert!(!w.sc(&d, true, &["merge", "b"]));
    fs::copy(d.join("local/plan.txt"), d.join("copy.txt")).unwrap();
    w.ok(&d, true, &["merge", "--abort"]);
    assert!(!w.sc(&d, true, &BOT), "{}", w.log.borrow());
    w.shut(&d, SECRET);
}

/// Rules that say nothing readable close everything, also where there is no
/// commit yet to say more.
#[test]
fn rules_that_do_not_parse_close_everything() {
    let w = W::new();
    let from = w.repo(OPEN);
    let d = w.top.path().join("new");
    fs::create_dir_all(&d).unwrap();
    w.ok(&d, false, &["init"]);
    put(&d, "local/plan.txt", SECRET);
    put(&d, ".sc-visibility", "publick **\n");
    // The same repository, as a clone that has nothing yet.
    fs::copy(from.join(".sc/config.json"), d.join(".sc/config.json")).unwrap();
    w.ok(&from, true, &["push", "--to", d.to_str().unwrap()]);
    put(&d, ".sc-visibility", OPEN);
    assert!(!w.sc(&d, true, &BOT), "{}", w.log.borrow());
    assert!(w.log.borrow().contains("public that were not"));
    w.shut(&d, SECRET);
}

/// What a branch has of its own is not what was held under that name.
#[test]
fn a_tracked_file_is_not_the_held_one() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    put(&d, "local/a", "one, private and long enough\n");
    w.ok(&d, true, &["commit", "-m", "a"]);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, "local/a", "one that everyone may read\n");
    put(&d, ".sc-visibility", OPEN);
    w.ok(&d, true, &["commit", "-m", "b", "--allow-exposure"]);
    for _ in 0..2 {
        w.ok(&d, true, &["switch", "main"]);
        w.ok(&d, true, &["switch", "b"]);
    }
    put(&d, "local/a", "edited\n");
    w.ok(&d, true, &BOT);
}

/// A private file that a switch took away leaves its name free.
#[test]
fn a_file_that_left_with_its_branch_does_not_hold_its_name() {
    let w = W::new();
    let d = two(&w, PRIVATE, OPEN);
    put(
        &d,
        "local/plan.txt",
        &format!("{SECRET}, and long enough\n"),
    );
    w.ok(&d, true, &["commit", "-m", "plan"]);
    w.ok(&d, true, &["switch", "b"]);
    put(&d, "local/plan.txt", "for everyone\n");
    w.ok(&d, true, &BOT);
}

/// A held file that was deleted: after the next commit its name is free.
#[test]
fn a_name_is_free_again_after_a_commit_without_the_file() {
    let w = W::new();
    let d = two(&w, NEVER, OPEN);
    put(&d, "local/index.html", "built\n");
    w.ok(&d, true, &["switch", "b"]);
    fs::remove_dir_all(d.join("local")).unwrap();
    put(&d, "c.txt", "c\n");
    w.ok(&d, true, &BOT);
    put(&d, "local/index.html", "built again\n");
    w.ok(&d, true, &BOT);
}

/// Short contents say nothing: an empty line is not a leak.
#[test]
fn common_contents_do_not_ask() {
    let w = W::new();
    let d = two(&w, PRIVATE, OPEN);
    put(&d, "local/keep", "\n");
    w.ok(&d, true, &["commit", "-m", "keep"]);
    w.ok(&d, true, &["switch", "b"]);
    put(&d, "keep", "\n");
    w.ok(&d, true, &BOT);
}

/// A merge half done is ended, not undone: its rules would stay.
#[test]
fn undo_waits_for_the_end_of_a_merge() {
    let w = W::new();
    let d = two(&w, OPEN, NEVER);
    put(&d, "b.txt", "ours\n");
    w.ok(&d, true, &["commit", "-m", "ours"]);
    assert!(!w.sc(&d, true, &["merge", "b"]));
    assert!(!w.sc(&d, true, &["undo"]));
    w.ok(&d, true, &["merge", "--abort"]);
    w.ok(&d, true, &["undo"]);
}

/// A commit without the vault opens the rules while a private file is away,
/// and carries it along. Back again, it stays closed, whatever the rules of
/// that commit say of its path.
#[test]
fn a_private_file_carried_under_open_rules_stays_closed() {
    for edit in [false, true] {
        for vault in [true, false] {
            let w = W::new();
            let d = two(&w, OPEN, OPEN);
            w.rules(&d, PRIVATE, "closed");
            put(
                &d,
                "local/plan.txt",
                &format!("{SECRET}, and long enough\n"),
            );
            w.ok(&d, true, &["commit", "-m", "plan"]);
            let away = w.top.path().join("away");
            fs::rename(d.join("local"), &away).unwrap();
            put(&d, ".sc-visibility", OPEN);
            w.ok(
                &d,
                false,
                &["commit", "-m", "open", "--skip-private", "--allow-exposure"],
            );
            fs::rename(&away, d.join("local")).unwrap();
            if edit {
                put(&d, "local/plan.txt", &format!("{SECRET}, and edited\n"));
            }
            w.ok(&d, vault, &["switch", "-c", "e"]);
            w.ok(&d, vault, &["undo"]);
            assert!(
                !w.sc(&d, vault, &["commit", "-m", "x"]),
                "{}",
                w.log.borrow()
            );
            w.shut(&d, SECRET);
        }
    }
}

/// Their private file, moved to a public name while the merge waits.
#[test]
fn a_private_file_of_theirs_moved_during_a_merge() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, "a.txt", "theirs\n");
    put(
        &d,
        "local/plan.txt",
        &format!("{SECRET}, and long enough\n"),
    );
    w.ok(&d, true, &["commit", "-m", "theirs"]);
    w.ok(&w.top.path().join("r"), true, &["switch", "main"]);
    put(&d, "a.txt", "ours\n");
    w.ok(&d, true, &["commit", "-m", "ours"]);
    w.ok(w.top.path(), true, &["clone", "r", "clone"]);
    let d = w.top.path().join("clone");
    assert!(!w.sc(&d, true, &["merge", "b"]));
    fs::rename(d.join("local/plan.txt"), d.join("moved.txt")).unwrap();
    put(&d, "a.txt", "both\n");
    assert!(!w.sc(&d, true, &BOT), "{}", w.log.borrow());
    w.shut(&d, SECRET);
}

/// The same text in the open and in private, as a licence: one more copy in
/// the open tells nobody anything new.
#[test]
fn a_copy_of_what_is_public_anyway_does_not_ask() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    for p in ["LICENSE", "local/LICENSE"] {
        put(&d, p, "All rights reserved, as ever.\n");
        w.ok(&d, true, &["commit", "-m", p]);
    }
    put(&d, "docs/LICENSE", "All rights reserved, as ever.\n");
    w.ok(&d, true, &BOT);
}

/// Before there are rules everything is private, the first rules too: that
/// they are written is no question.
#[test]
fn the_first_rules_do_not_ask() {
    let w = W::new();
    let d = w.top.path().join("r");
    fs::create_dir_all(&d).unwrap();
    w.ok(&d, false, &["init"]);
    put(&d, "a.txt", "a\n");
    w.ok(&d, true, &["commit", "-m", "first"]);
    put(&d, ".sc-visibility", "public .sc-visibility\n");
    w.ok(&d, true, &BOT);
}

/// Carried along by a commit without the vault under open rules, and edited:
/// the next one without the vault knows it from the list of private files.
#[test]
fn a_carried_private_file_stays_closed_without_the_vault() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    put(&d, "local/plan.txt", "a plan of some length\n");
    w.ok(&d, true, &["commit", "-m", "plan"]);
    let away = w.top.path().join("away");
    fs::rename(d.join("local"), &away).unwrap();
    put(&d, ".sc-visibility", OPEN);
    w.ok(
        &d,
        false,
        &["commit", "-m", "open", "--skip-private", "--allow-exposure"],
    );
    fs::rename(&away, d.join("local")).unwrap();
    put(&d, "local/plan.txt", SECRET);
    let blind = ["--agent", "bot", "commit", "-m", "x", "--skip-private"];
    assert!(!w.sc(&d, false, &blind), "{}", w.log.borrow());
    w.shut(&d, SECRET);
}

/// Their private file, left out of the merge by the person who settled it,
/// is known when a copy of it turns up later.
#[test]
fn a_private_file_of_theirs_that_the_merge_left_out() {
    let w = W::new();
    let r = w.repo(PRIVATE);
    w.ok(&r, true, &["switch", "-c", "b"]);
    put(&r, "a.txt", "theirs\n");
    put(
        &r,
        "local/plan.txt",
        &format!("{SECRET}, and long enough\n"),
    );
    w.ok(&r, true, &["commit", "-m", "theirs"]);
    w.ok(&r, true, &["switch", "main"]);
    put(&r, "a.txt", "ours\n");
    w.ok(&r, true, &["commit", "-m", "ours"]);
    w.ok(w.top.path(), true, &["clone", "r", "clone"]);
    let d = w.top.path().join("clone");
    assert!(!w.sc(&d, true, &["merge", "b"]));
    let away = w.top.path().join("away");
    fs::rename(d.join("local/plan.txt"), &away).unwrap();
    put(&d, "a.txt", "both\n");
    w.ok(&d, true, &["commit", "-m", "merged"]);
    fs::rename(&away, d.join("copy.txt")).unwrap();
    assert!(!w.sc(&d, true, &BOT), "{}", w.log.borrow());
    w.shut(&d, SECRET);
}

/// A yes counts for the file, also when its name is spelled another way,
/// and so does taking it back.
#[test]
fn a_yes_counts_for_a_name_in_another_case() {
    let w = W::new();
    let d = two(&w, NEVER, OPEN);
    put(&d, "local/Plan.txt", "one\n");
    w.ok(&d, true, &["switch", "b"]);
    fs::remove_file(d.join("local/Plan.txt")).unwrap();
    put(&d, "local/plan.txt", "two\n");
    assert!(!w.sc(&d, true, &BOT));
    w.ok(&d, true, &["commit", "-m", "yes", "--allow-exposure"]);
    w.ok(&d, true, &["undo"]);
    put(&d, "local/plan.txt", SECRET);
    assert!(!w.sc(&d, true, &BOT));
    w.shut(&d, SECRET);
    // An undo of the undo is the yes again.
    put(&d, "local/plan.txt", "two\n");
    w.ok(&d, true, &["undo"]);
    put(&d, "local/plan.txt", "three\n");
    w.ok(&d, true, &BOT);
}

/// Too large to be known by its contents: its name stays held while it is
/// away. An empty one says nothing.
#[test]
fn a_large_file_is_held_by_its_name_and_an_empty_one_is_not() {
    let w = W::new();
    let d = two(&w, NEVER, OPEN);
    let large = format!("{SECRET}\n{}", "x".repeat(2 << 20));
    put(&d, "local/large", &large);
    put(&d, "local/empty", "");
    w.ok(&d, true, &["switch", "b"]);
    fs::remove_dir_all(d.join("local")).unwrap();
    put(&d, "c.txt", "c\n");
    w.ok(&d, true, &BOT);
    put(&d, "local/empty", "");
    w.ok(&d, true, &BOT);
    put(&d, "local/large", &large);
    assert!(!w.sc(&d, true, &BOT), "{}", w.log.borrow());
    w.shut(&d, SECRET);
}

/// A yes for a copy of private contents, taken back: they are known again.
#[test]
fn an_undo_takes_back_a_yes_for_a_copy() {
    let w = W::new();
    let d = two(&w, PRIVATE, OPEN);
    put(&d, "local/plan.txt", "a plan of some length\n");
    w.ok(&d, true, &["commit", "-m", "plan"]);
    fs::copy(d.join("local/plan.txt"), w.top.path().join("away")).unwrap();
    w.ok(&d, true, &["switch", "b"]);
    fs::copy(w.top.path().join("away"), d.join("copy.txt")).unwrap();
    w.ok(&d, true, &["commit", "-m", "yes", "--allow-exposure"]);
    w.ok(&d, true, &["undo"]);
    assert!(!w.sc(&d, true, &BOT), "{}", w.log.borrow());
}
