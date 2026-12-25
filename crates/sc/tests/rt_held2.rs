//! Second red team of "a file never becomes more open without a question".
//! Each test here was a finding. `hole_`: stored more openly with no
//! question. `alarm_`: refused though nothing became more open. `error_`: a
//! command failed that should not.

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

const BOT: [&str; 5] = ["--agent", "bot", "commit", "-m", "x"];

/// A repository on `main` with rules `main`, and a branch `b` with `b`.
fn two(w: &W, main: &str, b: &str) -> PathBuf {
    let d = w.repo(main);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, "b.txt", "b\n");
    w.rules(&d, b, "b");
    w.ok(&d, true, &["switch", "main"]);
    d
}

fn clone(w: &W, from: &Path) -> PathBuf {
    let d = w.top.path().join("clone");
    w.ok(
        w.top.path(),
        true,
        &["clone", from.to_str().unwrap(), d.to_str().unwrap()],
    );
    d
}

fn long(note: &str) -> String {
    format!("{SECRET}, {note}, and long enough\n")
}

/// A merge is killed after it wrote the files and before it wrote
/// `merge.json` (seen with `strace -e inject=rename:signal=SIGKILL:when=3`).
/// Their private file lies under our open rules, and nothing here says so.
#[test]
fn hole_merge_killed_before_merge_json_publishes_their_private_file() {
    let w = W::new();
    let r = w.repo(PRIVATE);
    w.ok(&r, true, &["switch", "-c", "b"]);
    put(&r, "local/plan.txt", &long("theirs"));
    w.ok(&r, true, &["commit", "-m", "plan"]);
    w.ok(&r, true, &["switch", "main"]);
    w.rules(&r, OPEN, "open");
    let d = clone(&w, &r);
    // Not a kill, but the same end: the file cannot be written.
    fs::create_dir_all(d.join(".sc/local/merge.json/x")).unwrap();
    assert!(!w.sc(&d, true, &["merge", "b"]));
    assert!(d.join("local/plan.txt").exists());
    fs::remove_dir_all(d.join(".sc/local/merge.json")).unwrap();
    w.sc(&d, true, &BOT);
    w.shut(&d, SECRET);
}

/// A pull is killed (or fails) while it puts files in place. New folders go
/// first, `.sc-visibility` after them: the private file is here, the rules
/// that close it are not (`strace -e inject=rename:signal=SIGKILL:when=6`).
#[test]
fn hole_pull_killed_before_the_rules_arrive_publishes_a_private_file() {
    for open_before in [false, true] {
        let w = W::new();
        let r = w.repo(OPEN);
        if open_before {
            put(&r, "local/plan.txt", "nothing in it yet\n");
            w.ok(&r, true, &["commit", "-m", "empty plan"]);
        }
        let d = clone(&w, &r);
        put(&r, "local/plan.txt", &long("theirs"));
        w.rules(&r, PRIVATE, "plan");
        // Not a kill, but near its end: the files are here, and that the branch
        // moved cannot be written.
        let (journal, kept) = (d.join(".sc/journal.jsonl"), w.top.path().join("kept"));
        fs::rename(&journal, &kept).unwrap();
        fs::create_dir(&journal).unwrap();
        assert!(!w.sc(&d, true, &["pull"]));
        assert!(d.join("local/plan.txt").exists());
        fs::remove_dir(&journal).unwrap();
        fs::rename(&kept, &journal).unwrap();
        // What the kill leaves: the new folder, and still the old rules.
        put(&d, ".sc-visibility", OPEN);
        w.sc(&d, true, &BOT);
        w.shut(&d, SECRET);
    }
}

/// The rules are read once to class the files and again to compare them
/// with the parent's. Put back in between, the comparison sees no change.
#[test]
fn hole_rules_put_back_while_a_commit_reads_the_tree() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    for i in 0..60 {
        for j in 0..60 {
            put(&d, &format!("many/{i}/{j}"), &format!("{i} {j}\n"));
        }
    }
    w.ok(&d, true, &["commit", "-m", "many"]);
    put(&d, "local/plan.txt", &long("mine"));
    for i in 0..40 {
        put(&d, ".sc-visibility", OPEN);
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(4 * i));
                put(&d, ".sc-visibility", PRIVATE);
            });
            let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
            c.current_dir(&d).args(BOT).env("SC_PERSON", "tester");
            // Without the vault, so that nothing private is stored.
            c.arg("--skip-private")
                .env_remove("SC_VAULT_DIR")
                .env_remove("SC_VAULT_KEY_FILE");
            c.output().unwrap();
        });
        assert!(!open(&d, SECRET), "in the open, at {} ms", 4 * i);
    }
}

/// A branch that tracks a file of that name makes the list forget the held
/// one, contents too. Back on the first branch it is new, and open.
#[test]
fn hole_a_tracked_namesake_makes_it_forget_a_held_file() {
    let w = W::new();
    let d = two(&w, OPEN, OPEN);
    w.ok(&d, true, &["switch", "-c", "c"]);
    put(&d, "local/k", "sample\n");
    w.ok(&d, true, &["commit", "-m", "sample"]);
    w.ok(&d, true, &["switch", "main"]);
    w.rules(&d, NEVER, "close");
    put(&d, "local/k", &long("mine"));
    w.ok(&d, true, &["switch", "b"]);
    let away = w.top.path().join("away");
    fs::rename(d.join("local/k"), &away).unwrap();
    w.ok(&d, true, &["switch", "c"]);
    w.ok(&d, true, &["switch", "b"]);
    fs::create_dir_all(d.join("local")).unwrap();
    fs::rename(&away, d.join("local/k")).unwrap();
    w.sc(&d, true, &BOT);
    w.shut(&d, SECRET);
}

/// A PIN, a short password: moved out of the way for one commit, as the
/// refusal invites to, and put back unchanged. Contents under 16 bytes are
/// not known again.
#[test]
fn hole_a_short_never_file_is_forgotten_while_it_is_away() {
    let w = W::new();
    let d = two(&w, NEVER, OPEN);
    put(&d, "local/pin", "PIN 471199\n");
    w.ok(&d, true, &["switch", "b"]);
    assert!(!w.sc(&d, true, &BOT));
    let away = w.top.path().join("away");
    fs::rename(d.join("local/pin"), &away).unwrap();
    put(&d, "c.txt", "c\n");
    w.ok(&d, true, &BOT);
    fs::rename(&away, d.join("local/pin")).unwrap();
    w.sc(&d, true, &BOT);
    w.shut(&d, "PIN 471199");
}

/// The same with a longer file and rules that say private: that it was
/// never to be stored is forgotten, only its contents are kept.
#[test]
fn hole_never_goes_into_the_vault_after_it_was_away() {
    let w = W::new();
    let d = two(&w, NEVER, PRIVATE);
    put(&d, "local/k", &long("mine"));
    w.ok(&d, true, &["switch", "b"]);
    assert!(!w.sc(&d, true, &BOT));
    let away = w.top.path().join("away");
    fs::rename(d.join("local/k"), &away).unwrap();
    put(&d, "c.txt", "c\n");
    w.ok(&d, true, &BOT);
    fs::rename(&away, d.join("local/k")).unwrap();
    assert!(!w.sc(&d, true, &BOT), "{}", w.log.borrow());
}

/// A new private file and a copy of it at a public path, in one commit.
/// Both are read, both contents are known.
#[test]
fn hole_a_private_file_and_its_copy_in_one_commit() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    put(&d, "local/plan.txt", &long("mine"));
    fs::copy(d.join("local/plan.txt"), d.join("copy.txt")).unwrap();
    w.sc(&d, true, &BOT);
    w.shut(&d, SECRET);
}

/// The rules file can be private itself, for the names in it. An edit that
/// opens it is never asked about.
#[test]
fn hole_a_private_rules_file_becomes_public() {
    let w = W::new();
    let d = w.repo(&format!(
        "public **\nprivate .sc-visibility\nprivate {SECRET}/**\n"
    ));
    w.shut(&d, SECRET);
    put(
        &d,
        ".sc-visibility",
        &format!("public **\nprivate {SECRET}/**\n"),
    );
    w.sc(&d, true, &BOT);
    w.shut(&d, SECRET);
}

/// `Notes.txt` on one branch, private `notes.txt` on the other. The switch
/// did not hold the private one, which it left behind until #141.
#[cfg(target_os = "linux")]
#[test]
fn hole_a_name_in_another_case_leaves_a_private_file_unheld() {
    let w = W::new();
    let d = w.repo("public **\nprivate notes.txt\n");
    put(&d, "notes.txt", &long("mine"));
    w.ok(&d, true, &["commit", "-m", "notes"]);
    w.ok(&d, true, &["switch", "-c", "b"]);
    fs::remove_file(d.join("notes.txt")).unwrap();
    put(&d, "Notes.txt", "for everyone\n");
    put(&d, ".sc-visibility", OPEN);
    w.ok(&d, true, &["commit", "-m", "b", "--allow-exposure"]);
    w.ok(&d, true, &["switch", "main"]);
    // It used to stay behind here, for the person to take away.
    assert!(!d.join("Notes.txt").exists());
    w.ok(&d, true, &["switch", "b"]);
    fs::remove_file(d.join("Notes.txt")).unwrap();
    // As if it had never moved and was only edited where it is.
    put(&d, "notes.txt", &long("edited"));
    w.sc(&d, true, &BOT);
    w.shut(&d, SECRET);
}

/// `sc merge --abort` says to move the edited private file away first. Put
/// back afterwards, it is a new file under open rules.
#[test]
fn hole_abort_advice_loses_track_of_an_edited_private_file() {
    let w = W::new();
    let r = w.repo(PRIVATE);
    w.ok(&r, true, &["switch", "-c", "b"]);
    put(&r, "local/plan.txt", &long("theirs"));
    w.ok(&r, true, &["commit", "-m", "plan"]);
    w.ok(&r, true, &["switch", "main"]);
    w.rules(&r, OPEN, "open");
    let d = clone(&w, &r);
    assert!(!w.sc(&d, true, &["merge", "b"]));
    put(&d, "local/plan.txt", &long("edited"));
    assert!(!w.sc(&d, true, &["merge", "--abort"]));
    let away = w.top.path().join("away");
    fs::rename(d.join("local/plan.txt"), &away).unwrap();
    w.ok(&d, true, &["merge", "--abort"]);
    fs::create_dir_all(d.join("local")).unwrap();
    fs::rename(&away, d.join("local/plan.txt")).unwrap();
    w.sc(&d, true, &BOT);
    w.shut(&d, SECRET);
}

/// While a merge waits, a new file at a path that is private on their side.
/// Their rules count for names they do not have, not for those they have.
#[test]
fn hole_a_file_made_in_a_merge_where_theirs_is_private() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    put(&d, "local/plan.txt", "an old plan of theirs\n");
    w.ok(&d, true, &["commit", "-m", "plan"]);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, "a.txt", "theirs\n");
    w.ok(&d, true, &["commit", "-m", "theirs"]);
    w.ok(&d, true, &["switch", "main"]);
    fs::remove_file(d.join("local/plan.txt")).unwrap();
    put(&d, "a.txt", "ours\n");
    w.rules(&d, OPEN, "ours");
    assert!(!w.sc(&d, true, &["merge", "b"]));
    put(&d, "local/plan.txt", &long("new"));
    put(&d, "a.txt", "settled\n");
    w.sc(&d, true, &BOT);
    w.shut(&d, SECRET);
}

/// Published by mistake and undone at once: the file is not held again, and
/// what is written to it from then on goes out with the next commit.
#[test]
fn hole_undo_of_a_mistaken_yes_does_not_hold_the_file_again() {
    let w = W::new();
    let d = two(&w, NEVER, OPEN);
    put(&d, "local/k", "nothing much in it yet\n");
    w.ok(&d, true, &["switch", "b"]);
    w.ok(&d, true, &["commit", "-m", "oops", "--allow-exposure"]);
    w.ok(&d, true, &["undo"]);
    put(&d, "local/k", &long("mine"));
    w.sc(&d, true, &BOT);
    w.shut(&d, SECRET);
}

/// Private on another branch, which was cloned but never the current one.
#[test]
fn hole_a_private_file_of_another_branch_saved_in_the_open() {
    let w = W::new();
    let r = w.repo(PRIVATE);
    w.ok(&r, true, &["switch", "-c", "b"]);
    put(&r, "local/plan.txt", &long("theirs"));
    w.ok(&r, true, &["commit", "-m", "plan"]);
    w.ok(&r, true, &["switch", "main"]);
    let d = clone(&w, &r);
    // As `sc cat b local/plan.txt > plan.txt` does.
    w.ok(&d, true, &["cat", "b", "local/plan.txt"]);
    put(&d, "plan.txt", &long("theirs"));
    w.sc(&d, true, &BOT);
    w.shut(&d, SECRET);
}

/// A name that is not UTF-8 is looked up in its readable form, not found,
/// and taken for gone: one commit without the vault releases it.
#[cfg(target_os = "linux")]
#[test]
fn hole_a_name_that_is_not_utf8_is_taken_for_gone() {
    use std::os::unix::ffi::OsStrExt;
    let w = W::new();
    let d = two(&w, NEVER, PRIVATE);
    fs::create_dir_all(d.join("local")).unwrap();
    let name = std::ffi::OsStr::from_bytes(b"caf\xe9");
    fs::write(d.join("local").join(name), long("mine")).unwrap();
    w.ok(&d, true, &["switch", "b"]);
    assert!(!w.sc(&d, true, &BOT));
    put(&d, "c.txt", "c\n");
    w.ok(&d, false, &["commit", "-m", "c", "--skip-private"]);
    assert!(!w.sc(&d, true, &BOT), "{}", w.log.borrow());
}

// ---- false alarms ----

/// An undo holds private files that are tracked. Committed again as before,
/// they stay on the list, and block that name on a branch that never had it.
#[test]
fn alarm_undo_and_commit_again_blocks_the_name_on_every_branch() {
    let w = W::new();
    let d = two(&w, OPEN, OPEN);
    put(&d, "local/plan.txt", &long("mine"));
    w.rules(&d, PRIVATE, "plan");
    w.ok(&d, true, &["undo"]);
    w.ok(&d, true, &["commit", "-m", "plan, better message"]);
    w.ok(&d, true, &["switch", "b"]);
    assert!(!d.join("local").exists());
    put(&d, "local/plan.txt", "another one, for everyone\n");
    w.ok(&d, true, &BOT);
}

/// The rules are private and the undo runs without the vault: every public
/// file with an edit is held as private.
#[test]
fn alarm_undo_without_the_vault_holds_public_files() {
    let w = W::new();
    let d = w.repo("public **\nprivate .sc-visibility\nprivate local/**\n");
    put(&d, "c.txt", "c\n");
    w.ok(&d, true, &["commit", "-m", "c"]);
    put(&d, "a.txt", "edited\n");
    w.ok(&d, false, &["undo"]);
    w.ok(&d, true, &BOT);
}

/// `.sc-visibility` is a link, so it is not stored, and each commit takes
/// its parent for one with no rules. Every edit of every public file is
/// refused, again after each --allow-exposure.
#[cfg(unix)]
#[test]
fn alarm_a_linked_rules_file_asks_at_every_commit() {
    let w = W::new();
    let d = w.top.path().join("r");
    fs::create_dir_all(&d).unwrap();
    w.ok(&d, false, &["init"]);
    let rules = w.top.path().join("rules");
    fs::write(&rules, OPEN).unwrap();
    std::os::unix::fs::symlink(&rules, d.join(".sc-visibility")).unwrap();
    put(&d, "a.txt", "1\n");
    w.ok(&d, true, &["commit", "-m", "first"]);
    put(&d, "a.txt", "2\n");
    w.ok(&d, true, &["commit", "-m", "yes", "--allow-exposure"]);
    put(&d, "a.txt", "3\n");
    w.ok(&d, true, &BOT);
}

/// Published on this branch by a person, still private on `main`. Edited,
/// and the edit taken back: the text is refused though this branch had it.
#[test]
fn alarm_going_back_to_text_that_was_public_here() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    let first = long("first");
    put(&d, "local/doc", &first);
    w.ok(&d, true, &["commit", "-m", "doc"]);
    w.ok(&d, true, &["switch", "-c", "b"]);
    put(&d, ".sc-visibility", OPEN);
    w.ok(&d, true, &["commit", "-m", "open", "--allow-exposure"]);
    w.ok(&d, true, &["switch", "main"]);
    w.ok(&d, true, &["switch", "b"]);
    put(&d, "local/doc", "an edit that turns out wrong\n");
    w.ok(&d, true, &BOT);
    put(&d, "local/doc", &first);
    w.ok(&d, true, &BOT);
}

// ---- errors ----

/// `never` files are now read to hold them. One this user cannot read (a
/// database's, a container's; on Windows one that a program has open), or
/// that a build deletes meanwhile, stops switch, undo, pull and abort with
/// "Permission denied" and no name.
#[cfg(target_os = "linux")]
#[test]
fn error_a_never_file_that_cannot_be_read_stops_a_switch() {
    use std::os::unix::fs::{PermissionsExt, chown};
    use std::os::unix::process::CommandExt;
    let w = W::new();
    let d = two(&w, NEVER, OPEN);
    put(&d, "local/db", "not mine to read\n");
    let db = d.join("local/db");
    let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
    c.current_dir(&d)
        .args(["switch", "b"])
        .env("SC_PERSON", "tester")
        .env_remove("SC_AGENT")
        .env_remove("SC_VAULT_DIR")
        .env_remove("SC_VAULT_KEY_FILE");
    let mut st = vec![w.top.path().to_path_buf()];
    while let Some(p) = st.pop() {
        if p.is_dir() {
            st.extend(fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
        }
        // Root reads everything: run as another user then.
        if p != db && chown(&p, Some(65534), Some(65534)).is_ok() {
            c.uid(65534).gid(65534);
        }
    }
    fs::set_permissions(&db, fs::Permissions::from_mode(0o000)).unwrap();
    let o = c.output().unwrap();
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.success() || said.contains("local/db"),
        "no name in: {said}"
    );
    assert!(o.status.success(), "{said}");
}

/// They moved a private file, we edited it: the merge puts our edit into
/// their file. `--abort` takes that for an edit by hand and refuses.
#[test]
fn error_abort_blames_the_user_for_what_the_merge_wrote() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    let text: String = (1..30).map(|i| format!("line {i}\n")).collect();
    put(&d, "local/a", &text);
    w.ok(&d, true, &["commit", "-m", "a"]);
    w.ok(&d, true, &["switch", "-c", "b"]);
    fs::rename(d.join("local/a"), d.join("local/b")).unwrap();
    put(&d, "a.txt", "theirs\n");
    w.ok(&d, true, &["commit", "-m", "moved"]);
    w.ok(&d, true, &["switch", "main"]);
    put(&d, "local/a", &text.replace("line 3\n", "line three\n"));
    put(&d, "a.txt", "ours\n");
    w.ok(&d, true, &["commit", "-m", "edited"]);
    assert!(!w.sc(&d, true, &["merge", "b"]));
    w.ok(&d, true, &["merge", "--abort"]);
}

/// Both sides changed `.sc-visibility`: its conflict marks do not parse, and
/// `--abort`, which the merge itself names as the way out, needs it to.
#[test]
fn error_abort_is_impossible_when_the_rules_conflict() {
    let w = W::new();
    let d = two(&w, OPEN, PRIVATE);
    w.rules(&d, "public **\nnever other/**\n", "ours");
    assert!(!w.sc(&d, true, &["merge", "b"]));
    w.ok(&d, true, &["merge", "--abort"]);
}

/// The list says to run `sc fsck`; that has to name it.
#[test]
fn error_fsck_does_not_see_a_damaged_list() {
    let w = W::new();
    let d = w.repo(OPEN);
    put(&d, ".sc/local/held.json", "{");
    assert!(!w.sc(&d, true, &["fsck"]));
    assert!(w.log.borrow().contains("held.json"));
}

/// A refusal that names thousands of files names some and counts the rest.
#[test]
fn error_a_refusal_lists_every_file() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    for i in 0..30 {
        put(&d, &format!("local/{i}"), &format!("{i}\n"));
    }
    w.ok(&d, true, &["commit", "-m", "x"]);
    put(&d, ".sc-visibility", OPEN);
    assert!(!w.sc(&d, true, &["commit", "-m", "x"]));
    assert!(w.log.borrow().contains("30 file(s) public that were not"));
    assert!(w.log.borrow().contains(" and 10 more. Mark them"));
}

/// The other way round: opened after the files were judged by the closed
/// rules. The commit may not hold rules that nobody was asked about.
#[test]
fn hole_rules_opened_while_a_commit_reads_the_tree() {
    let w = W::new();
    let d = w.repo(PRIVATE);
    for i in 0..60 {
        for j in 0..40 {
            put(&d, &format!("many/{i}/{j}"), &format!("{i} {j}\n"));
        }
    }
    put(&d, "local/plan.txt", &long("mine"));
    w.ok(&d, true, &["commit", "-m", "many"]);
    for i in 0..30 {
        put(&d, ".sc-visibility", PRIVATE);
        put(&d, "a.txt", &format!("{i}\n"));
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(i));
                put(&d, ".sc-visibility", OPEN);
            });
            w.sc(&d, true, &BOT);
        });
        w.log.borrow_mut().clear();
        w.ok(&d, true, &["cat", "main", ".sc-visibility"]);
        assert!(!w.log.borrow().ends_with(OPEN), "opened, at {i} ms");
    }
}

/// Private files that came with a merge or a pull are held only while it is on
/// its way. Afterwards their names are free where nobody has them.
#[test]
fn alarm_a_file_that_a_merge_brought_holds_its_name() {
    for ends in ["fast-forward", "abort", "pull"] {
        let w = W::new();
        let r = w.repo(PRIVATE);
        w.ok(&r, true, &["switch", "-c", "c"]);
        w.rules(&r, "public **\n#\n", "open");
        w.ok(&r, true, &["switch", "main"]);
        w.ok(&r, true, &["switch", "-c", "b"]);
        put(&r, "a.txt", "theirs\n");
        put(&r, "local/plan.txt", &long("theirs"));
        w.ok(&r, true, &["commit", "-m", "plan"]);
        w.ok(&r, true, &["switch", "main"]);
        if ends == "abort" {
            put(&r, "a.txt", "ours\n");
            w.ok(&r, true, &["commit", "-m", "ours"]);
        }
        let d = clone(&w, &r);
        if ends == "pull" {
            w.ok(&r, true, &["merge", "b"]);
            w.ok(&d, true, &["pull"]);
        } else {
            assert_eq!(w.sc(&d, true, &["merge", "b"]), ends != "abort");
        }
        if ends == "abort" {
            w.ok(&d, true, &["merge", "--abort"]);
        }
        w.ok(&d, true, &["switch", "c"]);
        put(&d, "local/plan.txt", "another one, for everyone\n");
        w.ok(&d, true, &BOT);
    }
}

/// What comes straight out of the vault is private: a commit asks before it
/// stores it in the open, wherever it was written from.
#[test]
fn hole_an_entry_of_the_vault_written_out_and_committed() {
    for way in 0..4 {
        let w = W::new();
        let d = w.repo(OPEN);
        let top = w.top.path();
        let secret = format!("{SECRET} from the vault\n");
        put(top, "plan", &secret);
        w.ok(top, false, &["vault", "put", "notes/plan", "plan"]);
        let get = ["vault", "get", "notes/plan"];
        match way {
            0 => w.ok(&d, false, &[&get[..], &["--out", "p.txt"]].concat()),
            1 => w.ok(top, false, &[&get[..], &["--out", "r/p.txt"]].concat()),
            2 => {
                // Written out next to the repository, then moved in.
                w.ok(&d, false, &[&get[..], &["--out", "../p.txt"]].concat());
                fs::rename(top.join("p.txt"), d.join("p.txt")).unwrap();
            }
            _ => {
                // `sc vault get notes/plan > p.txt`
                w.ok(&d, false, &get);
                put(&d, "p.txt", &secret);
            }
        }
        assert!(!w.sc(&d, false, &["commit", "-m", "x"]), "way {way}");
        assert!(!w.sc(&d, false, &BOT), "way {way}");
        w.shut(&d, SECRET);
        w.ok(&d, false, &["commit", "-m", "x", "--allow-exposure"]);
        assert!(open(&d, SECRET), "a person may");
    }
}

/// The same for a name and contents too short to know by the contents alone.
/// Not `4711`: a few runs in a thousand had those digits in a file time or
/// a hash that `sc` keeps, and found the PIN where it was not.
#[test]
fn hole_a_short_entry_of_the_vault_under_the_name_it_got() {
    let w = W::new();
    let d = w.repo(OPEN);
    let pin = "#z7!";
    put(w.top.path(), "pin", pin);
    w.ok(w.top.path(), false, &["vault", "put", "pin", "pin"]);
    fs::create_dir_all(d.join("sub")).unwrap();
    let get = ["vault", "get", "pin", "--out", "door.txt"];
    w.ok(&d.join("sub"), false, &get);
    assert!(!w.sc(&d, false, &["commit", "-m", "x"]));
    w.shut(&d, pin);
    w.ok(&d, false, &["commit", "-m", "x", "--allow-exposure"]);
    assert!(open(&d, pin), "a person may");
}
