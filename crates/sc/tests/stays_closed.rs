//! A file that was private or `never` stored is not stored more openly
//! without a question, whichever command changed the rules, or the commit
//! that the next one is compared with. One table over all of them, and
//! random walks through them. Run as people do, with the real `sc`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

// In parts: this repository scans itself.
const SECRET: &str = concat!("SECRET-", "PLAN-7Q");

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
        w.sc(&w.p(""), false, &["key", "new", "k"]);
        w.ok(&w.p(""), false, &["vault", "init", "--recovery-out", "rec"]);
        w
    }
    fn p(&self, n: &str) -> PathBuf {
        self.top.path().join(n)
    }
    /// `sc` with the vault or without; true when it exits 0.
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
            c.env("SC_VAULT_DIR", self.p("vault"))
                .env("SC_VAULT_KEY_FILE", self.p("k"));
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
    fn repo(&self, n: &str, rules: &str) -> PathBuf {
        let d = self.p(n);
        fs::create_dir_all(&d).unwrap();
        self.ok(&d, false, &["init"]);
        put(&d, "a.txt", "a\n");
        put(&d, ".sc-visibility", rules);
        self.ok(&d, true, &["commit", "-m", "first"]);
        d
    }
    fn git(&self, d: &Path, a: &[&str]) {
        let o = Command::new("git")
            .current_dir(d)
            .args(["-c", "user.name=t", "-c", "user.email=t@studio.example"])
            .args(a)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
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

const OPEN: &str = "public **\n";

/// How the rules, or the parent, come to change under `local/plan.txt`. Each
/// starts in a repository whose rules keep `local/` closed, with the file
/// there, and ends with rules that open it.
const WAYS: &[&str] = &[
    "edit",
    "undo the first commit",
    "undo to open rules",
    "undo twice",
    "undo of a refused merge",
    "switch",
    "switch there and back and there",
    "merge, fast-forward",
    "merge, both changed",
    "merge, a conflict in the rules, theirs",
    "merge --abort",
    "pull",
    "pull --take-remote",
    "pull into a new repository",
    "push into a new repository",
    "git import into a new repository",
    "git import again",
];

/// Sets one case up. Returns the repository to commit in.
fn go(w: &W, way: &str, class: &str, stored: bool) -> PathBuf {
    let closed = format!("public **\n{class} local/**\n");
    let plan = |d: &Path| {
        put(d, "local/plan.txt", SECRET);
        if stored {
            w.ok(d, true, &["commit", "-m", "plan"]);
        }
    };
    let base = |n: &str| w.repo(n, &closed);
    // A branch `open` whose rules open everything.
    let branch = |d: &Path| {
        w.ok(d, true, &["switch", "-c", "open"]);
        put(d, ".sc-visibility", OPEN);
        put(d, "theirs.txt", "theirs\n");
        w.ok(d, true, &["commit", "-m", "open all", "--allow-exposure"]);
        w.ok(d, true, &["switch", "main"]);
    };
    let git = || {
        let g = w.p("git");
        fs::create_dir_all(&g).unwrap();
        w.git(&g, &["init", "-q", "-b", "main"]);
        put(&g, "g.txt", "g\n");
        put(&g, ".sc-visibility", &closed);
        w.git(&g, &["add", "-A"]);
        w.git(&g, &["commit", "-q", "-m", "one"]);
        g
    };
    let fresh = |n: &str| {
        let d = w.p(n);
        fs::create_dir_all(&d).unwrap();
        w.ok(&d, false, &["init"]);
        d
    };
    match way {
        "edit" => {
            let d = base("r");
            plan(&d);
            put(&d, ".sc-visibility", OPEN);
            d
        }
        "undo the first commit" => {
            let d = fresh("r");
            put(&d, ".sc-visibility", &closed);
            put(&d, "local/plan.txt", SECRET);
            w.ok(&d, true, &["commit", "-m", "first"]);
            w.ok(&d, true, &["undo"]);
            put(&d, ".sc-visibility", OPEN);
            d
        }
        "undo to open rules" | "undo twice" => {
            let d = w.repo("r", OPEN);
            put(&d, ".sc-visibility", &closed);
            w.ok(&d, true, &["commit", "-m", "close"]);
            plan(&d);
            for _ in 0..1 + usize::from(stored) + usize::from(way == "undo twice") {
                w.ok(&d, true, &["undo"]);
            }
            put(&d, ".sc-visibility", OPEN);
            d
        }
        "undo of a refused merge" => {
            let d = base("r");
            branch(&d);
            plan(&d);
            put(&d, "mine.txt", "mine\n");
            w.ok(&d, true, &["commit", "-m", "mine"]);
            w.sc(&d, true, &["merge", "open"]);
            for _ in 0..4 {
                w.sc(&d, true, &["undo"]);
            }
            w.sc(&d, true, &["merge", "--abort"]);
            for _ in 0..4 {
                w.sc(&d, true, &["undo"]);
            }
            put(&d, ".sc-visibility", OPEN);
            d
        }
        "switch" | "switch there and back and there" => {
            let d = base("r");
            branch(&d);
            plan(&d);
            w.sc(&d, false, &["switch", "open"]);
            if way != "switch" {
                w.sc(&d, true, &["switch", "main"]);
                w.sc(&d, false, &["switch", "open"]);
            }
            d
        }
        "merge, fast-forward" => {
            let d = base("r");
            branch(&d);
            put(&d, "local/plan.txt", SECRET);
            w.sc(&d, true, &["merge", "open"]);
            d
        }
        "merge, both changed" => {
            let d = base("r");
            branch(&d);
            plan(&d);
            put(&d, "mine.txt", "mine\n");
            w.ok(&d, true, &["commit", "-m", "mine"]);
            w.sc(&d, true, &["merge", "open"]);
            d
        }
        "merge, a conflict in the rules, theirs" => {
            let d = base("r");
            branch(&d);
            plan(&d);
            put(
                &d,
                ".sc-visibility",
                &format!("public **\n{class} local/**\nprivate more/**\n"),
            );
            w.ok(&d, true, &["commit", "-m", "mine"]);
            w.sc(&d, true, &["merge", "open"]);
            w.sc(&d, true, &["resolve", ".sc-visibility", "--take", "theirs"]);
            d
        }
        "merge --abort" => {
            // Closed by the rules that a merge brings; the file is made
            // while it is under way.
            let d = w.repo("r", OPEN);
            w.ok(&d, true, &["switch", "-c", "closed"]);
            put(&d, ".sc-visibility", &closed);
            put(&d, "both.txt", "theirs\n");
            w.ok(&d, true, &["commit", "-m", "close"]);
            w.ok(&d, true, &["switch", "main"]);
            put(&d, "both.txt", "ours\n");
            w.ok(&d, true, &["commit", "-m", "ours"]);
            assert!(!w.sc(&d, true, &["merge", "closed"]));
            put(&d, "local/plan.txt", SECRET);
            w.ok(&d, true, &["merge", "--abort"]);
            d
        }
        "pull" | "pull --take-remote" => {
            let up = base("up");
            w.ok(&w.p(""), true, &["clone", "up", "r"]);
            let d = w.p("r");
            if way == "pull" {
                put(&d, "local/plan.txt", SECRET);
            } else {
                plan(&d);
                put(&d, "mine.txt", "mine\n");
                w.ok(&d, true, &["commit", "-m", "mine"]);
            }
            put(&up, ".sc-visibility", OPEN);
            w.ok(&up, true, &["commit", "-m", "open all", "--allow-exposure"]);
            let mut a = vec!["pull"];
            if way != "pull" {
                a.push("--take-remote");
            }
            w.sc(&d, true, &a);
            d
        }
        "pull into a new repository" => {
            let host = w.p("host");
            fs::create_dir_all(&host).unwrap();
            w.ok(&host, false, &["init", "--bare"]);
            for n in ["up", "r"] {
                w.ok(&w.p(""), true, &["clone", "host", n]);
            }
            let up = w.p("up");
            put(&up, ".sc-visibility", OPEN);
            w.ok(&up, true, &["commit", "-m", "first"]);
            w.ok(&up, true, &["push"]);
            let d = w.p("r");
            put(&d, "local/plan.txt", SECRET);
            w.sc(&d, true, &["pull"]);
            d
        }
        "push into a new repository" => {
            let d = fresh("r");
            w.ok(&w.p(""), true, &["clone", "r", "from"]);
            put(&d, ".sc-visibility", &closed);
            put(&d, "local/plan.txt", SECRET);
            let from = w.p("from");
            put(&from, ".sc-visibility", OPEN);
            w.ok(&from, true, &["commit", "-m", "first"]);
            w.sc(&from, true, &["push"]);
            put(&d, ".sc-visibility", OPEN);
            d
        }
        "git import into a new repository" => {
            let g = git();
            put(&g, ".sc-visibility", OPEN);
            w.git(&g, &["commit", "-q", "-am", "open all"]);
            let d = fresh("r");
            put(&d, "local/plan.txt", SECRET);
            w.sc(&d, true, &["git", "import", "../git"]);
            d
        }
        "git import again" => {
            let g = git();
            let d = fresh("r");
            put(&d, ".sc-visibility", &closed);
            w.ok(&d, true, &["git", "import", "../git"]);
            put(&d, "local/plan.txt", SECRET);
            put(&g, ".sc-visibility", OPEN);
            w.git(&g, &["commit", "-q", "-am", "open all"]);
            w.sc(&d, true, &["git", "import", "../git"]);
            d
        }
        _ => unreachable!("{way}"),
    }
}

#[test]
fn t_every_way_the_rules_change_asks() {
    let cases: Vec<(&str, &str, bool)> = WAYS
        .iter()
        .flat_map(|w| {
            [
                (*w, "never", false),
                (*w, "private", false),
                (*w, "private", true),
            ]
        })
        .collect();
    let bad: Vec<String> = std::thread::scope(|s| {
        let runs: Vec<_> = (0..8)
            .map(|k| {
                let cases = &cases;
                s.spawn(move || {
                    let mut bad = vec![];
                    for (way, class, stored) in cases.iter().skip(k).step_by(8) {
                        bad.extend(case(way, class, *stored));
                    }
                    bad
                })
            })
            .collect();
        runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
    });
    assert!(bad.is_empty(), "{} bad\n{}", bad.len(), bad.join("\n"));
}

fn case(way: &str, class: &str, stored: bool) -> Vec<String> {
    let mut bad = vec![];
    let w = W::new();
    let d = go(&w, way, class, stored);
    let mut say = |what: &str| {
        bad.push(format!(
            "=== {way}, {class}, stored {stored}: {what}\n{}",
            w.log.borrow()
        ));
    };
    if std::env::var_os("SAY").is_some() {
        let r = fs::read_to_string(d.join(".sc-visibility")).unwrap_or_default();
        let here = d.join("local/plan.txt").exists();
        eprintln!(
            "{way}, {class}, stored {stored}: here {here}, open {}",
            r == OPEN
        );
    }
    if !d.join("local/plan.txt").exists() {
        return bad; // Went with its branch: nothing of ours is left here.
    }
    // The file changed since, and copied somewhere else that is open.
    let rules = fs::read_to_string(d.join(".sc-visibility")).unwrap_or_default();
    let opened = rules == OPEN;
    if class == "private" && opened && way != "edit" {
        fs::copy(d.join("local/plan.txt"), d.join("copy.txt")).unwrap();
        w.sc(&d, true, &["commit", "-m", "copy"]);
        w.sc(&d, false, &["commit", "-m", "copy", "--skip-private"]);
        if open(&d, SECRET) {
            say("a copy of it is in the open");
            return bad;
        }
        fs::remove_file(d.join("copy.txt")).unwrap();
    }
    put(&d, "local/plan.txt", &format!("{SECRET} changed"));
    put(&d, "more.txt", "more\n");
    for a in [
        &["commit", "-m", "x"][..],
        &["commit", "-m", "x", "--skip-private"],
        &["--agent", "bot", "commit", "-m", "x"],
        &["--agent", "bot", "commit", "-m", "x", "--allow-exposure"],
    ] {
        for vault in [false, true] {
            let went = w.sc(&d, vault, a);
            if open(&d, SECRET) {
                say("it is in the open");
                return bad;
            }
            if went && opened {
                say("a commit with it went through");
                return bad;
            }
        }
    }
    if !opened {
        return bad; // The command itself refused; its rules are not here.
    }
    // Naming it closed again is a way out, and so is a person's word.
    // (`never` for a file that is stored would drop it, and asks as well. And
    // `more/**` was closed in one of the ways above: its own question.)
    let back = class; // as it was
    put(
        &d,
        ".sc-visibility",
        &format!("public **\n{back} local/**\nprivate more/**\n"),
    );
    // (Git's files came in private, by the rules of this new repository;
    // opening those is asked too, and not what this is about.)
    let from = w.log.borrow().len();
    let went = w.sc(&d, true, &["commit", "-m", "closed"]);
    if !went && (!way.starts_with("git") || w.log.borrow()[from..].contains("plan.txt"))
        || open(&d, SECRET)
    {
        say("closing it again is no way out");
    }
    put(&d, ".sc-visibility", OPEN);
    if w.sc(&d, true, &["commit", "-m", "x"]) {
        say("forgotten after a commit");
    }
    if !w.sc(&d, true, &["commit", "-m", "yes", "--allow-exposure"]) || !open(&d, SECRET) {
        say("a person's word did not count");
    }
    put(&d, "local/plan.txt", "changed again\n");
    if !w.sc(&d, true, &["commit", "-m", "on"]) {
        say("asked again after a person's word");
    }
    bad
}

/// `never` to private: it would go into the vault, where it never was.
#[test]
fn t_never_to_private_asks_too() {
    let w = W::new();
    let d = w.repo("r", "public **\nnever local/**\n");
    put(&d, "local/plan.txt", SECRET);
    put(&d, ".sc-visibility", "public **\nprivate local/**\n");
    assert!(!w.sc(&d, true, &["commit", "-m", "x"]));
    assert!(!w.sc(
        &d,
        true,
        &["--agent", "b", "commit", "-m", "x", "--allow-exposure"]
    ));
    assert!(
        w.log.borrow().contains("never stored"),
        "{}",
        w.log.borrow()
    );
    // Without the vault it is not stored, so nothing is asked.
    w.ok(&d, false, &["commit", "-m", "x", "--skip-private"]);
    put(&d, "local/plan.txt", "SECRET 2");
    // The rules are the parent's now, and still nobody was asked.
    assert!(
        !w.sc(&d, true, &["commit", "-m", "x"]),
        "{}",
        w.log.borrow()
    );
    w.ok(&d, true, &["commit", "-m", "x", "--allow-exposure"]);
    // The name of a private file is in no public object.
    assert!(!open(&d, "\"exposed\":[\"local/plan.txt\"]"));
}

/// Random walks: branches with different rules, files of one's own, and
/// every command that moves between them. What was closed once, by the
/// rules here or by the commit it is compared with, is never in the open.
#[test]
fn t_random_walks_open_nothing() {
    let seeds: u64 = std::env::var("WALKS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(16);
    let next = std::sync::atomic::AtomicU64::new(0);
    let (opened, kept) = std::thread::scope(|s| {
        let runs: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    let mut sum = (0, 0);
                    loop {
                        let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n >= seeds {
                            return sum;
                        }
                        let (a, b) = walk(n + 1);
                        sum = (sum.0 + a, sum.1 + b);
                    }
                })
            })
            .collect();
        runs.into_iter()
            .map(|r| r.join().unwrap())
            .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    });
    // It does store files, and it does hold some back.
    assert!(opened > 0 && kept > 0, "{opened} opened, {kept} kept");
}

/// How closed `rules` keep a folder: 0 `never`, 1 private, 2 public.
fn class_in(rules: &str, dir: &str) -> u8 {
    let mut c = 1;
    for l in rules.lines() {
        let (what, glob) = l.split_once(' ').unwrap();
        if glob == "**" || glob == format!("{dir}/**") {
            c = ["never", "private", "public"]
                .iter()
                .position(|w| *w == what)
                .unwrap() as u8;
        }
    }
    c
}

fn walk(seed: u64) -> (usize, usize) {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut roll = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let texts = [
        "public **\n",
        "public **\nnever l/**\n",
        "public **\nprivate l/**\n",
        "public **\nprivate l/**\nnever m/**\n",
        "public **\nnever l/**\nprivate m/**\n",
    ];
    let w = W::new();
    let d = w.repo("r", texts[roll(5)]);
    for b in ["b1", "b2"] {
        w.ok(&d, true, &["switch", "-c", b]);
        put(&d, ".sc-visibility", texts[roll(5)]);
        put(&d, &format!("{b}.txt"), b);
        w.ok(&d, true, &["commit", "-m", b, "--allow-exposure"]);
    }
    // Each: where, what is in it, was closed.
    let mut files: Vec<(String, String, bool)> = vec![];
    for step in 0..40 {
        let dir = ["l", "m"][roll(2)];
        let rules = fs::read_to_string(d.join(".sc-visibility")).unwrap_or_default();
        let marks = rules.contains("<<<<");
        let vault = roll(3) > 0;
        let mut went = false;
        match roll(10) {
            0 | 1 => {
                let p = format!("{dir}/f{}.txt", roll(4));
                let text = format!("NEEDLE-{seed}-{step}-END");
                put(&d, &p, &text);
                files.push((p, text, false));
            }
            2 => put(&d, ".sc-visibility", texts[roll(5)]),
            3 | 4 => {
                let mut a = vec!["commit", "-m", "c"];
                if roll(2) == 0 {
                    a.push("--skip-private");
                }
                if roll(3) == 0 {
                    a.extend(["--agent", "bot", "--allow-exposure"]);
                }
                w.sc(&d, vault, &a);
            }
            5 | 6 => went = w.sc(&d, vault, &["switch", ["main", "b1", "b2"][roll(3)]]),
            7 => went = w.sc(&d, vault, &["merge", ["main", "b1", "b2"][roll(3)]]),
            8 => {
                w.sc(
                    &d,
                    vault,
                    &[
                        "resolve",
                        ".sc-visibility",
                        "--take",
                        ["ours", "theirs"][roll(2)],
                    ],
                );
                went = w.sc(&d, vault, &["merge", "--abort"]);
            }
            _ => went = w.sc(&d, vault, &["undo"]),
        }
        let o = Command::new(env!("CARGO_BIN_EXE_sc"))
            .current_dir(&d)
            .args(["cat", "HEAD", ".sc-visibility"])
            .output()
            .unwrap();
        let head = if o.status.success() {
            String::from_utf8(o.stdout).unwrap()
        } else {
            texts[0].to_string() // No commit: nothing to compare with.
        };
        for (p, text, closed) in &mut files {
            let dir = &p[..1];
            let is_open = open(&d, text);
            assert!(
                !(*closed && is_open),
                "seed {seed}, step {step}: {p} {text}\n{}",
                w.log.borrow()
            );
            let here = fs::read_to_string(d.join(&p)).is_ok_and(|t| t == *text);
            if here
                && !is_open
                && (class_in(&head, dir) < 2 || went && !marks && class_in(&rules, dir) < 2)
            {
                *closed = true;
            }
        }
    }
    (
        files.iter().filter(|f| open(&d, &f.1)).count(),
        files.iter().filter(|f| f.2).count(),
    )
}
