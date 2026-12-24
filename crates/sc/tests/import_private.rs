//! What is private here does not go out by way of an import: a Git import and
//! `sc github` ask before they bring in as public what a commit would ask
//! about, in any commit of the history that comes in (T45). And they ask
//! about nothing else. Run as people do, with the real `sc`.

mod common;
use common::hub::{Hub, git, put};
use common::text;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

// In parts: this repository scans itself.
const PLAN: &str = concat!("The plan for ", "one reader only\n");
const RULES: &str = "public **\nprivate p/**\n";

struct W {
    hub: Hub,
    vault: Vec<(String, PathBuf)>,
    d: PathBuf,
}

type Said = (Option<i32>, String);

impl W {
    /// A repository whose rules keep `p/` private, with the plan there.
    fn new() -> W {
        let hub = Hub::start();
        let vault = hub.vault();
        let d = hub.sc_repo("game");
        let w = W { hub, vault, d };
        w.put(&[
            (".sc-visibility", RULES),
            ("a.txt", "a\n"),
            ("p/plan", PLAN),
        ]);
        w.ok(&["commit", "-m", "first"]);
        w
    }
    fn put(&self, files: &[(&str, &str)]) {
        let files: Vec<_> = files.iter().map(|(p, t)| (*p, t.as_bytes())).collect();
        put(&self.d, &files);
    }
    fn cmd(&self, a: &[&str]) -> Command {
        let mut c = self.hub.net.sc(&self.d);
        c.args(a);
        c
    }
    fn run(&self, c: &mut Command) -> Said {
        let o = c.output().unwrap();
        let (a, b) = text(&o);
        (o.status.code(), a + &b)
    }
    /// With the vault.
    fn sc(&self, a: &[&str]) -> Said {
        self.run(self.cmd(a).envs(self.vault.clone()))
    }
    fn ok(&self, a: &[&str]) -> String {
        let r = self.sc(a);
        assert_eq!(r.0, Some(0), "{a:?}: {}", r.1);
        r.1
    }
    /// A Git repository with one commit for each of `commits`.
    fn git(&self, name: &str, commits: &[&[(&str, &str)]]) -> String {
        let g = self.hub.net.dir.path().join(name);
        fs::create_dir_all(&g).unwrap();
        git(&g, &["init", "-q", "-b", "side"]);
        for files in commits {
            for e in fs::read_dir(&g).unwrap().flatten() {
                if e.file_name() != ".git" {
                    let p = e.path();
                    let _ = fs::remove_dir_all(&p).or_else(|_| fs::remove_file(&p));
                }
            }
            let files: Vec<_> = files.iter().map(|(p, t)| (*p, t.as_bytes())).collect();
            put(&g, &files);
            git(&g, &["add", "-A", "-f"]);
            git(&g, &["commit", "-q", "-m", "x"]);
        }
        g.to_str().unwrap().to_string()
    }
    /// Whether anything in the repository holds `needle` as it is.
    fn open(&self, needle: &str) -> bool {
        fn look(d: &Path, needle: &[u8]) -> bool {
            fs::read_dir(d).unwrap().flatten().any(|e| {
                let p = e.path();
                match p.is_dir() {
                    true => look(&p, needle),
                    false => fs::read(&p)
                        .unwrap()
                        .windows(needle.len())
                        .any(|w| w == needle),
                }
            })
        }
        look(&self.d.join(".sc/objects"), needle.trim().as_bytes())
    }
    /// The import of `src` is refused about `what`, to an agent for good.
    fn refused(&self, src: &str, what: &str) {
        let branches = self.ok(&["branch"]);
        for a in [
            vec!["git", "import", src],
            vec!["--agent", "bot", "git", "import", src],
            vec!["--agent", "bot", "git", "import", src, "--allow-exposure"],
        ] {
            for vault in [true, false] {
                let mut c = self.cmd(&a);
                if vault {
                    c.envs(self.vault.clone());
                }
                let r = self.run(&mut c);
                assert_eq!(r.0, Some(1), "{a:?} vault {vault}: {}", r.1);
                assert!(r.1.contains(what), "{a:?} vault {vault}: {}", r.1);
                let person = !a.contains(&"bot");
                assert_eq!(r.1.contains("--allow-exposure"), person, "{}", r.1);
            }
        }
        assert_eq!(self.ok(&["branch"]), branches);
    }
}

#[test]
fn t45_an_import_does_not_publish_what_is_private_here() {
    let w = W::new();
    let copy = w.git("copy", &[&[("q.txt", PLAN), ("b.txt", "b\n")]]);
    w.refused(&copy, "q.txt (Git commit ");
    assert!(!w.open(PLAN));
    // Private, it may come in.
    w.put(&[(".sc-visibility", "public **\nprivate p/**\nprivate q.txt\n")]);
    w.ok(&["--agent", "bot", "git", "import", &copy]);
    assert!(!w.open(PLAN));
}

#[test]
fn t45_a_person_may_agree_to_what_an_import_publishes() {
    let w = W::new();
    let copy = w.git("copy", &[&[("q.txt", PLAN)]]);
    let r = w.ok(&["git", "import", &copy, "--allow-exposure"]);
    assert!(r.contains("now public (confirmed): q.txt (Git"), "{r}");
    assert!(w.open(PLAN));
    // Said once: anyone can read it here from now on.
    let more = w.git("more", &[&[("r.txt", PLAN)]]);
    git(Path::new(&more), &["branch", "-m", "third"]);
    let r = w.ok(&["--agent", "bot", "git", "import", &more]);
    assert!(!r.contains("now public"), "{r}");
}

/// Not only what the newest commit has.
#[test]
fn t45_every_commit_of_an_imported_history_is_looked_at() {
    let w = W::new();
    let g = w.git(
        "old",
        &[&[("b.txt", "b\n")], &[("q.txt", PLAN)], &[("b.txt", "c\n")]],
    );
    w.refused(&g, "q.txt (Git commit ");
    assert!(!w.open(PLAN));
}

/// Rules that an agent wrote into the working tree say nothing yet: what the
/// committed ones close is asked about, new or known.
#[test]
fn t45_open_rules_nobody_agreed_to_do_not_help_an_import() {
    let w = W::new();
    // What is private came in by an import itself; the next one opens it.
    let own = w.git(
        "own",
        &[&[
            (".sc-visibility", RULES),
            ("p/their", "Theirs, for a few\n"),
        ]],
    );
    w.ok(&["git", "import", &own]);
    git(Path::new(&own), &["checkout", "-q", "-b", "next"]);
    put(Path::new(&own), &[(".sc-visibility", b"public **\n")]);
    git(Path::new(&own), &["commit", "-qam", "open"]);
    w.put(&[(".sc-visibility", "public **\n")]);
    w.refused(&own, "p/their (Git commit ");
    w.put(&[(".sc-visibility", RULES)]);
    // It comes in, and its branch waits for a person.
    let (code, r) = w.sc(&["--agent", "bot", "git", "import", &own]);
    assert!(code == Some(1) && r.contains("waits       next"), "{r}");
    assert!(!w.open("Theirs, for a few"));

    let g = w.git(
        "rules",
        &[&[
            (".sc-visibility", "public **\n"),
            ("q.txt", PLAN),
            ("p/plan", "The plan, in other words\n"),
            ("p/new", "Never seen here\n"),
        ]],
    );
    w.put(&[(".sc-visibility", "public **\n")]);
    w.refused(&g, "q.txt (Git commit ");
    w.refused(&g, "p/plan (Git commit ");
    w.refused(&g, "p/new (Git commit ");
}

/// A rules file that was private does not go out with a new line in it.
#[test]
fn t45_private_rules_do_not_go_out_with_an_import() {
    let w = W::new();
    w.put(&[(".sc-visibility", "public a.txt\nprivate p/**\n")]);
    w.ok(&["commit", "-m", "only a"]);
    w.put(&[(
        ".sc-visibility",
        "public a.txt\npublic .sc-visibility\nprivate p/**\n",
    )]);
    let g = w.git("a", &[&[("a.txt", "b\n")]]);
    w.refused(&g, ".sc-visibility (Git commit ");
}

/// Wherever it is private: on another branch, gone since, or not committed.
#[test]
fn t45_an_import_knows_all_that_is_private_here() {
    let w = W::new();
    let copy = w.git("copy", &[&[("q.txt", PLAN)]]);
    w.ok(&["switch", "-c", "other"]);
    fs::remove_file(w.d.join("p/plan")).unwrap();
    w.ok(&["commit", "-m", "without"]);
    // `main` has it.
    w.refused(&copy, "q.txt");
    fs::remove_file(w.d.join(".sc/local/held.json")).unwrap();
    w.refused(&copy, "q.txt");

    // Only the list of what is gone has it.
    let w = W::new();
    let copy = w.git("copy", &[&[("q.txt", PLAN)]]);
    fs::remove_file(w.d.join("p/plan")).unwrap();
    w.ok(&["commit", "-m", "without"]);
    w.refused(&copy, "q.txt");

    // Never committed, under the rules here or those an agent put away.
    let w = W::new();
    const NEW: &str = "Written a minute ago, for few\n";
    w.put(&[("p/new", NEW)]);
    let copy = w.git("new", &[&[("q.txt", NEW)]]);
    w.refused(&copy, "q.txt");
    w.put(&[(".sc-visibility", "public **\n")]);
    w.refused(&copy, "q.txt");
}

#[test]
fn t45_short_private_contents_count_too() {
    let w = W::new();
    w.put(&[("p/pin", "4711\n"), ("p/n", "7\n")]);
    w.ok(&["commit", "-m", "pin"]);
    let g = w.git("pin", &[&[("q.txt", "4711\n")]]);
    w.refused(&g, "q.txt");
    // A single digit only by the name that it has, or had.
    let g = w.git("n", &[&[("count", "7\n")], &[("p/n", "7\n")]]);
    fs::remove_file(w.d.join("p/n")).unwrap();
    w.ok(&["commit", "-m", "gone"]);
    w.put(&[(".sc-visibility", "public **\n")]);
    w.ok(&["commit", "-m", "open", "--allow-exposure"]);
    let r = w.sc(&["--agent", "bot", "git", "import", &g]);
    assert_eq!(r.0, Some(1), "{}", r.1);
    assert!(r.1.contains("opens 1 file(s)"), "{}", r.1);
    assert!(r.1.contains("p/n (Git commit "), "{}", r.1);
}

/// What was never to be stored does not go into the vault by an import.
#[test]
fn t45_what_was_never_stored_is_asked_about() {
    let w = W::new();
    const KEEP: &str = "On this computer and nowhere else\n";
    let never = "public **\nprivate p/**\nnever n/**\n";
    w.put(&[(".sc-visibility", never), ("n/note", KEEP)]);
    w.ok(&["commit", "-m", "never"]);
    w.ok(&["switch", "-c", "other"]);
    w.ok(&["undo"]);
    // Rules that would store it: held from here on.
    let r = w.sc(&["commit", "-m", "x"]);
    let held = fs::read_to_string(w.d.join(".sc/local/held.json")).unwrap_or_default();
    assert!(held.contains("n/note"), "{held} {}", r.1);
    let g = w.git("never", &[&[("p/note", KEEP)]]);
    for who in [&["--agent", "bot"][..], &[]] {
        let mut a = who.to_vec();
        a.extend(["git", "import", &g]);
        let r = w.sc(&a);
        assert_eq!(r.0, Some(1), "{}", r.1);
        assert!(r.1.contains("p/note (Git commit "), "{}", r.1);
    }
    let r = w.ok(&["git", "import", &g, "--allow-exposure"]);
    assert!(!r.contains("now public"), "{r}");
}

/// An honest import asks nothing.
#[test]
fn an_import_does_not_ask_about_ordinary_files() {
    let w = W::new();
    let licence = "Everyone may copy this text as it stands.\n";
    w.put(&[("LICENSE", licence)]);
    w.ok(&["commit", "-m", "licence"]);
    w.put(&[
        ("p/LICENSE", licence),
        ("p/empty", ""),
        ("p/conf.json", "{}\n"),
        ("p/version", "1.0\n"),
    ]);
    w.ok(&["commit", "-m", "more"]);
    let twice = "The same in two places, one of them private\n";
    let g = w.git(
        "honest",
        &[
            &[("LICENSE", licence), ("empty", ""), ("conf.json", "{}\n")],
            &[("version", "1.0\n"), ("p/x", twice), ("x", twice)],
            &[("LICENSE", licence), ("p/plan", PLAN), ("x", twice)],
        ],
    );
    for who in [&["--agent", "bot"][..], &[]] {
        let mut a = who.to_vec();
        a.extend(["git", "import", &g]);
        let r = w.ok(&a);
        assert!(!r.contains("now public"), "{r}");
    }
}

/// GitHub's history goes the same way, when it first comes in and later.
#[test]
fn t45_a_pull_from_github_does_not_publish_what_is_private_here() {
    let w = W::new();
    let up = w.hub.repo("ann/engine", &[("lib.rs", b"fn a() {}\n")]);
    w.ok(&["github", "connect", "ann/engine"]);
    w.ok(&["--agent", "bot", "github", "pull", "--no-merge"]);
    put(&up, &[("docs/q.txt", PLAN.as_bytes())]);
    w.hub.commit("ann/engine", "more");
    let before = w.ok(&["branch"]);
    for a in [
        vec!["--agent", "bot", "github", "pull"],
        vec!["--agent", "bot", "github", "pull", "--allow-exposure"],
        vec!["github", "pull"],
        vec!["github", "pull", "--no-merge"],
    ] {
        let r = w.sc(&a);
        assert_eq!(r.0, Some(1), "{a:?}: {}", r.1);
        assert!(r.1.contains("docs/q.txt (Git commit "), "{a:?}: {}", r.1);
    }
    assert_eq!(w.ok(&["branch"]), before);
    assert!(!w.open(PLAN));
    let r = w.ok(&["github", "pull", "--no-merge", "--allow-exposure"]);
    assert!(r.contains("now public (confirmed): docs/q.txt"), "{r}");
    w.ok(&["--agent", "bot", "github", "pull", "--no-merge"]);
}

/// Files without history, whole or in part, are ordinary files here, and the
/// commit asks.
#[test]
fn t45_files_from_github_are_asked_about_by_the_commit() {
    let w = W::new();
    let up = w.hub.repo("ann/parts", &[("lib.rs", b"fn a() {}\n")]);
    w.ok(&["github", "get", "ann/parts", "vendor/parts"]);
    w.ok(&["commit", "-m", "parts"]);
    put(&up, &[("q.txt", PLAN.as_bytes())]);
    w.hub.commit("ann/parts", "more");
    let r = w.sc(&["origins", "update", "vendor/parts"]);
    assert_eq!(r.0, Some(0), "{}", r.1);
    assert!(w.d.join("vendor/parts/q.txt").exists(), "{}", r.1);
    let r = w.sc(&["--agent", "bot", "commit", "-m", "x"]);
    assert_eq!(r.0, Some(1), "{}", r.1);
    assert!(r.1.contains("vendor/parts/q.txt"), "{}", r.1);
    assert!(!w.open(PLAN));
}
