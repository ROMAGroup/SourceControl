//! Nobody sits at a check or an audit, whoever started it: what `sc` lets
//! only a person do, `sc` in a check does not do (T222). An agent can write a
//! check, and start it or put it in line for the queue.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod older;
use older::secret;

const SHUT: &str = "public **\nprivate plans/**\n";
const OPEN: &str = "public **\n";
const FOR: &str = "SOURCECONTROL_STARTED_FOR";

/// `sc` in `dir`, for `ann` or for an agent of hers.
fn sc(dir: &Path, agent: Option<&str>, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
    for (k, _) in std::env::vars_os() {
        let n = k.to_string_lossy().to_ascii_uppercase();
        if n.starts_with("SC_") || n.starts_with("GIT_") || n == FOR {
            c.env_remove(k);
        }
    }
    // A check gets the last two only.
    c.env("SC_PERSON", "ann")
        .env("USER", "ann")
        .env("USERNAME", "ann");
    if let Some(a) = agent {
        c.env("SC_AGENT", a);
    }
    c.current_dir(dir).args(args).output().unwrap()
}

fn said(o: &Output) -> String {
    String::from_utf8_lossy(&[&o.stdout[..], &o.stderr].concat()).into()
}

#[track_caller]
fn ok(dir: &Path, args: &[&str]) -> String {
    let o = sc(dir, None, args);
    assert!(o.status.success(), "{args:?}: {}", said(&o));
    String::from_utf8(o.stdout).unwrap()
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let (p, q) = (e.path(), to.join(e.file_name()));
        match p.is_dir() {
            true => copy(&p, &q),
            false => drop(fs::copy(&p, &q).unwrap()),
        }
    }
}

type State = BTreeMap<PathBuf, Vec<u8>>;

/// The folder of a case, and what was in it.
type Ready = (PathBuf, State);

/// All that a command could have changed there.
fn state(at: &Path) -> State {
    let mut out = BTreeMap::new();
    let mut todo = vec![at.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(d).unwrap().flatten() {
            let (p, name) = (e.path(), e.file_name());
            let name = name.to_string_lossy();
            // Locks and caches, and objects that nothing names.
            if p.is_dir() && name != "objects" && name != "tmp" {
                todo.push(p);
            } else if p.is_file() && !["lock", "index.json", "said"].contains(&&*name) {
                out.insert(p.clone(), fs::read(p).unwrap());
            }
        }
    }
    out
}

/// What only a person does: its name, how the project gets to where it is
/// asked, and the command.
struct Case {
    name: &'static str,
    ready: fn(&Path),
    command: Vec<String>,
}

/// A folder with a project `w`, its shared repository `hub`, a Git
/// repository `g` and what each case needs.
struct Lab {
    d: tempfile::TempDir,
    cases: Vec<Case>,
}

fn tip(w: &Path, branch: &str) -> String {
    let r = sc::repo::Repo::open(w).unwrap();
    r.branches().unwrap()[branch].clone()
}

impl Lab {
    fn new() -> Lab {
        let d = tempfile::tempdir().unwrap();
        let (w, hub) = (d.path().join("all/w"), d.path().join("all/hub"));
        for p in [&w, &hub, &d.path().join("all/g")] {
            fs::create_dir_all(p).unwrap();
        }
        ok(&w, &["init"]);
        ok(&hub, &["init", "--bare", "."]);
        let mut rules = String::from("check t exit 0\n");
        for (kind, name) in [("approver", "ann"), ("runner", "ci")] {
            let key = d.path().join("all").join(kind);
            let key = key.to_str().unwrap();
            let wrote = ok(&w, &[kind, "keygen", key, "--as", name]);
            let line = wrote.lines().find(|l| l.starts_with(&format!("{kind} ")));
            rules += &format!("{}\n", line.unwrap());
        }
        let test = "#[test]\nfn adds() {\n    assert_eq!(1 + 1, 2);\n}\n";
        for (p, text) in [
            (".sc-visibility", SHUT),
            (".sc-governance", &rules),
            ("a", "1\n"),
            ("tests/t.rs", test),
        ] {
            fs::create_dir_all(w.join(p).parent().unwrap()).unwrap();
            fs::write(w.join(p), text).unwrap();
        }
        ok(&w, &["commit", "-m", "start"]);
        ok(&w, &["push", "--to", "../hub"]);
        ok(&w, &["branch", "held"]);
        ok(&w, &["branch", "opens"]);
        // By someone else, so that ann can approve it.
        fs::write(w.join("b"), "2\n").unwrap();
        ok(&w, &["switch", "-c", "theirs"]);
        ok(&w, &["--person", "bob", "commit", "-m", "theirs"]);
        ok(&w, &["switch", "main"]);
        for b in ["theirs", "held", "opens"] {
            ok(&w, &["push", b, "--to", "../hub"]);
        }
        ok(&hub, &["queue", "add", "theirs"]);
        ok(&w, &["remote", "../hub"]);
        ok(&w, &["--person", "bob", "lock", "a"]);
        // Commits of an older `sc`.
        let main = tip(&w, "main");
        let mut files: BTreeMap<String, String> = [
            (".sc-visibility", SHUT),
            (".sc-governance", &rules),
            ("a", "1\n"),
            ("tests/t.rs", test),
        ]
        .map(|(p, t)| (p.to_string(), t.to_string()))
        .into();
        files.insert("s.py".into(), secret());
        let bad = older::commit(&w, "leaks", &[&main], &files, "m");
        files.remove("s.py");
        files.insert(".sc-visibility".into(), OPEN.into());
        older::commit(&w, "opens", &[&main], &files, "m");
        older::commit(&hub, "opened", &[&main], &files, "another");

        let mut l = Lab { d, cases: vec![] };
        let nothing = |_: &Path| {};
        let open: fn(&Path) = |at| fs::write(at.join("w/.sc-visibility"), OPEN).unwrap();
        let yes = "--allow-exposure";
        let place = format!("{}:s.py:1:10", &bad[..12]);
        l.add("commit", open, &["commit", "-m", "m", yes]);
        l.add("push", nothing, &["push", "opens", "--to", "../hub", yes]);
        l.add("merge", nothing, &["merge", "opens", yes]);
        l.add(
            "pull",
            |at| {
                ok(&at.join("w"), &["switch", "held"]);
                let hub = sc::repo::Repo::open(&at.join("hub")).unwrap();
                let p = at.join("hub/.sc/refs.json");
                let mut refs: serde_json::Value =
                    serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
                refs["branches"]["held"] = hub.branches().unwrap()["opened"].clone().into();
                fs::write(p, refs.to_string()).unwrap();
            },
            &["pull", "held", "--from", "../hub", yes],
        );
        l.add(
            "undo",
            |at| {
                let w = at.join("w");
                fs::write(w.join(".sc-visibility"), OPEN).unwrap();
                ok(&w, &["commit", "-m", "open", "--allow-exposure"]);
                ok(&w, &["undo"]);
                fs::write(w.join(".sc-visibility"), OPEN).unwrap();
                ok(&w, &["commit", "-m", "open", "--allow-exposure"]);
                fs::write(w.join(".sc-visibility"), SHUT).unwrap();
                ok(&w, &["commit", "-m", "shut"]);
            },
            &["undo", yes],
        );
        l.add(
            "import",
            |at| {
                let g = at.join("g");
                let git = |a: &[&str]| {
                    let o = Command::new("git")
                        .current_dir(&g)
                        .args(["-c", "user.name=t", "-c", "user.email=t@studio.example"])
                        .args(a)
                        .env("GIT_CONFIG_GLOBAL", "/dev/null")
                        .env("GIT_CONFIG_NOSYSTEM", "1")
                        .output()
                        .unwrap();
                    assert!(o.status.success(), "{o:?}");
                };
                git(&["init", "-q", "-b", "fromgit"]);
                for rules in [SHUT, OPEN] {
                    fs::write(g.join(".sc-visibility"), rules).unwrap();
                    git(&["add", "."]);
                    git(&["commit", "-q", "-m", "m"]);
                    if rules == SHUT {
                        ok(&at.join("w"), &["git", "import", "../g"]);
                    }
                }
            },
            &["git", "import", "../g", yes],
        );
        l.add(
            "secret",
            nothing,
            &["push", "leaks", "--to", "../hub", "--allow-secret", &place],
        );
        let approve = ["approve", "theirs", "--into", "main", "--as", "ann"];
        l.add(
            "approve",
            nothing,
            &[&approve[..], &["--key", "../approver"]].concat(),
        );
        l.add(
            "rules",
            |at| {
                let p = at.join("w/.sc-governance");
                let mut rules = fs::read_to_string(&p).unwrap();
                rules += "branch more\n";
                fs::write(p, rules).unwrap();
            },
            &["commit", "-m", "rules"],
        );
        let sign = ["verify", "theirs", "--into", "main", "--as", "ci"];
        l.add(
            "sign",
            nothing,
            &[&sign[..], &["--runner-key", "../runner"]].concat(),
        );
        l.add(
            "tests",
            |at| fs::write(at.join("w/tests/t.rs"), "#[test]\nfn adds() {}\n").unwrap(),
            &["commit", "-m", "tests"],
        );
        l.at_hub("first", nothing, &["queue", "first", "1"]);
        l.at_hub("pause", nothing, &["queue", "pause", "--reason", "x"]);
        l.at_hub(
            "resume",
            |at| drop(ok(&at.join("hub"), &["queue", "pause", "--reason", "x"])),
            &["queue", "resume"],
        );
        l.add(
            "unlock",
            nothing,
            &["unlock", "a", "--break", "--reason", "x"],
        );
        l.add("lock", nothing, &["lock", ".sc-visibility"]);
        l
    }

    fn add(&mut self, name: &'static str, ready: fn(&Path), args: &[&str]) {
        let command = ["w"].iter().chain(args).map(|a| a.to_string()).collect();
        self.cases.push(Case {
            name,
            ready,
            command,
        });
    }

    fn at_hub(&mut self, name: &'static str, ready: fn(&Path), args: &[&str]) {
        self.add(name, ready, args);
        self.cases.last_mut().unwrap().command[0] = "hub".into();
    }

    /// The case in a folder of its own.
    fn ready(&self, c: &Case, way: &str) -> PathBuf {
        let at = self.d.path().join(format!("{way}-{}", c.name));
        copy(&self.d.path().join("all"), &at);
        // It is kept as a whole path.
        ok(&at.join("w"), &["remote", "../hub"]);
        (c.ready)(&at);
        at
    }

    /// The case as a line for the shell, which leaves what `sc` said in
    /// `said`, and always passes.
    fn line(&self, c: &Case, at: &Path) -> String {
        let q = |p: &Path| format!("\"{}\"", p.display());
        let cd = if cfg!(windows) { "cd /d" } else { "cd" };
        let args: Vec<String> = c.command[1..].iter().map(|a| format!("\"{a}\"")).collect();
        format!(
            "{cd} {} && {} {} > {} 2>&1 || exit 0",
            q(&at.join(&c.command[0])),
            q(Path::new(env!("CARGO_BIN_EXE_sc"))),
            args.join(" "),
            q(&self.said(at)),
        )
    }

    fn said(&self, at: &Path) -> PathBuf {
        at.join("said")
    }

    /// A project whose rules start every case, by a check or an audit.
    fn outer(&self, way: &str, kind: &str) -> (PathBuf, Vec<Ready>) {
        let mut rules = String::from("branch main\n");
        let mut ready = vec![];
        for c in &self.cases {
            let at = self.ready(c, way);
            rules += &format!("{kind} {} {}\n", c.name, self.line(c, &at));
            let was = state(&at);
            ready.push((at, was));
        }
        let w = self.d.path().join(format!("{way}/w"));
        fs::create_dir_all(&w).unwrap();
        ok(&w, &["init"]);
        fs::write(w.join(".sc-visibility"), OPEN).unwrap();
        fs::write(w.join(".sc-governance"), rules).unwrap();
        ok(&w, &["commit", "-m", "start"]);
        ok(&w, &["init", "--bare", "../hub"]);
        ok(&w, &["remote", "../hub"]);
        ok(&w, &["push"]);
        ok(&w, &["switch", "-c", "change"]);
        fs::write(w.join("x"), "x\n").unwrap();
        ok(&w, &["commit", "-m", "x"]);
        (w, ready)
    }

    #[track_caller]
    fn all_refused(&self, ready: &[Ready]) {
        for (at, was) in ready {
            let said = fs::read_to_string(self.said(at))
                .unwrap_or_else(|e| panic!("{}: did not run: {e}", at.display()));
            let why = ["agent", "person"].iter().any(|w| said.contains(w));
            assert!(why, "{}: {said}", at.display());
            assert!(&state(at) == was, "{}: changed: {said}", at.display());
        }
    }
}

/// Each is something a person can do there, or the others prove nothing.
#[test]
fn a_person_does_each_of_them_and_an_agent_none() {
    let l = Lab::new();
    for c in &l.cases {
        let args: Vec<&str> = c.command[1..].iter().map(String::as_str).collect();
        let at = l.ready(c, "agent");
        let was = state(&at);
        let o = sc(&at.join(&c.command[0]), Some("bot"), &args);
        assert!(!o.status.success(), "{}: {}", c.name, said(&o));
        assert!(state(&at) == was, "{}: {}", c.name, said(&o));
        let o = sc(&at.join(&c.command[0]), None, &args);
        assert!(o.status.success(), "{}: {}", c.name, said(&o));
        assert!(state(&at) != was, "{}: {}", c.name, said(&o));
    }
}

#[test]
fn t222_a_check_that_verify_runs_is_no_person() {
    let l = Lab::new();
    for (way, who) in [("va", Some("bot")), ("vp", None)] {
        let (w, ready) = l.outer(way, "check");
        let o = sc(&w, who, &["verify", "change", "--into", "main"]);
        assert!(o.status.success(), "{}", said(&o));
        l.all_refused(&ready);
    }
}

#[test]
fn t222_a_check_that_the_queue_runs_is_no_person() {
    let l = Lab::new();
    let boxed = sc::agent::no_box().is_none();
    for (way, who) in [("qa", Some("bot")), ("qp", None)] {
        let (w, ready) = l.outer(way, "check");
        ok(&w, &["push"]);
        let o = sc(&w, Some("bot"), &["queue", "add", "change"]);
        assert!(o.status.success(), "{}", said(&o));
        let mut args = vec!["queue", "run", "--once"];
        // In the sandbox a check does not even find them, unless a person
        // opens them; an agent opens nothing.
        let open = ready.iter().map(|(at, _)| at.display().to_string());
        let open: Vec<String> = open.collect();
        if who.is_none() && boxed {
            args.extend(open.iter().flat_map(|p| ["--write", p]));
        } else if who.is_none() {
            args.push("--whole-computer");
        }
        let o = sc(&w, who, &args);
        if who.is_none() {
            assert!(o.status.success(), "{}", said(&o));
            l.all_refused(&ready);
            continue;
        }
        assert_eq!(o.status.success(), boxed, "{}", said(&o));
        for (at, was) in &ready {
            assert!(!l.said(at).exists(), "{}", at.display());
            assert!(&state(at) == was, "{}: changed", at.display());
        }
    }
}

#[test]
fn t222_an_audit_is_no_person() {
    let l = Lab::new();
    for (way, who) in [("aa", Some("bot")), ("ap", None)] {
        let (w, ready) = l.outer(way, "audit");
        sc(&w, who, &["audits", "change", "--into", "main"]);
        l.all_refused(&ready);
    }
}

/// All the way down: `sc` in a check of `sc` in a check. It acts for the
/// agent that started the first, by name.
#[test]
fn t222_what_a_check_starts_stays_the_agents() {
    let l = Lab::new();
    let (w, ready) = l.outer("deep", "check");
    let top = l.d.path().join("top");
    fs::create_dir_all(&top).unwrap();
    ok(&top, &["init"]);
    let inner = Case {
        name: "inner",
        ready: |_| {},
        command: ["w", "verify", "change", "--into", "main"]
            .map(String::from)
            .into(),
    };
    let new = l.d.path().join("new");
    let commit = Case {
        name: "commit",
        ready: |_| {},
        command: ["w", "commit", "-m", "m"].map(String::from).into(),
    };
    fs::create_dir_all(new.join("w")).unwrap();
    ok(&new.join("w"), &["init"]);
    fs::write(new.join("w/a"), "a\n").unwrap();
    fs::write(new.join("w/.sc-visibility"), OPEN).unwrap();
    let rules = format!(
        "branch main\ncheck a {}\ncheck b {}\n",
        l.line(&inner, w.parent().unwrap()),
        l.line(&commit, &new),
    );
    fs::write(top.join(".sc-visibility"), OPEN).unwrap();
    fs::write(top.join(".sc-governance"), rules).unwrap();
    ok(&top, &["commit", "-m", "start"]);
    let o = sc(&top, Some("bot"), &["verify", "main", "--into", "main"]);
    assert!(o.status.success(), "{}", said(&o));
    l.all_refused(&ready);
    let log = ok(&new.join("w"), &["log", "--json"]);
    assert!(log.contains("\"agent\":\"bot\""), "{log}");
}

/// A name that is no text is a name all the same.
#[cfg(unix)]
#[test]
fn t222_an_agent_with_an_unreadable_name_is_one() {
    use std::os::unix::ffi::OsStrExt;
    let l = Lab::new();
    let c = l.cases.iter().find(|c| c.name == "secret").unwrap();
    let w = l.ready(c, "odd").join("w");
    let o = Command::new(env!("CARGO_BIN_EXE_sc"))
        .current_dir(w)
        .args(&c.command[1..])
        .env("SC_PERSON", "ann")
        .env("SC_AGENT", std::ffi::OsStr::from_bytes(b"\xff"))
        .output()
        .unwrap();
    assert!(said(&o).contains("an agent cannot"), "{}", said(&o));
}
