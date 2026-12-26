//! A shared repository, a clone and a lander, for tests of the queue.
#![allow(dead_code)]

use sc::crypto::Key;
use sc::repo::{By, CommitOpts, Lander, LanderOpts, QueueEntry, QueueState, Repo, RepoError, Step};
use sc::vault::Vault;
use std::fs;
use std::path::{Path, PathBuf};

pub fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}

pub fn agent(a: &str) -> By {
    By {
        person: Some("p".into()),
        agent: Some(a.into()),
        model: Some("m".into()),
    }
}

/// Whether checks run in the sandbox here, as they should. Where they must
/// (`SC_TEST_BOX=must`, in CI), a test that would go without it fails.
pub fn boxed() -> bool {
    let why = sc::agent::no_box();
    let must = std::env::var_os("SC_TEST_BOX").is_some_and(|v| v == "must");
    assert!(why.is_none() || !must, "{why:?}");
    why.is_none()
}

/// Every folder of [`signals`].
fn all_signals() -> &'static Path {
    static ALL: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ALL.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("sc-signals-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    })
}

/// A folder that a test and the checks in it both reach, to tell each other
/// something.
pub fn signals() -> tempfile::TempDir {
    tempfile::tempdir_in(all_signals()).unwrap()
}

/// How a lander works here: in the sandbox where there is one, with
/// [`signals`] open.
pub fn opts() -> LanderOpts {
    LanderOpts {
        whole_computer: !boxed(),
        write: vec![all_signals().to_path_buf()],
        program: Some(env!("CARGO_BIN_EXE_sc").into()),
        ..Default::default()
    }
}

/// The same for `sc queue run`.
pub fn run_args() -> Vec<String> {
    match boxed() {
        true => vec!["--write".into(), all_signals().display().to_string()],
        false => vec!["--whole-computer".into()],
    }
}

/// [`opts`] for `by`: an agent opens nothing.
pub fn opts_of(by: &By) -> LanderOpts {
    let mut o = opts();
    if by.agent.is_some() {
        o.write.clear();
    }
    o
}

/// Passes unless there is a file `bad`, or both `left` and `right`.
pub fn check() -> &'static str {
    if cfg!(windows) {
        "check tests if exist bad (echo bad is here&exit /b 1) else if exist left if exist right (echo both sides&exit /b 1)"
    } else {
        "check tests if test -e bad; then echo bad is here; exit 1; elif test -e left && test -e right; then echo both sides; exit 1; fi"
    }
}

/// Whether the commands of this file are for `sh` everywhere.
fn for_sh() -> bool {
    env!("CARGO_CRATE_NAME").starts_with("redteam")
}

/// A command that takes `secs` seconds.
pub fn sleep(secs: u32) -> String {
    if cfg!(windows) && !for_sh() {
        format!("ping -n {} 127.0.0.1 >NUL", secs + 1)
    } else {
        format!("sleep {secs}")
    }
}

/// Rules whose commands are written for `sh`, for this computer: on Windows,
/// where checks run in `cmd`, each one starts the `sh` that comes with Git.
/// Those of `queue.rs` are written for both and need no Git.
pub fn rules_here(rules: &str, at: &Path) -> String {
    if !cfg!(windows) || !for_sh() {
        return rules.to_string();
    }
    static SH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let sh = SH.get_or_init(|| {
        let git = std::process::Command::new("git")
            .arg("--exec-path")
            .output();
        let git = String::from_utf8(git.expect("needs Git for Windows").stdout).unwrap();
        let up = |n| Path::new(git.trim()).ancestors().nth(n);
        let sh = |p: &Path| Some(p.join("usr/bin/sh.exe")).filter(|p| p.is_file());
        (0..5).filter_map(up).find_map(sh).expect("sh beside git")
    });
    let line = |l: &str| {
        let mut w = l.splitn(3, ' ');
        let (Some(kind @ ("check" | "audit")), Some(name), Some(cmd)) =
            (w.next(), w.next(), w.next())
        else {
            return l.to_string();
        };
        if cmd.starts_with("if exist") || cmd.starts_with("ping ") {
            return l.to_string();
        }
        // Outside the repository. Named by what it holds, so that the same
        // command stays the same line.
        let n = cmd.bytes().fold(7u64, |h, b| {
            h.wrapping_mul(1_099_511_628_211) ^ u64::from(b)
        });
        let (script, start) = (at.join(format!("{n}.sh")), at.join(format!("{n}.cmd")));
        fs::write(&script, format!("PATH=/usr/bin:$PATH\n{cmd}\n")).unwrap();
        let run = format!("@\"{}\" \"{}\"\r\n", sh.display(), script.display());
        fs::write(&start, run).unwrap();
        // The rules protect the scripts that a line names, so it names them
        // still. (Nothing reads these words.)
        let named = |w: &&str| w.ends_with(".sh") && !w.contains(['"', '\'', '%', '&', ';']);
        let named: Vec<&str> = cmd.split_whitespace().filter(named).collect();
        let line = format!("{kind} {name} {} {}", start.display(), named.join(" "));
        line.trim_end().to_string()
    };
    rules.lines().map(|l| line(l) + "\n").collect()
}

pub struct Q {
    pub d: tempfile::TempDir,
    pub w: Repo,
    pub hub: PathBuf,
}

impl Q {
    pub fn new(rules: &str) -> Q {
        Q::with("public **\n", rules, None)
    }

    pub fn with(policy: &str, rules: &str, v: Option<(&Vault, &Vault)>) -> Q {
        let d = tempfile::tempdir().unwrap();
        let (root, hub) = (d.path().join("w"), d.path().join("hub"));
        fs::create_dir_all(&root).unwrap();
        let w = Repo::init(&root).unwrap();
        fs::write(root.join(".sc-visibility"), policy).unwrap();
        fs::write(root.join(".sc-governance"), rules_here(rules, d.path())).unwrap();
        fs::write(root.join("start"), "start\n").unwrap();
        let mut q = Q { d, w, hub };
        q.commit("start", &person("ann"), v.map(|v| v.0)).unwrap();
        Repo::init_bare(&q.hub, None).unwrap();
        q.w.push(
            &q.hub,
            "main",
            &person("ann"),
            v.map(|v| v.0),
            v.map(|v| v.1),
        )
        .unwrap();
        q.w.set_remote(&q.hub).unwrap();
        q
    }

    pub fn commit(&mut self, m: &str, by: &By, v: Option<&Vault>) -> Result<String, RepoError> {
        let opts = CommitOpts {
            message: m.into(),
            by: by.clone(),
            ..Default::default()
        };
        self.w.commit(&opts, v).map(|c| c.id)
    }

    /// A branch off `main` as it was at the start, with these files.
    pub fn branch(&mut self, name: &str, files: &[(&str, &str)], by: &By) -> String {
        self.w.switch("main", None, false, by).unwrap();
        self.w.switch(name, None, true, by).unwrap();
        self.more(name, files, by)
    }

    pub fn more(&mut self, name: &str, files: &[(&str, &str)], by: &By) -> String {
        self.w.switch(name, None, false, by).unwrap();
        for (p, s) in files {
            let f = self.w.root().join(p);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            let s = match *p {
                ".sc-governance" => &rules_here(s, self.d.path()),
                _ => *s,
            };
            fs::write(f, s).unwrap();
        }
        self.commit(name, by, None).unwrap()
    }

    pub fn add(&self, name: &str, by: &By) -> QueueEntry {
        self.w.queue_add(name, "main", "", by, None, None).unwrap()
    }

    pub fn put(&mut self, name: &str, files: &[(&str, &str)]) -> QueueEntry {
        self.branch(name, files, &agent("claude"));
        self.add(name, &agent("claude"))
    }

    /// One that tests each change by itself, for tests that go step by step.
    pub fn one_by_one(&self) -> Lander {
        let opts = LanderOpts { batch: 1, ..opts() };
        self.lander_with(opts, None).unwrap()
    }

    pub fn lander(&self) -> Lander {
        self.lander_with(opts(), None).unwrap()
    }

    pub fn lander_with(
        &self,
        opts: LanderOpts,
        runner: Option<(String, Key)>,
    ) -> Result<Lander, RepoError> {
        let bench = self.d.path().join("bench");
        Lander::start(&self.hub, &bench, opts, &person("ops"), runner, None, None)
    }

    pub fn entry(&self, id: u64) -> QueueEntry {
        self.w.queue_entry(id).unwrap()
    }

    pub fn state(&self, id: u64) -> QueueState {
        self.entry(id).state
    }

    pub fn hub(&self) -> Repo {
        Repo::open(&self.hub).unwrap()
    }

    pub fn tip(&self) -> String {
        self.hub().branches().unwrap()["main"].clone()
    }

    pub fn has(&self, path: &str) -> bool {
        self.hub().read_file(&self.tip(), path, None).is_ok()
    }

    /// The promise, read from the shared repository alone: at every commit
    /// `main` was moved to, the check passes, and nothing it had before is
    /// missing from the history after.
    pub fn main_always_worked(&self) {
        self.main_always_worked_on(|hub, at| {
            let has = |p: &str| hub.read_file(at, p, None).is_ok();
            !has("bad") && !(has("left") && has("right"))
        });
    }

    /// [`Q::main_always_worked`] for another check.
    pub fn main_always_worked_on(&self, works: impl Fn(&Repo, &str) -> bool) {
        let hub = self.hub();
        let moves: Vec<_> = hub
            .journal_entries()
            .unwrap()
            .into_iter()
            .filter(|e| e.branch == "main")
            .collect();
        for m in &moves {
            let new = m.new.as_deref().unwrap();
            assert!(works(&hub, new), "broken at {new}");
            if let Some(old) = &m.old {
                let all = hub.log(new, usize::MAX).unwrap();
                assert!(
                    all.iter().any(|(id, _)| id == old),
                    "{old} is lost in {new}"
                );
            }
        }
        let e = hub.evidence("main", 0, None).unwrap();
        assert!(e.ok, "{:?}", serde_json::to_string(&e).unwrap());
    }
}

/// Works until nothing is left to try. Gives the last word.
pub fn drain(l: &mut Lander) -> Option<String> {
    for _ in 0..200 {
        if let Step::Idle { why } = l.step().unwrap() {
            return why;
        }
    }
    panic!("the lander never came to rest");
}

pub fn rules() -> String {
    format!("branch main\n{}\n", check())
}
