//! A shared repository, a clone and a lander, for tests of the queue.
#![allow(dead_code)]

use sc::crypto::Key;
use sc::repo::{By, CommitOpts, Lander, LanderOpts, QueueEntry, QueueState, Repo, RepoError, Step};
use sc::vault::Vault;
use std::fs;
use std::path::PathBuf;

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

/// Passes unless there is a file `bad`, or both `left` and `right`.
pub fn check() -> &'static str {
    if cfg!(windows) {
        "check tests if exist bad (echo bad is here&exit /b 1) else if exist left if exist right (echo both sides&exit /b 1)"
    } else {
        "check tests if test -e bad; then echo bad is here; exit 1; elif test -e left && test -e right; then echo both sides; exit 1; fi"
    }
}

/// A command that takes `secs` seconds.
pub fn sleep(secs: u32) -> String {
    if cfg!(windows) {
        format!("ping -n {} 127.0.0.1 >NUL", secs + 1)
    } else {
        format!("sleep {secs}")
    }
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
        fs::write(root.join(".sc-governance"), rules).unwrap();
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

    pub fn lander(&self) -> Lander {
        self.lander_with(LanderOpts::default(), None).unwrap()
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
        let hub = self.hub();
        let moves: Vec<_> = hub
            .journal_entries()
            .unwrap()
            .into_iter()
            .filter(|e| e.branch == "main")
            .collect();
        for m in &moves {
            let new = m.new.as_deref().unwrap();
            let at = |p: &str| hub.read_file(new, p, None).is_ok();
            assert!(
                !at("bad") && !(at("left") && at("right")),
                "broken at {new}"
            );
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
