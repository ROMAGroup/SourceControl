//! The lander: works through the landing queue ([`super::queue`]).
//!
//! It has no power of its own. In a private clone of the shared repository
//! (the bench) it merges what waits, runs `sc verify` on the result, merges
//! that and pushes: the same calls a person makes by hand, judged by the
//! same rules, once on the bench and again by the shared repository. What it
//! decides is only the order, and whom a failure belongs to.
//!
//! What it promises: every commit it moves the branch to was tested as
//! exactly the files it holds, and holds everything the branch had before.
//! Design and limits: `docs/queue.md`.

use super::queue::{
    Blocked, Broken, Entry as Queued, Live, QueueState, Table, Trying, Why, clean_output, event,
    plain_event, some_names,
};
use super::*;
use std::sync::Arc;
use std::time::Duration;

/// The bench's own branches: one is checked out while the other is set.
const SCRATCH: [&str; 2] = ["sc-queue-a", "sc-queue-b"];
/// Marks a directory as a bench, so that nothing else is ever cleared.
const BENCH_MARK: &str = "sc-queue-bench";
/// How long a new lander waits for one that is just leaving, or for a
/// status command that is just looking.
const LOCK_WAIT: Duration = Duration::from_secs(2);

/// How a lander works.
#[derive(Debug, Clone)]
pub struct LanderOpts {
    /// The branch it lands on.
    pub onto: String,
    /// Longest one check may take.
    pub check_limit: Duration,
    /// How often a change that failed is tried again before it is sent
    /// back: a check can fail by chance.
    pub retries: u32,
}

impl Default for LanderOpts {
    fn default() -> Self {
        LanderOpts {
            onto: "main".into(),
            check_limit: Duration::from_secs(60 * 60),
            retries: 1,
        }
    }
}

/// What one [`Lander::step`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
pub enum Step {
    /// Nothing can be tried now.
    Idle {
        /// Why, when something waits.
        why: Option<String>,
    },
    /// These are on the branch now, at this commit.
    Landed {
        /// The entries.
        entries: Vec<u64>,
        /// The branch's new commit.
        commit: String,
    },
    /// This one was sent back.
    SentBack {
        /// The entry.
        entry: u64,
        /// Why.
        why: Why,
    },
    /// Something changed; there may be more to do.
    Again {
        /// What, in words.
        what: String,
    },
}

/// Whether an entry can be tried now.
enum Ready {
    /// Yes; whether it needs (and has) a person's approval.
    Yes { approved: bool },
    /// No, and it stays in line.
    Not(Blocked),
    /// It can never land like this.
    Never(Why),
}

/// What testing a commit said.
enum Tested {
    Passed,
    /// A check failed: its name and what it printed.
    Failed(String, Option<String>),
    /// The checks pass, but these need a person's approval: tests edited to
    /// fit, or an audit's findings.
    NeedsPerson(Vec<String>),
}

/// Names of private files ([`Lander::hidden_names`]).
struct Hidden(Vec<String>);

impl Hidden {
    /// `text`, unless it says one of the names.
    fn text(&self, text: String, onto: &str) -> String {
        let low = text.to_lowercase();
        if !self.0.iter().any(|n| low.contains(n.as_str())) {
            return text;
        }
        format!(
            "the reason names a private file, so it is not written here. Merge {onto} into the branch on your side, or run `sc verify <branch> --into {onto}`, to see it."
        )
    }

    fn names(&self, names: Vec<String>) -> Vec<String> {
        let hide = |n: String| match self.0.iter().any(|h| n.to_lowercase().contains(h.as_str())) {
            true => "(a private file)".to_string(),
            false => n,
        };
        names.into_iter().map(hide).collect()
    }
}

/// A lander at work on one branch of a shared repository. While it exists,
/// no other one can be made for the same repository.
pub struct Lander {
    hub: Repo,
    bench: Repo,
    opts: LanderOpts,
    by: By,
    runner: Option<(String, crypto::Key)>,
    v: Option<Vault>,
    hub_vault: Option<Vault>,
    limits: Arc<CheckLimits>,
    live: Arc<std::sync::Mutex<Live>>,
    /// Files ([`Lander::files_of`]) that passed the branch's checks here.
    good: HashSet<String>,
    /// Entries tried since the branch was found broken, at which commit.
    tried: HashSet<(u64, String)>,
    /// What failed, by files, to tell a flaky check from a broken change.
    failures: HashMap<String, String>,
    /// The last answer for an entry, and what it was worked out from.
    seen: HashMap<u64, (String, Option<Blocked>)>,
    _held: crate::lockfile::Held,
}

impl Lander {
    /// Starts a lander for the shared repository at `hub`, with its bench in
    /// the directory `bench` (made when missing; only ever one's own). `v` is this person's own vault, needed
    /// when the repository has private files, `hub_vault` the shared one.
    /// `runner` signs results; an agent cannot.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        hub: &Path,
        bench: &Path,
        opts: LanderOpts,
        by: &By,
        runner: Option<(String, crypto::Key)>,
        v: Option<Vault>,
        hub_vault: Option<Vault>,
    ) -> Result<Lander> {
        let hub = Repo::open(hub)?;
        check_branch_name(&opts.onto)?;
        hub.queue_can_land(&opts.onto, hub_vault.as_ref())?;
        if runner.is_some() && by.agent.is_some() {
            return Err(RepoError::Governance(
                "an agent cannot sign check results; the runner key belongs to CI or a person"
                    .into(),
            ));
        }
        fs::create_dir_all(hub.queue_path(""))?;
        let held = crate::lockfile::lock(&hub.queue_path("lander.lock"), LOCK_WAIT)?
            .ok_or_else(|| RepoError::Usage("a lander is already at work here".into()))?;
        let live = Arc::new(std::sync::Mutex::new(Live {
            onto: opts.onto.clone(),
            trying: vec![],
        }));
        let (shown, at) = (live.clone(), hub.queue_path("live.json"));
        let limits = Arc::new(CheckLimits {
            each: opts.check_limit,
            stop: AtomicBool::new(false),
            started: Box::new(move |check| {
                let mut l = shown.lock().expect("live");
                for t in &mut l.trying {
                    (t.check, t.since) = (check.to_string(), now());
                }
                write_live(&at, &l);
            }),
        });
        let mut l = Lander {
            bench: open_bench(&hub, bench, by, v.as_ref(), hub_vault.as_ref())?,
            hub,
            opts,
            by: by.clone(),
            runner,
            v,
            hub_vault,
            limits: limits.clone(),
            live,
            good: HashSet::new(),
            tried: HashSet::new(),
            failures: HashMap::new(),
            seen: HashMap::new(),
            _held: held,
        };
        l.bench.limits = Some(limits);
        l.show(None);
        Ok(l)
    }

    /// Setting this ends what is being tested; the step under way returns an
    /// error and nothing lands.
    pub fn stop_flag(&self) -> impl Fn() + Send + Sync + use<> {
        let l = self.limits.clone();
        move || l.stop.store(true, Relaxed)
    }

    /// Does the next thing: lands an entry, sends one back, or finds that
    /// there is nothing to do now. An error is a fault of the set-up (a
    /// missing key, a full disk), never of an entry.
    pub fn step(&mut self) -> Result<Step> {
        let onto = self.opts.onto.clone();
        // A lander that lived on under other files would test the past.
        self.hub = Repo::open(&self.hub.root)?;
        let table = self.hub.read_queue()?;
        if let Some(p) = table.pause(&onto) {
            return Ok(idle(format!("stopped by {}: {}", p.by.display(), p.why)));
        }
        let tip = self.follow()?;
        self.can_sign(&tip)?;
        if let Some(step) = self.settle_landed(&table, &tip)? {
            return Ok(step);
        }
        let mut waits = None;
        for e in table.line(&onto) {
            if table.broken(&onto).is_some_and(|b| b.commit == tip)
                && self.tried.contains(&(e.id, tip.clone()))
            {
                waits = waits.or(Some(format!(
                    "{onto} fails its own checks, and nothing in line mends that"
                )));
                continue;
            }
            match self.ready(&e, &tip)? {
                Ready::Yes { approved } => {
                    if e.blocked.is_some() {
                        self.update(&e, "unblocked", |e| e.blocked = None)?;
                    }
                    return self.attempt(e, &tip, approved);
                }
                Ready::Not(b) => {
                    waits = waits.or(Some(format!("{}: {}", e.name(), b.why)));
                    if e.blocked.as_ref() != Some(&b) {
                        self.update(&e, "blocked", |e| e.blocked = Some(b))?;
                    }
                }
                Ready::Never(why) => return self.send_back(&e, why),
            }
        }
        Ok(Step::Idle { why: waits })
    }

    // ---- the branch and the bench ----

    /// Brings the shared branch to the bench as it is now, replacing
    /// whatever the bench had there. Returns its commit.
    fn follow(&mut self) -> Result<String> {
        let onto = &self.opts.onto;
        let gone = || RepoError::Usage(format!("the shared repository has no {onto:?} any more"));
        let tip = self.hub.branches()?.get(onto).cloned().ok_or_else(gone)?;
        self.fetch(&tip)?;
        let here = self.bench.branches()?.get(onto).cloned();
        if here.as_deref() != Some(tip.as_str()) || self.bench.current_branch()? == *onto {
            // Never with the branch checked out: its files would stay behind.
            self.work_at(&tip)?;
            self.set_branch(onto, &tip)?;
        }
        Ok(tip)
    }

    /// Refuses to work when nothing it tests would count: that is a fault of
    /// how it was started, not of anything in line.
    fn can_sign(&self, tip: &str) -> Result<()> {
        let onto = &self.opts.onto;
        let gov = self.bench.branch_rules(onto, Some(tip), self.v.as_ref())?;
        let runner = self.runner.as_ref().map(|(n, k)| (n.as_str(), k));
        match gov.refuses_runner(runner) {
            Some(why) => Err(RepoError::Usage(format!(
                "cannot land on {onto}: {why} (`sc queue run --as <runner> --runner-key <file>`)"
            ))),
            None => Ok(()),
        }
    }

    /// Copies a commit, its approvals and its private files to the bench.
    fn fetch(&self, commit: &str) -> Result<()> {
        let (mut commits, _) = self.hub.send_objects(&self.bench, commit)?;
        if !commits.iter().any(|c| c == commit) {
            commits.push(commit.to_string());
        }
        self.hub.send_records(&self.bench, &commits)?;
        let (from, to) = (self.hub_vault.as_ref(), self.v.as_ref());
        self.hub.send_private(&commits, from, to)?;
        Ok(())
    }

    /// Points a branch of the bench at a commit. The bench holds nothing of
    /// its own, so nothing is lost.
    fn set_branch(&self, name: &str, commit: &str) -> Result<()> {
        let _lock = self.bench.lock()?;
        let mut refs = self.bench.read_refs()?;
        if refs.branches.get(name).map(String::as_str) == Some(commit) {
            return Ok(());
        }
        let new = Some(commit.to_string());
        self.bench
            .move_branch(&mut refs, name, new, "queue", &self.by)
    }

    /// Checks out `commit` on a scratch branch of the bench.
    fn work_at(&self, commit: &str) -> Result<()> {
        if self.bench.merging().is_some() {
            self.bench.merge_abort(self.v.as_ref())?;
        }
        let here = self.bench.current_branch()?;
        let name = SCRATCH[usize::from(here == SCRATCH[0])];
        self.set_branch(name, commit)?;
        self.bench.switch(name, self.v.as_ref(), false, &self.by)
    }

    // ---- entries ----

    /// Changes an entry in the queue, if it still waits as `e` does. Gives
    /// what it is now, or `None` when someone changed it meanwhile.
    fn update(
        &self,
        e: &Queued,
        action: &str,
        f: impl FnOnce(&mut Queued),
    ) -> Result<Option<Queued>> {
        self.hub.change_queue(&self.by, &self.opts.onto, |t, out| {
            Ok(match t.entry(e.id) {
                Some(now) if now.state == QueueState::Waiting && now.commit == e.commit => {
                    let mut e = now.clone();
                    f(&mut e);
                    out.push(event(action, &e));
                    Some(e)
                }
                _ => None,
            })
        })
    }

    fn send_back(&mut self, e: &Queued, mut why: Why) -> Result<Step> {
        let hidden = self.hidden_names(&e.commit)?;
        why.summary = hidden.text(why.summary, &self.opts.onto);
        why.files = hidden.names(why.files);
        let done = self.update(e, "sent-back", |e| e.send_back(why.clone()))?;
        Ok(match done {
            Some(_) => Step::SentBack { entry: e.id, why },
            None => changed_meanwhile(e),
        })
    }

    /// Entries whose commit is on the branch have landed, whoever brought
    /// it there: this lander just before it was killed, or a person by hand.
    fn settle_landed(&mut self, table: &Table, tip: &str) -> Result<Option<Step>> {
        let mut entries = Vec::new();
        for e in table.line(&self.opts.onto) {
            if self.hub.is_ancestor(&e.commit, tip)? {
                let as_ = self.brought_by(&e.commit, tip)?;
                let landed = |e: &mut Queued| {
                    e.finish(QueueState::Landed);
                    e.landed_as = Some(as_);
                };
                if self.update(&e, "landed", landed)?.is_some() {
                    entries.push(e.id);
                }
            }
        }
        let commit = tip.to_string();
        Ok((!entries.is_empty()).then_some(Step::Landed { entries, commit }))
    }

    /// The commit on the branch's own line that brought `commit` there.
    fn brought_by(&self, commit: &str, tip: &str) -> Result<String> {
        let mut at = tip.to_string();
        loop {
            match self.hub.read_commit(&at)?.parents.into_iter().next() {
                Some(p) if at != commit && self.hub.is_ancestor(commit, &p)? => at = p,
                _ => return Ok(at),
            }
        }
    }

    /// What can be told about an entry before testing it.
    fn ready(&mut self, e: &Queued, tip: &str) -> Result<Ready> {
        self.fetch(&e.commit)?;
        let onto = self.opts.onto.clone();
        let day = (now() / 86_400) as i64;
        // The same question again and again while it waits: only what can
        // change the answer is looked at.
        let locks = self.hub.file_locks()?;
        let approvals = self.bench.approvals(&e.commit)?.len();
        let key = format!(
            "{} {tip} {day} {approvals} {locks:?} {:?}",
            e.commit, e.needs
        );
        if let Some((k, Some(b))) = self.seen.get(&e.id)
            && *k == key
        {
            return Ok(Ready::Not(b.clone()));
        }
        let r = self.judge_entry(e, tip, &onto, day)?;
        let blocked = match &r {
            Ready::Not(b) => Some(b.clone()),
            _ => None,
        };
        self.seen.insert(e.id, (key, blocked));
        Ok(r)
    }

    fn judge_entry(&self, e: &Queued, tip: &str, onto: &str, day: i64) -> Result<Ready> {
        let mut r = self.judge(e, tip, onto, day)?;
        if let Ready::Not(b) = &mut r {
            let why = std::mem::take(&mut b.why);
            b.why = self.hidden_names(&e.commit)?.text(why, onto);
        }
        Ok(r)
    }

    fn judge(&self, e: &Queued, tip: &str, onto: &str, day: i64) -> Result<Ready> {
        let refs = self.hub.read_refs()?;
        match self.hub.check_received_locks(&refs, Some(tip), &e.commit) {
            Err(RepoError::FileLocked(why)) => return Ok(blocked("locked", why)),
            r => r?,
        }
        let (b, v) = (&self.bench, self.v.as_ref());
        let gov = b.branch_rules(onto, Some(tip), v)?;
        let on = gov.is_protected_branch(onto);
        let range = b.range(tip, &e.commit)?;
        match b.check_agents_may(&gov, onto, &range, on, v) {
            Err(RepoError::Governance(why)) => return Ok(Ready::Never(refused(why))),
            r => r?,
        }
        let mut guarded: Vec<String> = Vec::new();
        if on {
            let from = match b.merge_base(tip, &e.commit)? {
                Some(m) => b.snapshot(&m, v)?,
                None => Snapshot::new(),
            };
            let changes = b.guarded(&gov, &from, &b.snapshot(&e.commit, v)?, v);
            guarded.extend(changes.into_iter().map(|c| c.path));
            guarded.extend(e.needs.iter().cloned());
        }
        let frozen = gov.frozen(onto, day).is_some();
        if guarded.is_empty() && !frozen {
            return Ok(Ready::Yes { approved: false });
        }
        // Approvals given before an audit found something do not cover it.
        let start = b.merge_base(tip, &e.commit)?;
        let after = match b.check_status(&gov, &e.commit, onto, start.as_deref())? {
            CheckStatus::Passed { audits_time, .. } => audits_time,
            _ => None,
        };
        let (problem, _) =
            b.approval_problem(&gov, onto, &range, &e.commit, &guarded, day, after)?;
        Ok(match problem {
            Some(why) => blocked("needs-approval", why),
            None => Ready::Yes { approved: true },
        })
    }

    // ---- trying one ----

    /// Tests `e` as `tip` would be with it, and lands it when it passes.
    fn attempt(&mut self, e: Queued, tip: &str, approved: bool) -> Result<Step> {
        // An approval covers one commit exactly, so an approved change is
        // tested and merged as itself. Any other is merged first, and what
        // is tested is what the branch will hold.
        let commit = if approved {
            e.commit.clone()
        } else {
            match self.combine(&e, tip)? {
                Ok(c) => c,
                Err(why) => return self.send_back(&e, why),
            }
        };
        let files = self.files_of(&commit)?;
        // An approval counts only when it was given after the audits' newest
        // result, so an approved change that passed here is not tested again.
        let tested = if approved && self.good.contains(&files) {
            Tested::Passed
        } else {
            self.show(Some(&e));
            let tested = self.test(&commit);
            self.show(None);
            tested?
        };
        if !matches!(tested, Tested::Failed(..)) {
            self.good.insert(files.clone());
            if let Some(check) = self.failures.remove(&files) {
                self.update(&e, "flaky", |e| {
                    if !e.flaky.contains(&check) {
                        e.flaky.push(check);
                    }
                })?;
            }
        }
        match tested {
            Tested::Passed => self.land(&e, &commit, tip, approved),
            Tested::Failed(check, output) => {
                self.failures.insert(files, check.clone());
                self.blame(e, tip, approved, check, output)
            }
            Tested::NeedsPerson(what) => {
                let what = self.hidden_names(&e.commit)?.names(what);
                let what = some_names(what.into_iter().map(|p| clean_output(&p)).collect());
                self.update(&e, "blocked", |e| e.needs = what)?;
                Ok(Step::Again {
                    what: format!("{} needs a person's approval", e.name()),
                })
            }
        }
    }

    /// Merges `e` onto `tip` on the bench. Gives the commit to test, or why
    /// it cannot be merged.
    fn combine(&mut self, e: &Queued, tip: &str) -> Result<std::result::Result<String, Why>> {
        self.work_at(tip)?;
        let message = format!("Merge {} for {}", e.name(), self.opts.onto);
        let v = self.v.as_ref();
        let merged = self
            .bench
            .merge_as(&e.commit, &e.branch, &message, &self.by, v);
        let r = match merged {
            Ok(m) if m.outcome == "conflicts" => Err(Why {
                kind: "conflict".into(),
                summary: format!(
                    "it changes the same places as {} does in {} file(s). Merge {} into {} on your side (`sc merge {}`), settle them, and put it in line again.",
                    self.opts.onto,
                    m.conflicts.len(),
                    self.opts.onto,
                    e.branch,
                    self.opts.onto
                ),
                files: some_names(m.conflicts),
                ..Default::default()
            }),
            Ok(_) => Ok(self.bench.head()?.expect("the bench is at a commit")),
            Err(err) if err.exit_code() == 1 => Err(refused(err.to_string())),
            Err(err) => return Err(err),
        };
        if self.bench.merging().is_some() {
            self.bench.merge_abort(v)?;
        }
        Ok(r)
    }

    /// Runs the branch's checks on a commit, as `sc verify` does.
    fn test(&self, commit: &str) -> Result<Tested> {
        let runner = self.runner.as_ref().map(|(n, k)| (n.as_str(), k));
        let (onto, v) = (&self.opts.onto, self.v.as_ref());
        // Results are told apart by the second, and of two in the same one
        // the failure counts: a second try is a new result only after it.
        while self
            .bench
            .check_records(commit)?
            .iter()
            .any(|r| r.time == now())
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        let r = self.bench.verify(commit, onto, runner, &self.by, v)?;
        let rec = &r.record;
        if let Some(c) = rec.checks.iter().find(|c| !c.ok) {
            let said = r.output.iter().find(|(n, _)| *n == c.name);
            let said = said.map(|(_, o)| o.as_str()).unwrap_or_default();
            return Ok(Tested::Failed(
                c.name.clone(),
                self.shareable(commit, said)?,
            ));
        }
        let mut needs = Vec::new();
        if rec.replay == "failed" {
            needs.extend(rec.restored.clone());
        }
        let tip = self.bench.branches()?.get(onto).cloned();
        let gov = self.bench.branch_rules(onto, tip.as_deref(), v)?;
        needs.extend(rec.blocking_audits(&gov).iter().map(|a| audit_item(a)));
        Ok(if needs.is_empty() || !gov.is_protected_branch(onto) {
            Tested::Passed
        } else {
            Tested::NeedsPerson(needs)
        })
    }

    /// What a check printed, when everyone who reads the queue may see it:
    /// not when it ran beside private files, and not when it holds what
    /// looks like a secret.
    fn shareable(&self, commit: &str, said: &str) -> Result<Option<String>> {
        let private = self.bench.read_commit(commit)?.private.is_some();
        let found = !crate::scan::scan_text(said).is_empty();
        Ok((!private && !found && !said.trim().is_empty()).then(|| clean_output(said)))
    }

    /// The names nobody may read in the queue, which everyone can: those of
    /// private files in `commit` or on the branch, and of folders that hold
    /// nothing else.
    fn hidden_names(&self, commit: &str) -> Result<Hidden> {
        let tip = self.bench.branches()?.get(&self.opts.onto).cloned();
        let (mut hidden, mut open) = (BTreeSet::new(), BTreeSet::new());
        for c in tip.iter().map(String::as_str).chain([commit]) {
            if self.bench.read_commit(c)?.private.is_none() {
                continue;
            }
            for (p, e) in &self.bench.snapshot(c, self.v.as_ref())? {
                let to = match e.class {
                    Class::Private => &mut hidden,
                    _ => &mut open,
                };
                let mut p = p.as_str();
                to.insert(p.to_lowercase());
                while let Some((up, _)) = p.rsplit_once('/') {
                    (p, _) = (up, to.insert(up.to_lowercase()));
                }
            }
        }
        Ok(Hidden(hidden.difference(&open).cloned().collect()))
    }

    /// Names the files of a commit, public and private: two commits with the
    /// same answer hold the same files.
    fn files_of(&self, commit: &str) -> Result<String> {
        let c = self.bench.read_commit(commit)?;
        if c.private.is_none() {
            return Ok(c.tree);
        }
        // (Every merge gets a new private manifest, even for equal files.)
        let mut h = blake3::Hasher::new();
        for (p, e) in &self.bench.snapshot(commit, self.v.as_ref())? {
            if e.class == Class::Private {
                h.update(format!("{}\0{}\0", p, e.key).as_bytes());
            }
        }
        Ok(format!("{} {}", c.tree, h.finalize().to_hex()))
    }

    /// `e` failed `check`, on top of `tip` (or, `approved`, by itself).
    /// Whose fault is that?
    fn blame(
        &mut self,
        e: Queued,
        tip: &str,
        approved: bool,
        check: String,
        output: Option<String>,
    ) -> Result<Step> {
        // Nobody is blamed for a branch that fails by itself.
        if let Some(check) = self.fails_alone(tip)? {
            self.tried.insert((e.id, tip.to_string()));
            return self.say_broken(tip, check);
        }
        let failed = e.failed + 1;
        if failed <= self.opts.retries {
            self.update(&e, "failed", |e| e.failed = failed)?;
            return Ok(Step::Again {
                what: format!("{} failed {check}; it is tried once more", e.name()),
            });
        }
        let onto = &self.opts.onto;
        let said = if approved {
            format!("it fails the check \"{check}\".")
        } else {
            format!("with it, {onto} fails the check \"{check}\"; without it, {onto} passes.")
        };
        let why = Why {
            kind: "check-failed".into(),
            summary: format!(
                "{said} Merge {onto} into {} to see the same (`sc pull`, `sc merge {onto}`), fix it, and put it in line again.",
                e.branch
            ),
            check: Some(check),
            output,
            files: vec![],
        };
        self.send_back(&e, why)
    }

    /// The check the branch fails by itself, at `tip`. Twice in a row: once
    /// can be chance, and it would stop everyone.
    fn fails_alone(&mut self, tip: &str) -> Result<Option<String>> {
        let table = self.hub.read_queue()?;
        if let Some(b) = table.broken(&self.opts.onto).filter(|b| b.commit == tip) {
            return Ok(Some(b.check.clone()));
        }
        let files = self.files_of(tip)?;
        let mut failed = None;
        for _ in 0..2 {
            if self.good.contains(&files) {
                return Ok(None);
            }
            self.show_entries(vec![]);
            let tested = self.test(tip);
            self.show(None);
            match tested? {
                Tested::Failed(check, _) => failed = Some(check),
                _ => {
                    self.good.insert(files.clone());
                }
            }
        }
        Ok(failed.filter(|_| !self.good.contains(&files)))
    }

    fn say_broken(&self, tip: &str, check: String) -> Result<Step> {
        let onto = &self.opts.onto;
        self.hub.change_queue(&self.by, onto, |t, out| {
            if t.broken(onto).is_none_or(|b| b.commit != tip) {
                let mut e = plain_event("broken");
                e.broken = Some(Broken {
                    commit: tip.into(),
                    check: check.clone(),
                    since: now(),
                });
                out.push(e);
            }
            Ok(())
        })?;
        Ok(Step::Again {
            what: format!("{onto} fails {check} by itself; looking for a change that mends it"),
        })
    }

    /// Moves the shared branch to `tip` plus the tested `commit`.
    fn land(&mut self, e: &Queued, commit: &str, tip: &str, approved: bool) -> Result<Step> {
        // Taken out, replaced or stopped while it was being tested: no.
        let onto = self.opts.onto.clone();
        let table = self.hub.read_queue()?;
        let same = |x: &Queued| x.state == QueueState::Waiting && x.commit == e.commit;
        if table.pause(&onto).is_some() || !table.entry(e.id).is_some_and(same) {
            return Ok(changed_meanwhile(e));
        }
        let landed = match self.merge_tested(e, commit, tip, approved)? {
            Ok(c) => c,
            Err(RepoError::Checks(why)) if approved => {
                // The approved change passes; together with what landed
                // since, it does not.
                self.work_at(tip)?;
                self.set_branch(&onto, tip)?;
                let failed = e.failed + 1;
                if failed > self.opts.retries {
                    return self.send_back(e, merged_fails(&onto, why));
                }
                self.update(e, "failed", |e| e.failed = failed)?;
                return Ok(Step::Again {
                    what: format!("{} failed beside {onto}; it is tried once more", e.name()),
                });
            }
            Err(err) => return self.refused_late(e, tip, err),
        };
        let (v, to) = (self.v.as_ref(), self.hub_vault.as_ref());
        match self.bench.push(&self.hub.root, &onto, &self.by, v, to) {
            Ok(_) => {}
            Err(RepoError::Behind(_)) => {
                return Ok(Step::Again {
                    what: format!("{onto} moved meanwhile; {} is tried again", e.name()),
                });
            }
            Err(err) if err.exit_code() == 1 => return self.refused_late(e, tip, err),
            Err(err) => return Err(err),
        }
        self.good.insert(self.files_of(&landed)?);
        self.tried.clear();
        self.seen.clear();
        self.hub.change_queue(&self.by, &onto, |t, out| {
            if t.broken(&onto).is_some() {
                out.push(plain_event("works"));
            }
            let mut e = t.entry(e.id).unwrap_or(e).clone();
            e.finish(QueueState::Landed);
            e.landed_as = Some(landed.clone());
            e.tested = true;
            out.push(event("landed", &e));
            Ok(())
        })?;
        Ok(Step::Landed {
            entries: vec![e.id],
            commit: landed,
        })
    }

    /// Merges the tested commit into the bench's copy of the branch and
    /// makes sure of the promise: the tested files exactly, on top of
    /// everything the branch had. The inner error is the rules' refusal.
    fn merge_tested(
        &mut self,
        e: &Queued,
        commit: &str,
        tip: &str,
        approved: bool,
    ) -> Result<std::result::Result<String, RepoError>> {
        let (onto, b) = (self.opts.onto.clone(), &self.bench);
        let v = self.v.as_ref();
        b.switch(&onto, v, false, &self.by)?;
        let message = format!("Land {} on {onto}", e.name());
        match b.merge_as(commit, &e.branch, &message, &self.by, v) {
            Ok(m) if m.outcome == "conflicts" => {
                b.merge_abort(v)?;
                return Ok(Err(RepoError::Conflicts(m.conflicts)));
            }
            Ok(_) => {}
            Err(err) => {
                if b.merging().is_some() {
                    b.merge_abort(v)?;
                }
                return match err.exit_code() {
                    1 => Ok(Err(err)),
                    _ => Err(err),
                };
            }
        }
        let new = b.head()?.expect("the branch has commits");
        let same = self.files_of(&new)? == self.files_of(commit)?;
        if !same {
            if !approved {
                return Err(RepoError::Corrupt(format!(
                    "merging the tested {} into {onto} gave other files than were tested; nothing landed",
                    &commit[..12]
                )));
            }
            // An approved change beside others that landed since: what the
            // branch will hold gets a result of its own.
            match self.test(&new)? {
                Tested::Passed => {}
                Tested::Failed(check, _) => {
                    return Ok(Err(RepoError::Checks(format!(
                        "the check \"{check}\" fails"
                    ))));
                }
                Tested::NeedsPerson(what) => {
                    return Ok(Err(RepoError::Governance(what.join(", "))));
                }
            }
        }
        for had in [tip, e.commit.as_str()] {
            if !self.bench.is_ancestor(had, &new)? {
                return Err(RepoError::Corrupt(format!(
                    "the merge for {} left out {}; nothing landed",
                    e.name(),
                    &had[..12]
                )));
            }
        }
        Ok(Ok(new))
    }

    /// The rules refuse what passed the tests: something changed while it
    /// ran (a lock, a freeze), or only the merge itself shows it.
    fn refused_late(&mut self, e: &Queued, tip: &str, err: RepoError) -> Result<Step> {
        self.work_at(tip)?;
        self.set_branch(&self.opts.onto, tip)?;
        self.seen.clear();
        let day = (now() / 86_400) as i64;
        match self.judge_entry(e, tip, &self.opts.onto, day)? {
            Ready::Not(b) => {
                self.update(e, "blocked", |e| e.blocked = Some(b))?;
                Ok(changed_meanwhile(e))
            }
            _ => self.send_back(e, refused(err.to_string())),
        }
    }

    // ---- telling ----

    fn show(&self, e: Option<&Queued>) {
        match e {
            Some(e) => self.show_entries(vec![e.id]),
            None => {
                let mut l = self.live.lock().expect("live");
                l.trying.clear();
                write_live(&self.hub.queue_path("live.json"), &l);
            }
        }
    }

    fn show_entries(&self, entries: Vec<u64>) {
        let mut l = self.live.lock().expect("live");
        l.trying = vec![Trying {
            entries,
            check: String::new(),
            since: now(),
        }];
        write_live(&self.hub.queue_path("live.json"), &l);
    }
}

impl Drop for Lander {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.hub.queue_path("live.json"));
    }
}

impl Repo {
    /// A folder name for the bench of this repository's queue for `onto`:
    /// two copies of one repository on this computer get two.
    pub fn bench_name(&self, onto: &str) -> Result<String> {
        check_branch_name(onto)?;
        let at = fs::canonicalize(&self.root)?;
        let which = content_hash(format!("{}\0{onto}", at.display()).as_bytes());
        Ok(format!("{}-{}", &self.id[..12], &which[..12]))
    }
}

/// Best effort: whoever watches sees it a little later.
fn write_live(at: &Path, l: &Live) {
    if let Ok(raw) = serde_json::to_vec(l) {
        let _ = vault::write_atomic(at, &raw);
    }
}

fn idle(why: String) -> Step {
    Step::Idle { why: Some(why) }
}

fn changed_meanwhile(e: &Queued) -> Step {
    Step::Again {
        what: format!("{} changed while it was being tested", e.name()),
    }
}

fn blocked(kind: &str, why: String) -> Ready {
    Ready::Not(Blocked {
        kind: kind.into(),
        why,
    })
}

fn refused(why: String) -> Why {
    Why {
        kind: "refused".into(),
        summary: why,
        ..Default::default()
    }
}

fn merged_fails(onto: &str, why: String) -> Why {
    Why {
        kind: "check-failed".into(),
        summary: format!(
            "it passes by itself, but not together with what landed on {onto} since it began: {why}. Merge {onto} into it, fix it, and have it approved again."
        ),
        ..Default::default()
    }
}

/// Opens the bench, or makes it: a clone in `at/tree`, beside a mark that
/// says the directory is ours to clear. Anything half done in it (a lander
/// was killed) is thrown away and cloned again; nothing in it is anyone's
/// work.
fn open_bench(
    hub: &Repo,
    at: &Path,
    by: &By,
    v: Option<&Vault>,
    hub_vault: Option<&Vault>,
) -> Result<Repo> {
    let (mark, tree) = (at.join(BENCH_MARK), at.join("tree"));
    match fs::read_to_string(&mark) {
        Ok(id) if id.trim() == hub.id => {}
        Ok(_) => {
            return Err(RepoError::Usage(format!(
                "{} is the bench of another repository",
                at.display()
            )));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        Err(_) => {
            if fs::read_dir(at).is_ok_and(|mut d| d.next().is_some()) {
                return Err(RepoError::Usage(format!(
                    "{} is not empty and not a bench of a queue; give another directory",
                    at.display()
                )));
            }
            if let Some(up) = at.parent() {
                fs::create_dir_all(up)?;
            }
            if !at.exists() {
                // Owner only: with a vault it holds private files as they are.
                stream::private_dir().create(at)?;
            }
            vault::write_atomic(&mark, hub.id.as_bytes())?;
        }
    }
    let usable = || -> Result<Repo> {
        let b = Repo::open(&tree)?;
        b.set_remote(&hub.root)?;
        match b.merging().is_none() && b.status()?.is_empty() {
            true => Ok(b),
            false => Err(RepoError::Dirty(vec![])),
        }
    };
    if let Ok(b) = usable() {
        return Ok(b);
    }
    if tree.exists() {
        fs::remove_dir_all(&tree)?;
    }
    Ok(Repo::clone_from(&hub.root, &tree, by, v, hub_vault)?.0)
}
