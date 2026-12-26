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

mod batch;

use super::locks::same_holder;
use super::queue::{
    Blocked, Broken, Clash, Entry as Queued, KILLED_KIND, Live, NOT_ALLOWED, QueueEvent,
    QueueState, Table, Trying, Why, all_shown, clean_output, event, plain_event, some_names,
};
use super::*;
use std::sync::Arc;
use std::time::Duration;

/// The bench's own branches: one is checked out while the other is set.
const SCRATCH: [&str; 2] = ["sc-queue-a", "sc-queue-b"];
/// Marks a directory as a bench, so that nothing else is ever cleared.
const BENCH_MARK: &str = "sc-queue-bench";
/// Times an entry is tested before it is sent back for never getting through.
const MOST_TRIES: u32 = 20;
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
    /// Most changes tested as one. 1: each by itself.
    pub batch: usize,
    /// States tested at the same time, each with a copy of the files and a
    /// run of the checks of its own.
    pub lanes: usize,
    /// How long after the branch was found to fail by itself it is tested
    /// again: the cause may have been outside it.
    pub recheck: Duration,
    /// Has the tests run with all that this program may do, not in a
    /// sandbox. Only a person may say so.
    pub whole_computer: bool,
    /// On Windows: holds the tests to writing in their copy, and to nothing
    /// else. Only a person may say so.
    pub writes_only: bool,
    /// Folders of the person's that the tests may read. A person's word too.
    pub see: Vec<PathBuf>,
    /// Folders that they may change. What one branch's tests leave there,
    /// those of the next one find.
    pub write: Vec<PathBuf>,
    /// What they must not see, wherever it is: the runner's key, a clone
    /// with private files in it.
    pub closed: Vec<PathBuf>,
    /// The `sc` that starts them in the sandbox, when it is not this program
    /// itself.
    pub program: Option<PathBuf>,
}

impl Default for LanderOpts {
    fn default() -> Self {
        LanderOpts {
            onto: "main".into(),
            check_limit: Duration::from_secs(60 * 60),
            retries: 1,
            batch: 8,
            lanes: 1,
            recheck: Duration::from_secs(10 * 60),
            whole_computer: false,
            writes_only: false,
            see: vec![],
            write: vec![],
            closed: vec![],
            program: None,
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

/// A shared repository on a host, for a lander on another computer. The lander
/// then works with a copy of it, which this keeps up to date. An error with exit
/// code 1 is the host's rules saying no; [`RepoError::Away`] passes by itself.
pub trait Far: Send + Sync {
    /// Makes `copy` hold what the host has: branches, commits in line with
    /// their approvals and results, locks and the line itself.
    fn refresh(&self, copy: &Repo) -> Result<()>;
    /// Hands over changes to the line for `onto` as it was at `last`
    /// ([`Repo::queue_from_lander`]) and learns the new one, also when the
    /// host's was another by then: `false`.
    fn change(&self, copy: &Repo, onto: &str, last: &str, events: Vec<QueueEvent>) -> Result<bool>;
    /// Pushes `branch` of the bench.
    fn push(&self, bench: &Repo, branch: &str, by: &By) -> Result<()>;
    /// Says that this lander is at work, and at what; `None`: it is leaving.
    /// Returns under which name the host knows it. No other one can work there
    /// until it left or was silent for a while.
    fn beat(&self, live: Option<&Live>) -> Result<By>;
}

/// How often a lander says that it still works.
const BEAT: Duration = Duration::from_secs(15);

/// Tells whoever watches what the lander does.
#[derive(Clone)]
enum Teller {
    /// The shared repository's own folder.
    File(PathBuf),
    /// `None`: it is leaving.
    Host(std::sync::mpsc::Sender<Option<Live>>),
}

impl Teller {
    /// Best effort: whoever watches sees it a little later.
    fn tell(&self, l: &Live) {
        match self {
            Teller::File(hub) => write_live(hub, l),
            Teller::Host(to) => {
                let _ = to.send(Some(l.clone()));
            }
        }
    }
}

/// Keeps saying to the host that the lander works, in a thread of its own: a
/// check can take an hour.
fn keep_beating(
    far: Arc<dyn Far>,
    said: std::sync::mpsc::Receiver<Option<Live>>,
    limits: Arc<CheckLimits>,
) -> std::thread::JoinHandle<()> {
    use std::sync::mpsc::RecvTimeoutError::Timeout;
    std::thread::spawn(move || {
        let mut now = Live::default();
        loop {
            match said.recv_timeout(BEAT) {
                Ok(l) => match said.try_iter().last().unwrap_or(l) {
                    Some(l) => now = l,
                    None => break,
                },
                Err(Timeout) => {}
                Err(_) => break,
            }
            // Out of reach is no reason to end; that another one took over
            // meanwhile is.
            if let Err(RepoError::Host(_)) = far.beat(Some(&now)) {
                limits.stop.store(true, Relaxed);
            }
        }
        // Why it ended stays there, for who wonders why nothing lands.
        if now.stopped.is_some() {
            let _ = far.beat(Some(&now));
        }
        let _ = far.beat(None);
    })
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

fn user_home() -> Option<PathBuf> {
    let home = |k| std::env::var_os(k).map(PathBuf::from);
    home("HOME").or_else(|| home("USERPROFILE"))
}

/// `text` with `name` for the folder `p`; with `whole` only where it stands
/// by itself or something in it is named.
fn without_place(text: &str, p: &str, name: &str, whole: bool) -> String {
    let (mut out, mut rest) = (String::new(), text);
    while let Some(i) = rest.find(p) {
        let (before, after) = (&rest[..i], &rest[i + p.len()..]);
        out.push_str(before);
        let part = |c: char| c.is_alphanumeric() || "_-.~".contains(c);
        let inside = out.ends_with(part) || after.starts_with(part);
        out.push_str(if whole && inside { p } else { name });
        rest = after;
    }
    out + rest
}

/// What testing a commit said.
enum Tested {
    Passed,
    /// A check failed: its name and the end of what it printed, not yet
    /// looked at for what everyone may read ([`Lander::shareable`]).
    Failed(String, String),
    /// The checks pass, but these need a person's approval: tests edited to
    /// fit, or an audit's findings.
    NeedsPerson(Vec<String>),
}

/// Why a tested change is not on the branch after all.
enum NotLanded {
    /// A check fails on what the branch would hold.
    Fails(String, String),
    /// The rules refuse it.
    Refused(RepoError),
}

/// Names of private files ([`Lander::hidden_names`]).
struct Hidden {
    names: Vec<String>,
    /// There may be names nobody here can read: every text is replaced.
    all: bool,
    /// `.sc-visibility` is private in one of the commits.
    rules: bool,
}

impl Hidden {
    /// `text`, unless it says one of the names.
    fn text(&self, text: String, onto: &str) -> String {
        let low = text.to_lowercase();
        // As it is, and as an error quotes it.
        let quoted = |n: &str| low.contains(format!("{n:?}").trim_matches('"'));
        let says = |n: &String| low.contains(n.as_str()) || quoted(n);
        let named = self.all || self.names.iter().any(says);
        if !named && crate::scan::scan_text(&text).is_empty() {
            return text;
        }
        format!(
            "the reason names a private file or looks like a secret, so it is not written here. Merge {onto} into the branch on your side, or run `sc verify <branch> --into {onto}`, to see it."
        )
    }

    fn names(&self, names: Vec<String>) -> Vec<String> {
        let hide = |n: String| {
            let low = n.to_lowercase();
            match self.all || self.names.iter().any(|h| low.contains(h.as_str())) {
                true => "(a private file)".to_string(),
                false => n,
            }
        };
        names.into_iter().map(hide).collect()
    }
}

/// A lander at work on one branch of a shared repository. While it exists,
/// no other one can be made for the same repository.
pub struct Lander {
    /// The shared repository, or the copy of it that `far` keeps.
    hub: Repo,
    far: Option<Arc<dyn Far>>,
    teller: Teller,
    beats: Option<std::thread::JoinHandle<()>>,
    bench: Repo,
    opts: LanderOpts,
    by: By,
    runner: Option<(String, crypto::Key)>,
    v: Option<Vault>,
    hub_vault: Option<Vault>,
    limits: Arc<CheckLimits>,
    live: Arc<std::sync::Mutex<Live>>,
    bench_at: PathBuf,
    /// States ([`Lander::state_of`]) that passed their own checks here.
    good: HashSet<String>,
    /// Entries tried since the branch was found broken: number, commit, and
    /// the branch's commit.
    tried: HashSet<(u64, String, String)>,
    /// When the branch, broken, was last tested by itself here.
    looked: Option<std::time::Instant>,
    /// States that failed while tested together, with the check and what it
    /// printed (`None`: something else than a check).
    bad: HashMap<String, Option<(String, String)>>,
    /// Entries one of which breaks the branch ([`batch`]).
    suspects: HashSet<u64>,
    /// Entries to try by themselves.
    alone: HashSet<u64>,
    /// Commits that `sc verify` passed in a batch, each with the rules it was
    /// judged by. Unlike `good`: audits and the original tests too.
    passed: HashSet<String>,
    /// Merges made on the bench: change, onto what, and the merge. Made once,
    /// so that what was tested can be told again.
    merges: HashMap<(String, String), String>,
    /// The branch's commit those are for, and what was known then of private
    /// text that was given out ([`Repo::held_name`]): a merge asks that.
    merges_for: (String, String),
    /// What was last tried together.
    tried_now: Vec<Queued>,
    /// Who took out or replaced a change while it was tested with others:
    /// theirs go alone until one of them gets through or comes back.
    restless: Vec<By>,
    /// Entries sent back whose clash could not be found.
    given_up: HashSet<u64>,
    /// The one that is looked at now.
    search: Option<batch::Search>,
    /// What failed, by files and rules, to tell a flaky check from a broken
    /// change.
    failures: HashMap<String, String>,
    /// The last answer for an entry, and what it was worked out from.
    seen: HashMap<u64, (String, Option<Blocked>)>,
    /// Commits whose result here is not enough: the shared repository has a
    /// newer, worse one from elsewhere.
    distrusted: HashSet<String>,
    /// Something in the shared repository could not be read or written: no
    /// entry's fault.
    shared_fault: std::cell::Cell<bool>,
    /// Entries this lander began to test: one that is begun and not in here
    /// was left by a lander that was killed.
    begun: HashMap<u64, String>,
    _held: [crate::lockfile::Held; 2],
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
        may_start(&opts, by, runner.is_some())?;
        let hub = Repo::open(hub)?;
        check_branch_name(&opts.onto)?;
        hub.queue_can_land(&opts.onto, hub_vault.as_ref())?;
        let held = hub.only_lander(LOCK_WAIT)?;
        Lander::begin(hub, held, None, bench, opts, by, runner, v, hub_vault)
    }

    /// Starts one for a shared repository on a host. `copy` is this lander's
    /// own ([`Repo::lander_copy`]). What is merged and landed goes under the
    /// name the host knows it by; `who` starts it here, perhaps an agent with a
    /// person's sign-in.
    #[allow(clippy::too_many_arguments)]
    pub fn start_far(
        copy: Repo,
        far: Arc<dyn Far>,
        bench: &Path,
        opts: LanderOpts,
        who: &By,
        runner: Option<(String, crypto::Key)>,
        v: Option<Vault>,
        v2: Option<Vault>,
    ) -> Result<Lander> {
        // Before anybody hears of it.
        may_start(&opts, who, runner.is_some())?;
        check_branch_name(&opts.onto)?;
        // First, because one that runs with this copy already is the same to
        // the host.
        let held = copy.only_lander(Duration::ZERO)?;
        let by = far.beat(Some(&Live {
            onto: opts.onto.clone(),
            whole_computer: opts.whole_computer,
            writes_only: opts.writes_only,
            ..Default::default()
        }))?;
        let begun = may_start(&opts, &by, runner.is_some())
            .and_then(|()| far.refresh(&copy))
            .and_then(|()| copy.queue_can_land(&opts.onto, v2.as_ref()).map(drop))
            .and_then(|()| {
                let far = Some(far.clone());
                Lander::begin(copy, held, far, bench, opts, &by, runner, v, v2)
            });
        if begun.is_err() {
            let _ = far.beat(None);
        }
        begun
    }

    #[allow(clippy::too_many_arguments)]
    fn begin(
        hub: Repo,
        held: crate::lockfile::Held,
        far: Option<Arc<dyn Far>>,
        bench: &Path,
        opts: LanderOpts,
        by: &By,
        runner: Option<(String, crypto::Key)>,
        v: Option<Vault>,
        hub_vault: Option<Vault>,
    ) -> Result<Lander> {
        let live = Arc::new(std::sync::Mutex::new(Live {
            onto: opts.onto.clone(),
            whole_computer: opts.whole_computer,
            writes_only: opts.writes_only,
            ..Default::default()
        }));
        let bench_at = bench.to_path_buf();
        let bench_held = own_bench(&hub, bench)?;
        let walls = match opts.whole_computer {
            true => None,
            false => Some(walls(&hub, &bench_at, &opts, by)?),
        };
        // Not every drive holds what is written, so it is tried on these.
        if opts.writes_only
            && let Some(why) = walls.as_ref().and_then(|w| w.no_longer())
        {
            return Err(RepoError::Usage(format!("--writes-only: {why}")));
        }
        // A lander that was killed left the copies it was testing.
        let scratch = bench_at.join("copies");
        if scratch.exists() {
            let _ = fs::remove_dir_all(&scratch);
        }
        if !scratch.exists() {
            stream::private_dir().create(&scratch)?;
        }
        let (to_host, said) = std::sync::mpsc::channel();
        let teller = match far {
            Some(_) => Teller::Host(to_host),
            None => Teller::File(hub.dir.clone()),
        };
        let (shown, tell) = (live.clone(), teller.clone());
        let limits = Arc::new(CheckLimits {
            each: opts.check_limit,
            stop: AtomicBool::new(false),
            // As it is without links: the sandbox has none of the person's.
            scratch: match &walls {
                Some(_) => scratch.canonicalize()?,
                None => scratch.clone(),
            },
            walls,
            started: Box::new(move |check| {
                let mut l = shown.lock().expect("live");
                for t in &mut l.trying {
                    (t.check, t.since) = (check.to_string(), now());
                }
                tell.tell(&l);
            }),
            last: std::sync::Mutex::new(None),
        });
        let mut l = Lander {
            bench: open_bench(&hub, bench, false)?,
            bench_at,
            hub,
            far,
            teller,
            beats: None,
            opts,
            by: by.clone(),
            runner,
            v,
            hub_vault,
            limits: limits.clone(),
            live,
            good: HashSet::new(),
            tried: HashSet::new(),
            looked: None,
            bad: HashMap::new(),
            suspects: HashSet::new(),
            alone: HashSet::new(),
            passed: HashSet::new(),
            merges: HashMap::new(),
            merges_for: Default::default(),
            tried_now: Vec::new(),
            restless: Vec::new(),
            given_up: HashSet::new(),
            search: None,
            failures: HashMap::new(),
            seen: HashMap::new(),
            distrusted: HashSet::new(),
            shared_fault: Default::default(),
            begun: HashMap::new(),
            _held: [held, bench_held],
        };
        l.bench.limits = Some(limits.clone());
        l.beats = (l.far.clone()).map(|far| keep_beating(far, said, limits.clone()));
        // It runs none; should it ever, then no other way.
        l.hub.limits = Some(limits);
        l.show(None);
        Ok(l)
    }

    /// Setting this ends what is being tested; the step under way returns an
    /// error and nothing lands.
    pub fn stop_flag(&self) -> impl Fn() + Send + Sync + use<> {
        let l = self.limits.clone();
        move || l.stop.store(true, Relaxed)
    }

    /// An error once this lander was told to stop.
    fn go_on(&self) -> Result<()> {
        match self.limits.stop.load(Relaxed) {
            true => Err(RepoError::Stopped),
            false => Ok(()),
        }
    }

    /// Does the next thing: lands an entry, sends one back, or finds that
    /// there is nothing to do now. An error is a fault of the set-up (a
    /// missing key, a full disk) or the stop flag, never of an entry.
    pub fn step(&mut self) -> Result<Step> {
        let r = self.next_step();
        if let Err(err) = &r
            && let Some(why) = err.computers()
        {
            let mut l = self.live.lock().expect("live");
            (l.trying, l.stopped) = (vec![], Some(self.no_places(why)));
            self.teller.tell(&l);
        }
        r
    }

    fn next_step(&mut self) -> Result<Step> {
        self.go_on()?;
        self.shared_fault.set(false);
        let onto = self.opts.onto.clone();
        // A lander that lived on under other files would test the past.
        self.hub = Repo::open(&self.hub.root)?;
        self.refresh()?;
        let table = self.hub.read_queue()?;
        if let Some(p) = table.pause(&onto) {
            self.put_down("not-tested", |e, _| e.begun = false);
            return Ok(idle(format!("stopped by {}: {}", p.by.display(), p.why)));
        }
        // What the last test left in the lander's own copy is not the fault
        // of whoever is next.
        let clean = |b: &Repo| Ok::<_, RepoError>(b.merging().is_none() && b.status()?.is_empty());
        if !clean(&self.bench).unwrap_or(false) {
            self.new_bench()?;
        }
        // It may have begun to follow GitHub while this one works.
        self.hub.check_not_followed(&onto)?;
        // Every merge asks this list; one that is damaged is nobody's in line.
        self.hub.read_held()?;
        let held = self.hub.held_name()?;
        let tip = self.follow()?;
        self.can_judge(&tip)?;
        if let Some(step) = self.settle_landed(&table, &tip)? {
            return Ok(step);
        }
        let broken = table.broken(&onto).is_some_and(|b| b.commit == tip);
        if broken && let Some(step) = self.look_again(&tip)? {
            return Ok(step);
        }
        // Only a lander that was killed leaves one like this.
        let mut left = table.line(&onto);
        left.retain(|e| e.begun && self.begun.get(&e.id) != Some(&e.commit));
        for e in &left {
            self.update(e, "interrupted", |e, last| e.interrupt(last))?;
        }
        if !left.is_empty() {
            let what = format!("a lander ended while {} was tested", batch::names(&left));
            return Ok(Step::Again { what });
        }
        let mut waits = None;
        let line = table.line(&onto);
        if self.merges_for != (tip.clone(), held.clone()) {
            self.merges.clear();
            self.passed.clear();
            self.merges_for = (tip.clone(), held);
        }
        self.bench.asked = Some(self.merges_for.1.clone());
        self.note_restless(&table, &line);
        if !broken {
            match self.together(&line, &tip, &mut waits) {
                Ok(Some(step)) => return Ok(step),
                Ok(None) => {}
                Err(err) => return self.trouble_together(&tip, err),
            }
        }
        for e in &line {
            let this = (e.id, e.commit.clone(), tip.clone());
            if broken && self.tried.contains(&this) {
                waits = waits.or(Some(format!(
                    "{onto} fails its own checks, and nothing in line mends that"
                )));
                continue;
            }
            match self.consider(e, &tip, &mut waits) {
                Ok(Some(step)) => {
                    if matches!(step, Step::Landed { .. } | Step::SentBack { .. }) {
                        self.restless.retain(|by| !same_holder(by, &e.by));
                    }
                    return Ok(step);
                }
                Ok(None) => {}
                Err(err) => return self.trouble(e, &tip, err),
            }
        }
        self.put_down("not-tested", |e, _| e.begun = false);
        // Nothing to do: time to say more about what was sent back.
        if let Some(step) = self.explain(&tip, &line)? {
            return Ok(step);
        }
        Ok(Step::Idle { why: waits })
    }

    /// Tries `e` if it can be tried now. `None`: it waits for something.
    fn consider(
        &mut self,
        e: &Queued,
        tip: &str,
        waits: &mut Option<String>,
    ) -> Result<Option<Step>> {
        Ok(match self.ready(e, tip)? {
            Ready::Yes { approved } => {
                if e.blocked.is_some() {
                    self.update(e, "unblocked", |e, _| e.blocked = None)?;
                }
                Some(self.attempt(e, tip, approved)?)
            }
            Ready::Not(b) => {
                self.waits(e, b, waits)?;
                None
            }
            Ready::Never(why) => Some(self.send_back(e, why)?),
        })
    }

    /// Notes what `e` waits for.
    fn waits(&self, e: &Queued, b: Blocked, waits: &mut Option<String>) -> Result<()> {
        waits.get_or_insert(format!("{}: {}", e.name(), b.why));
        if e.blocked.as_ref() != Some(&b) {
            self.update(e, "blocked", |e, _| e.blocked = Some(b.clone()))?;
        }
        Ok(())
    }

    /// Something other than a check or a rule went wrong with `e`: names
    /// that cannot stand side by side, a check that wrecked its copy, but
    /// also a full disk. What says itself that it is this computer's fault,
    /// is: with little room left the branch by itself can still pass. When it
    /// can on a new bench, it is `e`'s fault and the others go on. Otherwise
    /// the error stands.
    fn trouble(&mut self, e: &Queued, tip: &str, err: RepoError) -> Result<Step> {
        self.show(None);
        let told = |l: &Lander| l.go_on().is_err() || l.shared_fault.get();
        let stopped =
            told(self) || matches!(err, RepoError::Stopped) || self.hub.read_held().is_err();
        if stopped || err.computers().is_some() || self.sound(tip).is_err() {
            // It was not tried, then. (On a full disk that stays unsaid,
            // until the next lander finds it begun.)
            let stopped = stopped || told(self);
            let now = self.update(e, "not-tested", |now, last| match stopped {
                true => now.begun = false,
                false => now.interrupt(last),
            });
            self.go_on()?;
            // Named, or nobody knows what to take out when it is its doing.
            return Err(match err.computers() {
                Some(why) => RepoError::Computer(format!(
                    "{why}, while {} was tested{}",
                    e.name(),
                    match now {
                        Ok(Some(e)) if e.interrupted > 1 =>
                            format!(" ({} times now, so the others go first)", e.interrupted),
                        _ => String::new(),
                    }
                )),
                None => err,
            });
        }
        // The new bench does not have it: without it, every name would be
        // taken for a private one.
        let _ = self.fetch(&e.commit, &[]);
        if !self.still_wanted(e)? {
            return Ok(changed_meanwhile(e));
        }
        let quotes_rules = err.quotes_rules();
        // (What the system says can name this computer's folders.)
        let said = match err {
            RepoError::Io(e) => e.kind().to_string(),
            RepoError::Locked(_) => "something kept it locked".into(),
            err => err.to_string(),
        };
        let why = refused(format!("It could not be merged or tested: {said}"));
        self.strike(
            e,
            Why {
                quotes_rules,
                ..why
            },
        )
    }

    /// Says of what this lander began to test and did not finish that nothing
    /// came of it. (What cannot be said, on a full disk, the next lander
    /// finds.)
    fn put_down(&mut self, action: &str, f: impl Fn(&mut Queued, u64)) {
        let mine = std::mem::take(&mut self.begun);
        if mine.is_empty() {
            return;
        }
        let onto = &self.opts.onto;
        let _ = self.change(|t, out| {
            for mut e in t.line(onto) {
                if e.begun && mine.get(&e.id) == Some(&e.commit) {
                    f(&mut e, t.last_turn());
                    out.push(event(action, &e));
                }
            }
            Ok(())
        });
    }

    /// `text` without where things are on this computer: everyone reads the
    /// queue.
    fn no_places(&self, mut text: String) -> String {
        let (tmp, home) = (std::env::temp_dir(), user_home().unwrap_or_default());
        for (p, name) in [
            (self.bench_at.as_path(), "(the bench)"),
            (self.hub.root.as_path(), "(the shared repository)"),
            (tmp.as_path(), "(temporary files)"),
            (home.as_path(), "~"),
        ] {
            let real = fs::canonicalize(p).unwrap_or_default();
            for p in [p, &real] {
                // `/tmp` is also in `web/tmpl`; a longer one is no chance.
                let short = p.components().count() <= 2;
                let p = p.display().to_string();
                if p.len() > 1 {
                    let quoted = format!("{p:?}");
                    text = without_place(&text, quoted.trim_matches('"'), name, short);
                    text = without_place(&text, &p, name, short);
                }
            }
        }
        text
    }

    /// Remembers that an error came from the shared repository.
    fn shared<T>(&self, r: Result<T>) -> Result<T> {
        if let Err(e) = &r
            && e.exit_code() != 1
        {
            self.shared_fault.set(true);
        }
        r
    }

    /// Makes the bench anew and runs the branch's own checks on it; whether
    /// they pass does not matter here.
    fn sound(&mut self, tip: &str) -> Result<()> {
        self.new_bench()?;
        self.follow()?;
        self.prove(tip)?;
        Ok(())
    }

    /// Makes the bench anew, empty.
    fn new_bench(&mut self) -> Result<()> {
        let asked = self.bench.asked.take();
        self.bench = open_bench(&self.hub, &self.bench_at, true)?;
        self.bench.asked = asked;
        self.bench.limits = Some(self.limits.clone());
        self.seen.clear();
        self.merges.clear();
        self.passed.clear();
        Ok(())
    }

    /// Tests a branch known to be broken again, now and then: what broke it
    /// may have been outside (a server that was away).
    fn look_again(&mut self, tip: &str) -> Result<Option<Step>> {
        if self.looked.is_some_and(|t| t.elapsed() < self.opts.recheck) {
            return Ok(None);
        }
        self.show_entries(vec![]);
        let tested = self.prove(tip);
        self.show(None);
        self.looked = Some(std::time::Instant::now());
        if let Tested::Failed(..) = tested? {
            return Ok(None);
        }
        self.good.insert(self.state_of(tip)?);
        self.tried.clear();
        self.change(|_, out| {
            out.push(plain_event("works"));
            Ok(())
        })?;
        let onto = &self.opts.onto;
        Ok(Some(Step::Again {
            what: format!("{onto} passes its checks again"),
        }))
    }

    /// Brings the copy of a host's repository up to date.
    fn refresh(&self) -> Result<()> {
        match &self.far {
            Some(far) => self.shared(far.refresh(&self.hub)),
            None => Ok(()),
        }
    }

    /// Changes the line by what `f` says of it.
    fn change<R>(&self, f: impl Fn(&Table, &mut Vec<QueueEvent>) -> Result<R>) -> Result<R> {
        let (hub, onto) = (&self.hub, &self.opts.onto);
        let r = match &self.far {
            Some(far) => {
                hub.change_host_queue(f, |last, events| far.change(hub, onto, last, events))
            }
            None => hub.change_queue(&self.by, onto, f),
        };
        self.shared(r)
    }

    // ---- the branch and the bench ----

    /// Brings the shared branch to the bench as it is now, replacing
    /// whatever the bench had there. Returns its commit.
    fn follow(&mut self) -> Result<String> {
        let onto = self.opts.onto.clone();
        let there = self.hub.branches()?;
        let gone = || RepoError::Usage(format!("the shared repository has no {onto:?} any more"));
        let tip = there.get(&onto).cloned().ok_or_else(gone)?;
        self.fetch(&tip, &[])?;
        // Rules for every branch come from `main` too.
        if let Some(main) = there.get("main").filter(|_| onto != "main") {
            self.fetch(main, &[])?;
            if self.bench.current_branch()? == "main" {
                self.work_at(&tip)?;
            }
            self.set_branch("main", main)?;
        }
        self.reset(&tip)?;
        Ok(tip)
    }

    /// Puts the bench's copy of the branch at `tip`.
    fn reset(&self, tip: &str) -> Result<()> {
        let onto = &self.opts.onto;
        let here = self.bench.branches()?.get(onto).cloned();
        if here.as_deref() != Some(tip) || self.bench.current_branch()? == *onto {
            // Never with the branch checked out: its files would stay behind.
            self.work_at(tip)?;
            self.set_branch(onto, tip)?;
        }
        Ok(())
    }

    /// Refuses to work when nothing it tests would count: that is a fault of
    /// how it was started, not of anything in line.
    fn can_judge(&self, tip: &str) -> Result<()> {
        let onto = &self.opts.onto;
        if self.v.is_none() && self.bench.read_commit(tip)?.private.is_some() {
            let how = match self.far {
                Some(_) => {
                    "run `sc private setup` here, and have someone who reads them run `sc private share`"
                }
                None => "set SC_VAULT_DIR and SC_VAULT_KEY_FILE",
            };
            return Err(RepoError::Usage(format!(
                "{onto} has private files, so the lander needs a vault with their key: {how}"
            )));
        }
        let gov = self.bench.branch_rules(onto, Some(tip), self.v.as_ref())?;
        if !gov.needs_record() {
            return Err(RepoError::Usage(format!(
                "{} on {onto} has no `check` line any more, so there is nothing to test",
                gov::GOV_FILE
            )));
        }
        if self.by.agent.is_some() && gov.limits_agents() {
            return Err(RepoError::Usage(format!(
                "{} keeps agents from some paths, and what this lander merges counts as its own: a person (or CI) starts it",
                gov::GOV_FILE
            )));
        }
        let runner = self.runner.as_ref().map(|(n, k)| (n.as_str(), k));
        match gov.refuses_runner(runner) {
            Some(why) => Err(RepoError::Usage(format!(
                "cannot land on {onto}: {why} (`sc queue run --as <runner> --runner-key <file>`)"
            ))),
            None => Ok(()),
        }
    }

    /// Copies a commit, its approvals and its private files to the bench;
    /// `also` are older commits whose private files are needed.
    fn fetch(&self, commit: &str, also: &[String]) -> Result<()> {
        let (mut commits, _) = self.hub.send_objects(&self.bench, commit)?;
        for c in [&[commit.to_string()], also].concat() {
            if !commits.contains(&c) {
                commits.push(c);
            }
        }
        // Results are the lander's own: one that came with a push may be
        // made up, and the rules cannot tell unless they list runners.
        self.hub.send_records_of(&self.bench, &commits, false)?;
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
        let to = moves::Cleared::bench(&refs, name, commit);
        self.bench.move_branch(&mut refs, to, &self.by)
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
    /// what it is now, or `None` when someone changed it meanwhile. `f` is
    /// also told the turn that is last in line.
    fn update(
        &self,
        e: &Queued,
        action: &str,
        f: impl Fn(&mut Queued, u64),
    ) -> Result<Option<Queued>> {
        self.change(|t, out| {
            Ok(match t.entry(e.id) {
                Some(now) if now.state == QueueState::Waiting && now.commit == e.commit => {
                    let mut e = now.clone();
                    f(&mut e, t.last_turn());
                    out.push(event(action, &e));
                    Some(e)
                }
                _ => None,
            })
        })
    }

    /// Whether `e` still waits as it is, and the line is not stopped.
    fn still_wanted(&self, e: &Queued) -> Result<bool> {
        self.refresh()?;
        let t = self.shared(self.hub.read_queue())?;
        let same = |x: &Queued| x.state == QueueState::Waiting && x.commit == e.commit;
        Ok(t.pause(&self.opts.onto).is_none() && t.entry(e.id).is_some_and(same))
    }

    fn send_back(&mut self, e: &Queued, mut why: Why) -> Result<Step> {
        // (Nothing of one that may not be here is known, or in that reason.)
        if why.kind != NOT_ALLOWED {
            self.hide_in(e, &mut why);
        }
        let done = self.update(e, "sent-back", |e, _| e.send_back(why.clone()))?;
        Ok(match done {
            Some(_) => Step::SentBack { entry: e.id, why },
            None => changed_meanwhile(e),
        })
    }

    /// Takes out of a reason what not everyone may read.
    fn hide_in(&self, e: &Queued, why: &mut Why) {
        let hidden = self.hidden_names(&e.commit);
        why.summary = if hidden.rules && why.quotes_rules {
            let (onto, branch) = (&self.opts.onto, &e.branch);
            format!(
                "refused over the rules in `.sc-visibility`. They are private, so the reason is not written where everyone can read it. On your side, `sc switch {onto}`, `sc pull` and then `sc merge {branch}` shows it (and `sc merge --abort` ends a merge that this leaves open)."
            )
        } else {
            let said = std::mem::take(&mut why.summary);
            self.no_places(hidden.text(said, &self.opts.onto))
        };
        why.files = hidden.names(std::mem::take(&mut why.files));
    }

    /// `e` failed: to the back of the line, or sent back when that was its
    /// last try.
    fn strike(&mut self, e: &Queued, why: Why) -> Result<Step> {
        let failed = e.failed + 1;
        if failed > self.opts.retries {
            return self.send_back(e, why);
        }
        let what = why.check.as_deref().map_or("to merge", |c| c).to_string();
        self.update(e, "failed", |e, last| {
            (e.failed, e.turn, e.first) = (failed, last, false);
            e.tested_once();
        })?;
        Ok(Step::Again {
            what: format!("{} failed {what}; it is tried once more", e.name()),
        })
    }

    /// Entries whose commit is on the branch have landed, whoever brought
    /// it there: this lander just before it was killed, or a person by hand.
    fn settle_landed(&mut self, table: &Table, tip: &str) -> Result<Option<Step>> {
        let mut entries = Vec::new();
        for e in table.line(&self.opts.onto) {
            if self.hub.is_ancestor(&e.commit, tip)? {
                let as_ = self.brought_by(&e.commit, tip)?;
                let landed = |e: &mut Queued, _| {
                    e.finish(QueueState::Landed);
                    e.landed_as = Some(as_.clone());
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

    /// Why nothing of `e` is taken in, merged or run, if so: the rules at
    /// `tip` name who may put a branch in line, and none of them signed for
    /// it. Asked before anything else is done with an entry.
    fn not_allowed(&self, e: &Queued, tip: &str) -> Result<Option<Why>> {
        let v = self.v.as_ref();
        let gov = self.bench.branch_rules(&self.opts.onto, Some(tip), v)?;
        Ok(e.not_allowed(&gov, &self.hub.id).map(|summary| Why {
            kind: NOT_ALLOWED.into(),
            summary,
            ..Default::default()
        }))
    }

    /// What can be told about an entry before testing it.
    fn ready(&mut self, e: &Queued, tip: &str) -> Result<Ready> {
        if let Some(why) = self.not_allowed(e, tip)? {
            return Ok(Ready::Never(why));
        }
        self.fetch(&e.commit, &[])?;
        let mut private = Vec::new();
        for c in self.bench.range(tip, &e.commit)? {
            if self.bench.read_commit(&c)?.private.is_some() {
                private.push(c);
            }
        }
        if !private.is_empty() {
            if self.v.is_none() || self.hub_vault.is_none() {
                return Ok(blocked(
                    "needs-key",
                    "it brings private files, and the lander was started without the vault that opens them (SC_VAULT_DIR, SC_VAULT_KEY_FILE)",
                ));
            }
            self.fetch(&e.commit, &private)?;
        }
        let onto = self.opts.onto.clone();
        let day = (now() / 86_400) as i64;
        // The same question again and again while it waits: only what can
        // change the answer is looked at.
        let locks = self.shared(self.hub.file_locks())?;
        let approvals = self.bench.approvals(&e.commit)?.len();
        let rules = self.rules_of(tip)?;
        let key = format!(
            "{} {tip} {rules} {day} {approvals} {locks:?} {:?}",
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
            let why = self.hidden_names(&e.commit).text(why, onto);
            *b = Blocked::new(&b.kind, &self.no_places(why));
        }
        Ok(r)
    }

    fn judge(&self, e: &Queued, tip: &str, onto: &str, day: i64) -> Result<Ready> {
        let refs = self.hub.read_refs()?;
        match self.hub.check_received_locks(&refs, Some(tip), &e.commit) {
            Err(RepoError::FileLocked(why)) => return Ok(blocked("locked", &why)),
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
        let start = b.merge_base(tip, &e.commit)?;
        if self.by.agent.is_some()
            && self.rules_of(start.as_deref().unwrap_or(tip))? != self.rules_of(&e.commit)?
        {
            return Ok(blocked(
                "needs-person",
                "it changes the rules, and an agent started this lander: a lander that a person (or CI) started takes it",
            ));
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
        // Approvals given before an audit found something do not cover it.
        let mut after = None;
        if let CheckStatus::Passed {
            replay_failed,
            audit_blocked,
            audits_time,
        } = b.check_status(&gov, &e.commit, onto, start.as_deref())?
            && on
        {
            guarded.extend(replay_failed);
            guarded.extend(audit_blocked.iter().map(|a| audit_item(a)));
            after = audits_time;
        }
        let frozen = gov.frozen(onto, day).is_some();
        if guarded.is_empty() && !frozen {
            return Ok(Ready::Yes { approved: false });
        }
        let mut named = HashSet::new();
        guarded.retain(|p| named.insert(p.clone()));
        let (problem, _) =
            b.approval_problem(&gov, onto, &range, &e.commit, &guarded, day, after)?;
        Ok(match problem {
            Some(why) => blocked("needs-approval", &why),
            None => Ready::Yes { approved: true },
        })
    }

    // ---- trying one ----

    /// Tests `e` as `tip` would be with it, and lands it when it passes.
    fn attempt(&mut self, e: &Queued, tip: &str, approved: bool) -> Result<Step> {
        if e.tries >= MOST_TRIES {
            let onto = &self.opts.onto;
            let why = format!(
                "It was tried {MOST_TRIES} times and never got through: {onto}, its rules, its approvals or results from elsewhere kept changing meanwhile. Put it in line again when they stand still."
            );
            return self.send_back(e, refused(why));
        }
        let Some(e) = self.update(e, "trying", |e, _| e.begun = true)? else {
            return Ok(changed_meanwhile(e));
        };
        self.begun.insert(e.id, e.commit.clone());
        let step = self.attempt_begun(&e, tip, approved)?;
        self.change(|t, out| {
            if let Some(now) = t.entry(e.id).filter(|x| x.begun && x.commit == e.commit) {
                let mut e = now.clone();
                e.tested_once();
                out.push(event("tried", &e));
            }
            Ok(())
        })?;
        Ok(step)
    }

    fn attempt_begun(&mut self, e: &Queued, tip: &str, approved: bool) -> Result<Step> {
        // An approval covers one commit exactly, so an approved change is
        // tested and merged as itself. Any other is merged first, and what
        // is tested is what the branch will hold.
        let commit = if approved {
            e.commit.clone()
        } else {
            match self.combine(e, tip)? {
                Ok(c) => c,
                Err(why) => return self.send_back(e, why),
            }
        };
        // A new result would make an approval of what an audit found too
        // old, so this lander's own earlier one is used. (What lands is
        // tested in any case: `merge_tested`.)
        if approved && !self.distrusted.remove(&commit) && self.has_result(&commit, tip)? {
            return self.land(e, &commit, tip);
        }
        self.show(Some(e));
        let tested = self.test(&commit);
        self.show(None);
        let tested = tested?;
        let seen = format!("{} {}", self.files_of(&commit)?, self.rules_of(tip)?);
        if let Tested::Failed(check, said) = tested {
            self.failures.insert(seen, check.clone());
            return self.blame(e, tip, approved, check, &said);
        }
        if let Some(check) = self.failures.remove(&seen) {
            self.update(e, "flaky", |e, _| {
                if !e.flaky.contains(&check) {
                    e.flaky.push(check.clone());
                }
            })?;
        }
        if self.tested_whole(&commit, tip)? {
            self.good.insert(self.state_of(&commit)?);
        }
        // (An approved change goes on: the merge knows what was approved.)
        if let Tested::NeedsPerson(what) = tested
            && !approved
        {
            let onto = &self.opts.onto;
            let gov = self.bench.branch_rules(onto, Some(tip), self.v.as_ref())?;
            if !gov.is_protected_branch(onto) {
                let why = Why {
                    kind: "needs-person".into(),
                    summary: format!(
                        "A person would have to approve this: {}. {onto} is not protected, so nobody can: add `branch {onto}` to {}, or land it by hand.",
                        what.join(", "),
                        gov::GOV_FILE
                    ),
                    ..Default::default()
                };
                return self.send_back(e, why);
            }
            // The approval will be of its own commit, and must come after
            // that one's result.
            self.show(Some(e));
            let own = self.test(&e.commit);
            self.show(None);
            own?;
            let what = what.into_iter().map(|p| clean_output(&p)).collect();
            let what = some_names(self.hidden_names(&e.commit).names(what));
            self.update(e, "blocked", |e, _| {
                e.needs = what.clone();
                e.tested_once();
            })?;
            return Ok(Step::Again {
                what: format!("{} needs a person's approval", e.name()),
            });
        }
        self.land(e, &commit, tip)
    }

    /// Whether a stored result already lets `commit` into the branch.
    fn has_result(&self, commit: &str, tip: &str) -> Result<bool> {
        let (b, onto) = (&self.bench, &self.opts.onto);
        let gov = b.branch_rules(onto, Some(tip), self.v.as_ref())?;
        let start = b.merge_base(tip, commit)?;
        let status = b.check_status(&gov, commit, onto, start.as_deref())?;
        Ok(matches!(status, CheckStatus::Passed { .. }))
    }

    /// Whether the shared repository has a newer result of `commit` than the
    /// bench, and a worse one: someone else's test failed there, or they say
    /// so. It decides there, until this lander tests again.
    fn outdone(&self, commit: &str, tip: &str) -> Result<bool> {
        let onto = &self.opts.onto;
        let gov = (self.bench).branch_rules(onto, Some(tip), self.v.as_ref())?;
        let start = self.bench.merge_base(tip, commit)?;
        let best = |r: &Repo| {
            let until = results_count_until();
            r.best_record(&gov, commit, onto, start.as_deref(), until)
        };
        let theirs = match self.shared(best(&self.hub))? {
            Ok(r) => r,
            Err(_) => return Ok(false),
        };
        let bad = !theirs.passed()
            || theirs.replay == "failed"
            || !theirs.blocking_audits(&gov).is_empty();
        Ok(bad
            && best(&self.bench)?.map_or(true, |ours| ours.time <= theirs.time && ours != theirs))
    }

    /// Merges `e` onto `tip` on the bench. Gives the commit to test, or why
    /// it cannot be merged.
    fn combine(&mut self, e: &Queued, tip: &str) -> Result<std::result::Result<String, Why>> {
        let which = (format!("{} {}", e.name(), e.commit), tip.to_string());
        if let Some(c) = self.merges.get(&which) {
            return Ok(Ok(c.clone()));
        }
        self.work_at(tip)?;
        let message = format!("Merge {} for {}", e.name(), self.opts.onto);
        let v = self.v.as_ref();
        let merged = self
            .bench
            .merge_as(&e.commit, &e.branch, &message, &self.by, v);
        let r = match merged {
            Ok(m) if m.outcome == "conflicts" => Err(self.conflict(e, m.conflicts)),
            Ok(_) => Ok(self.bench.head()?.expect("the bench is at a commit")),
            Err(err) if err.exit_code() == 1 => Err(refused_by(&err)),
            Err(err) => return Err(err),
        };
        if self.bench.merging().is_some() {
            self.bench.merge_abort(v)?;
        }
        if let Ok(c) = &r {
            self.merges.insert(which, c.clone());
        }
        Ok(r)
    }

    /// Runs the branch's checks on a commit, as `sc verify` does.
    fn test(&self, commit: &str) -> Result<Tested> {
        let runner = self.runner.as_ref().map(|(n, k)| (n.as_str(), k));
        let (onto, v) = (&self.opts.onto, self.v.as_ref());
        test_on(&self.bench, &self.hub, commit, onto, runner, &self.by, v)
    }

    /// Runs the checks a commit's own rules name on exactly its files, as
    /// they are when the branch is at it. Unlike [`Repo::verify`] it puts
    /// nothing else in and stores no result.
    fn prove(&self, commit: &str) -> Result<Tested> {
        prove_on(&self.bench, commit, &self.opts.onto, self.v.as_ref())
    }

    /// The end of what a check printed, when everyone who reads the queue
    /// may see it: not when private files were beside it, and not when it
    /// holds what looks like a secret.
    fn shareable(&self, commit: &str, said: &str) -> Result<Option<String>> {
        let here = self.bench.branches()?;
        let onto = [self.opts.onto.as_str(), "main"];
        for c in onto.iter().filter_map(|b| here.get(*b)) {
            if self.bench.read_commit(c)?.private.is_some() {
                return Ok(None);
            }
        }
        let end = clean_output(&self.no_places(all_shown(said)));
        if self.bench.read_commit(commit)?.private.is_some() || end.trim().is_empty() {
            return Ok(None);
        }
        // All that is there of it: as printed, with colours taken for the
        // gaps they are, and as shown.
        let ways = [
            said.to_string(),
            crate::text::without_escapes(said, " "),
            all_shown(said),
        ];
        let clean = ways.iter().all(|s| crate::scan::scan_text(s).is_empty());
        Ok(clean.then_some(end))
    }

    /// Whether [`Lander::test`], which judges by the rules and held-out
    /// tests of `tip`, tested `commit` as it will be on the branch: not when
    /// it changes those itself.
    fn tested_whole(&self, commit: &str, tip: &str) -> Result<bool> {
        let (b, v) = (&self.bench, self.v.as_ref());
        let gov = b.branch_rules(&self.opts.onto, Some(tip), v)?;
        let held = |c: &str| -> Result<Vec<(String, String)>> {
            let snap = b.snapshot(c, v)?;
            let held = snap.iter().filter(|(p, _)| gov.is_holdout(p));
            Ok(held.map(|(p, e)| (p.clone(), e.key.clone())).collect())
        };
        Ok(self.rules_of(commit)? == self.rules_of(tip)? && held(commit)? == held(tip)?)
    }

    /// Names the rules the branch has when it is at `commit`.
    fn rules_of(&self, commit: &str) -> Result<String> {
        let here = self.bench.branches()?;
        let main = here.get("main").filter(|_| self.opts.onto != "main");
        let mut out = String::new();
        for c in [Some(commit), main.map(String::as_str)]
            .into_iter()
            .flatten()
        {
            let snap = self.bench.snapshot(c, self.v.as_ref())?;
            out += snap.get(gov::GOV_FILE).map_or("-", |e| e.key.as_str());
        }
        Ok(out)
    }

    /// Names everything a run of the branch's checks at `commit` depends on:
    /// its files and its rules.
    fn state_of(&self, commit: &str) -> Result<String> {
        Ok(format!(
            "{} {}",
            self.files_of(commit)?,
            self.rules_of(commit)?
        ))
    }

    /// The names nobody may read in the queue, which everyone can: those of
    /// private files in any commit that `commit` brings or on the branch,
    /// and of folders that hold nothing else.
    fn hidden_names(&self, commit: &str) -> Hidden {
        self.find_hidden(commit).unwrap_or(Hidden {
            names: vec![],
            all: true,
            rules: false,
        })
    }

    fn find_hidden(&self, commit: &str) -> Result<Hidden> {
        /// More commits with private files than this are not looked through.
        const MOST: usize = 50;
        let b = &self.bench;
        let mut look = vec![commit.to_string()];
        if let Some(tip) = b.branches()?.get(&self.opts.onto) {
            look.extend(b.range(tip, commit)?);
            look.extend(b.merge_base(tip, commit)?);
            look.push(tip.clone());
        }
        let mut manifests = HashSet::new();
        let mut rules = false;
        let (mut hidden, mut open) = (BTreeSet::new(), BTreeSet::new());
        for c in &look {
            let Some(m) = b.read_commit(c)?.private else {
                continue;
            };
            if !manifests.insert(m) {
                continue;
            }
            if manifests.len() > MOST {
                return Ok(Hidden {
                    names: vec![],
                    all: true,
                    rules: false,
                });
            }
            let files = b.snapshot(c, self.v.as_ref())?;
            rules |= files
                .get(policy::POLICY_FILE)
                .is_some_and(|e| e.class == Class::Private);
            for (p, e) in &files {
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
        // An error may name a file without its folder.
        let last = |p: &String| p.rsplit('/').next().unwrap_or(p).to_string();
        let shown: BTreeSet<String> = open.iter().map(last).collect();
        let files: Vec<String> = hidden.iter().map(last).collect();
        let files = files.into_iter().filter(|f| !shown.contains(f));
        Ok(Hidden {
            names: hidden.difference(&open).cloned().chain(files).collect(),
            all: false,
            rules,
        })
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

    /// `e` failed `check` on top of `tip` (or, `alone`, by itself). Whose
    /// fault is that?
    fn blame(
        &mut self,
        e: &Queued,
        tip: &str,
        alone: bool,
        check: String,
        said: &str,
    ) -> Result<Step> {
        self.go_on()?;
        self.reset(tip)?;
        // Nobody is blamed for a branch that fails by itself, and nobody is
        // sent back on the word of a test from before.
        let killed = said.ends_with(KILLED);
        let last = killed || e.failed >= self.opts.retries;
        if let Some(check) = self.fails_alone(tip, last)? {
            self.tried.insert((e.id, e.commit.clone(), tip.to_string()));
            return self.say_broken(tip, check);
        }
        let onto = &self.opts.onto;
        let summary = if alone {
            format!("It fails the check \"{check}\".")
        } else {
            format!("With it, {onto} fails the check \"{check}\"; without it, {onto} passes.")
        };
        if killed {
            let why = Why {
                kind: KILLED_KIND.into(),
                summary: format!(
                    "the check \"{check}\" was killed, as the system does when memory runs out; without it, {onto} passes. It may need too much memory, or something else on that computer took it. It can be put in line again as it is."
                ),
                check: Some(check),
                output: self.shareable(&e.commit, said)?,
                files: vec![],
                ..Default::default()
            };
            return self.strike(e, why);
        }
        let why = Why {
            kind: "check-failed".into(),
            summary: format!(
                "{summary} Merge {onto} into {} to see the same (`sc pull`, `sc merge {onto}`), fix it, and put it in line again.",
                e.branch
            ),
            check: Some(check),
            output: self.shareable(&e.commit, said)?,
            failed_on: (last && !alone).then(|| tip.to_string()),
            ..Default::default()
        };
        self.strike(e, why)
    }

    /// The check the branch fails by itself, at `tip`. Twice in a row: once
    /// can be chance, and it would stop everyone. With `now`, an earlier
    /// pass does not count.
    fn fails_alone(&mut self, tip: &str, now: bool) -> Result<Option<String>> {
        let table = self.shared(self.hub.read_queue())?;
        if let Some(b) = table.broken(&self.opts.onto).filter(|b| b.commit == tip) {
            return Ok(Some(b.check.clone()));
        }
        let state = self.state_of(tip)?;
        if !now && self.good.contains(&state) {
            return Ok(None);
        }
        let mut failed = None;
        for _ in 0..2 {
            self.show_entries(vec![]);
            let tested = self.prove(tip);
            self.show(None);
            let Tested::Failed(check, said) = tested? else {
                self.good.insert(state);
                return Ok(None);
            };
            if said.ends_with(KILLED) {
                return Err(RepoError::Computer(format!(
                    "the check {check} was killed on {} by itself too, as the system does when memory runs out",
                    self.opts.onto
                )));
            }
            failed = Some(check);
        }
        self.good.remove(&state);
        Ok(failed)
    }

    fn say_broken(&mut self, tip: &str, check: String) -> Result<Step> {
        let onto = &self.opts.onto;
        let looked = std::cell::Cell::new(false);
        self.change(|t, out| {
            if t.broken(onto).is_none_or(|b| b.commit != tip) {
                let mut e = plain_event("broken");
                e.broken = Some(Broken {
                    commit: tip.into(),
                    check: check.clone(),
                    since: now(),
                });
                out.push(e);
                looked.set(true);
            }
            Ok(())
        })?;
        if looked.get() {
            self.looked = Some(std::time::Instant::now());
        }
        let onto = &self.opts.onto;
        Ok(Step::Again {
            what: format!("{onto} fails {check} by itself; looking for a change that mends it"),
        })
    }

    /// Moves the shared branch to `tip` plus the tested `commit` of `e`.
    fn land(&mut self, e: &Queued, commit: &str, tip: &str) -> Result<Step> {
        match self.land_all(std::slice::from_ref(e), commit, tip)? {
            Ok(step) => Ok(step),
            Err(NotLanded::Fails(check, said)) => self.blame(e, tip, false, check, &said),
            Err(NotLanded::Refused(err)) => self.refused_late(e, commit, tip, err),
        }
    }

    /// [`Lander::land`] for the entries whose merge `commit` is. The inner
    /// error says why it cannot be.
    fn land_all(
        &mut self,
        entries: &[Queued],
        commit: &str,
        tip: &str,
    ) -> Result<std::result::Result<Step, NotLanded>> {
        let onto = self.opts.onto.clone();
        let changed = || {
            Ok(Ok(Step::Again {
                what: format!("{} changed while being tested", batch::names(entries)),
            }))
        };
        self.go_on()?;
        if !self.all_wanted(entries)? {
            return changed();
        }
        let landed = match self.merge_tested(entries, commit, tip)? {
            Ok(c) => c,
            Err(not) => return Ok(Err(not)),
        };
        // That may have taken a while. Taken out, replaced or stopped
        // meanwhile: no.
        self.go_on()?;
        if !self.all_wanted(entries)? || self.moved(tip)? {
            return changed();
        }
        if self.bench.branches()?.get(&onto) != Some(&landed) {
            return Err(RepoError::Corrupt(format!(
                "something else changed the bench {}; nothing landed",
                self.bench_at.display()
            )));
        }
        let (v, to) = (self.v.as_ref(), self.hub_vault.as_ref());
        let pushed = match &self.far {
            Some(far) => far.push(&self.bench, &onto, &self.by),
            None => (self.bench.push(&self.hub.root, &onto, &self.by, v, to)).map(|_| ()),
        };
        match pushed {
            Ok(_) => {}
            // It is merged again, which asks.
            Err(RepoError::GivenOut) => {
                return Ok(Ok(Step::Again {
                    what: format!(
                        "private text was given out while {} was being tested; it is looked at again",
                        batch::names(entries)
                    ),
                }));
            }
            Err(RepoError::Behind(_)) => {
                return Ok(Ok(Step::Again {
                    what: format!("{onto} moved meanwhile; {} again", batch::names(entries)),
                }));
            }
            Err(err) if err.exit_code() == 1 => return Ok(Err(NotLanded::Refused(err))),
            // The shared repository could not be written: not the entry's
            // fault. Anything else may be.
            Err(
                err @ (RepoError::Io(_)
                | RepoError::Locked(_)
                | RepoError::Vault(_)
                | RepoError::Away(_)
                | RepoError::Setup(_)),
            ) => {
                return self.shared(Err(err));
            }
            Err(err) => return Err(err),
        }
        self.tried.clear();
        self.seen.clear();
        // Someone may have replaced one in the instant of the push: then what
        // they put in line still waits.
        // (Should this fail, it is found on the branch at the next start.)
        let ids = self.change(|t, out| {
            if t.broken(&onto).is_some() {
                out.push(plain_event("works"));
            }
            let mut ids = Vec::new();
            for e in entries {
                let mut e = match t.entry(e.id) {
                    Some(now) if now.commit != e.commit => continue,
                    now => now.unwrap_or(e).clone(),
                };
                e.finish(QueueState::Landed);
                e.landed_as = Some(landed.clone());
                e.tested = true;
                out.push(event("landed", &e));
                ids.push(e.id);
            }
            Ok(ids)
        })?;
        Ok(Ok(match ids.is_empty() {
            false => Step::Landed {
                entries: ids,
                commit: landed,
            },
            true => Step::Again {
                what: format!(
                    "{} landed as it was; a newer commit of it is in line",
                    batch::names(entries)
                ),
            },
        }))
    }

    fn all_wanted(&self, entries: &[Queued]) -> Result<bool> {
        for e in entries {
            if !self.still_wanted(e)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Merges the tested commit into the bench's copy of the branch and
    /// makes sure of the promise: exactly these files passed the checks the
    /// branch will have, on top of everything it had.
    fn merge_tested(
        &mut self,
        entries: &[Queued],
        commit: &str,
        tip: &str,
    ) -> Result<std::result::Result<String, NotLanded>> {
        let (onto, b) = (self.opts.onto.clone(), &self.bench);
        let v = self.v.as_ref();
        b.switch(&onto, v, false, &self.by)?;
        let what = batch::names(entries);
        let message = format!("Land {what} on {onto}");
        let branch = match entries {
            [e] => e.branch.as_str(),
            _ => "the landing queue",
        };
        let ids: Vec<u64> = entries.iter().map(|e| e.id).collect();
        // Where both sides changed, the merge runs the checks by itself.
        let ran = || self.limits.last.lock().expect("last run").take();
        ran();
        self.show_entries(ids.clone());
        let merged = b.merge_as(commit, branch, &message, &self.by, v);
        self.show(None);
        let ran = ran();
        let not = match merged {
            Ok(m) if m.outcome == "conflicts" => {
                Some(NotLanded::Refused(RepoError::Conflicts(m.conflicts)))
            }
            Ok(_) => None,
            Err(RepoError::Checks(why)) => {
                Some(match ran.as_ref().and_then(|r| r.failed.clone()) {
                    Some((check, said)) => NotLanded::Fails(check, said),
                    None => NotLanded::Refused(RepoError::Checks(why)),
                })
            }
            Err(err) if err.exit_code() == 1 => Some(NotLanded::Refused(err)),
            Err(err) => return Err(err),
        };
        if let Some(not) = not {
            if b.merging().is_some() {
                b.merge_abort(v)?;
            }
            return Ok(Err(not));
        }
        let new = b.head()?.expect("the branch has commits");
        for had in entries.iter().map(|e| e.commit.as_str()).chain([tip]) {
            if !b.is_ancestor(had, &new)? {
                return Err(RepoError::Corrupt(format!(
                    "the merge for {what} left out {}; nothing landed",
                    &had[..12]
                )));
            }
        }
        let state = self.state_of(&new)?;
        let rules = b.branch_rules(&onto, Some(&new), v)?;
        let old = b.branch_rules(&onto, Some(tip), v)?;
        if !rules.needs_record() {
            return Ok(Err(NotLanded::Refused(RepoError::Governance(format!(
                "with it, {} would have no `check` line left, and the queue nothing to test: land it by hand",
                gov::GOV_FILE
            )))));
        }
        let (ran, by_merge) = (
            ran.is_some(),
            ran.is_some_and(|r| r.failed.is_none() && r.checks == rules.checks),
        );
        if !by_merge && !self.good.contains(&state) {
            self.show_entries(ids.clone());
            let tested = self.prove(&new);
            self.show(None);
            if let Tested::Failed(check, said) = tested? {
                return Ok(Err(NotLanded::Fails(check, said)));
            }
        }
        self.good.insert(state);
        // Audits it brings have not seen it: `sc verify` runs the old ones.
        if rules.audits != old.audits && !rules.audits.is_empty() {
            let r = b.run_audits_since(&new, &onto, Some(tip), None, v)?;
            let bad = |a: &&audit::AuditRun| a.blocking > 0;
            if let Some(a) = r.audits.iter().find(bad) {
                return Ok(Err(NotLanded::Refused(RepoError::Governance(format!(
                    "the audit {} that it brings finds something in it that blocks",
                    a.name
                )))));
            }
        }
        // Where both sides changed, the merge is a new state that the shared
        // repository wants a result of; the merge's own has no audits and
        // no signature.
        if ran && (self.runner.is_some() || !old.audits.is_empty()) {
            self.show_entries(ids.clone());
            let tested = self.test(&new);
            self.show(None);
            if let Tested::Failed(check, said) = tested? {
                return Ok(Err(NotLanded::Fails(check, said)));
            }
        }
        Ok(Ok(new))
    }

    /// The rules refuse what passed the tests: something changed while it
    /// ran (a lock, a freeze), or only the merge itself shows it.
    fn refused_late(
        &mut self,
        e: &Queued,
        commit: &str,
        tip: &str,
        err: RepoError,
    ) -> Result<Step> {
        self.reset(tip)?;
        self.seen.clear();
        if self.moved(tip)? {
            return Ok(changed_meanwhile(e));
        }
        if let RepoError::Conflicts(files) = err {
            return self.send_back(e, self.conflict(e, files));
        }
        if self.outdone(commit, tip)? {
            self.distrusted.insert(commit.to_string());
            return Ok(Step::Again {
                what: format!(
                    "someone else's result says that {} fails; it is tested again",
                    e.name()
                ),
            });
        }
        let day = (now() / 86_400) as i64;
        match self.judge_entry(e, tip, &self.opts.onto, day)? {
            Ready::Not(b) => {
                self.update(e, "blocked", |e, _| e.blocked = Some(b.clone()))?;
                Ok(changed_meanwhile(e))
            }
            _ => self.send_back(e, refused_by(&err)),
        }
    }

    /// Whether the branch, or `main` with its rules, is no longer what it was
    /// tested with.
    fn moved(&self, tip: &str) -> Result<bool> {
        self.refresh()?;
        let there = self.shared(self.hub.branches())?;
        let here = self.bench.branches()?;
        let main = self.opts.onto != "main" && there.get("main") != here.get("main");
        Ok(main || there.get(&self.opts.onto).map(String::as_str) != Some(tip))
    }

    /// Why an entry that conflicts with the branch is sent back.
    fn conflict(&self, e: &Queued, files: Vec<String>) -> Why {
        let onto = &self.opts.onto;
        Why {
            kind: "conflict".into(),
            summary: format!(
                "It changes the same places as {onto} does in {} file(s). Merge {onto} into {} on your side (`sc merge {onto}`), settle them, and put it in line again.",
                files.len(),
                e.branch,
            ),
            files: some_names(files),
            ..Default::default()
        }
    }

    // ---- telling ----

    fn show(&self, e: Option<&Queued>) {
        match e {
            Some(e) => self.show_entries(vec![e.id]),
            None => {
                let mut l = self.live.lock().expect("live");
                l.trying.clear();
                l.stopped = None;
                self.teller.tell(&l);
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
        self.teller.tell(&l);
    }
}

impl Drop for Lander {
    fn drop(&mut self) {
        // Told to stop between two tests of several: that was no try.
        self.put_down("not-tested", |e, _| e.begun = false);
        self.put_down_search();
        if let (Teller::Host(to), Some(beats)) = (&self.teller, self.beats.take()) {
            let _ = to.send(None);
            let _ = beats.join();
            return;
        }
        // Why it ended stays, for who wonders why nothing lands.
        if self.live.lock().is_ok_and(|l| l.stopped.is_some()) {
            return;
        }
        let _ = self
            .hub
            .inner()
            .and_then(|d| Ok(d.at("queue")?.remove_file("live.json")?));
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

    /// A lander's own copy, at `at`, of the repository `id` at `url` on a host.
    /// Nothing is in it until a [`Far`] fills it.
    pub fn lander_copy(at: &Path, id: &str, url: &str) -> Result<Repo> {
        // Whoever makes one here holds this, so what others left is of no use
        // to anybody.
        if let Some(up) = at.parent() {
            fs::create_dir_all(up)?;
        }
        let making = beside(at, ".making");
        let _held = crate::lockfile::lock(&making, LOCK_WAIT)?.ok_or_else(|| {
            RepoError::Usage("another lander is just being started here; try again".into())
        })?;
        clear_parts(at);
        let r = Repo::make_lander_copy(at, id, url);
        // (Whoever waits for it notices that it is gone.)
        let _ = fs::remove_file(&making);
        r
    }

    fn make_lander_copy(at: &Path, id: &str, url: &str) -> Result<Repo> {
        let there = || {
            Repo::open(at)
                .ok()
                .filter(|r| r.id == id && r.bare && r.host_remote().as_deref() == Some(url))
                .map(Repo::served)
        };
        if let Some(r) = there() {
            return Ok(r);
        }
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(RepoError::Corrupt(
                "the host sent a bad repository id".into(),
            ));
        }
        // (Windows' rename puts a folder over a file, which is then gone.)
        let taken = fs::symlink_metadata(at).is_ok_and(|m| !m.is_dir())
            || fs::read_dir(at).is_ok_and(|mut d| d.next().is_some());
        if taken {
            return Err(RepoError::Usage(format!(
                "{} is not this lander's copy of {url}; remove it, or name another with --bench",
                at.display()
            )));
        }
        // Made beside it and then put there, so that one killed meanwhile
        // leaves nothing in the way of the next, which clears it.
        let part = beside(at, &format!("{PART}{}", random_hex(8)?));
        fs::create_dir_all(&part)?;
        let made = Repo::init_bare(&part, Some(id))
            .and_then(|r| r.set_host_remote(url))
            .and_then(|()| {
                // Only an empty one goes.
                let _ = fs::remove_dir(at);
                Ok(vault::retry_io(|| fs::rename(&part, at))?)
            });
        if made.is_err() {
            let _ = fs::remove_dir_all(&part);
        }
        // (An `sc` from before this waited for nobody may have been quicker.)
        match (there(), made) {
            (Some(r), _) => Ok(r),
            (None, Err(e)) => Err(e),
            (None, Ok(())) => Ok(Repo::open(at)?.served()),
        }
    }

    /// Makes a lander's copy hold exactly what the sealed parcel has of its
    /// branches, and the commits `also`.
    pub(crate) fn mirror(&self, parcel: &Repo, also: &[String]) -> Result<()> {
        let theirs = parcel.read_refs()?;
        let tips: Vec<String> = theirs.branches.values().chain(also).cloned().collect();
        let (mut commits, _) = parcel.send_all_objects(self, &tips)?;
        commits.extend(also.iter().cloned());
        parcel.send_records(self, &commits)?;
        let _lock = self.lock()?;
        self.write_refs(&theirs)
    }

    /// What the lander with this copy calls itself to the host: the same after
    /// it was killed and started again, so that the host knows it as the one
    /// that worked there.
    pub fn lander_name(&self) -> Result<String> {
        let at = self.dir.join("local").join("lander");
        if let Ok(raw) = read_capped(&at, 64)
            && raw.len() == 32
            && let Ok(name) = String::from_utf8(raw)
        {
            return Ok(name);
        }
        let mut rnd = [0u8; 16];
        getrandom::fill(&mut rnd).map_err(|_| RepoError::Io(io::Error::other("random failed")))?;
        let name = crypto::hex(&rnd);
        self.put(&at, name.as_bytes())?;
        Ok(name)
    }

    /// For the host: keeps other landers away, those beside this repository too,
    /// for as long as what it returns lives.
    pub fn hold_lander(&self) -> Result<Option<crate::lockfile::Held>> {
        self.lander_lock(Duration::ZERO)
    }

    fn lander_lock(&self, wait: Duration) -> Result<Option<crate::lockfile::Held>> {
        self.inner()?.make("queue")?;
        Ok(crate::lockfile::lock(
            &self.queue_path("lander.lock"),
            wait,
        )?)
    }

    fn only_lander(&self, wait: Duration) -> Result<crate::lockfile::Held> {
        self.lander_lock(wait)?
            .ok_or_else(|| RepoError::Usage("a lander is already at work here".into()))
    }

    /// For the host: what a lander elsewhere says it does. `None`: nothing any
    /// more, unless it said why it ended.
    pub fn tell_live(&self, live: Option<&Live>) -> Result<()> {
        let at = self.queue_path("live.json");
        match live {
            Some(l) => {
                let raw = serde_json::to_vec(&l.clone().cleaned())
                    .map_err(|e| RepoError::Corrupt(e.to_string()))?;
                self.put(&at, &raw)?;
            }
            None => {
                let l: Option<Live> = read_capped(&at, MAX_META)
                    .ok()
                    .and_then(|raw| serde_json::from_slice(&raw).ok());
                if l.is_none_or(|l| l.stopped.is_none()) {
                    let _ = self
                        .inner()
                        .and_then(|d| Ok(d.at("queue")?.remove_file("live.json")?));
                }
            }
        }
        Ok(())
    }
}

/// Whether `by` may start a lander with these: some only a person says, and
/// tests nobody has read run in a sandbox or not at all.
fn may_start(opts: &LanderOpts, by: &By, signs: bool) -> Result<()> {
    if signs && by.agent.is_some() {
        return Err(RepoError::Governance(
            "an agent cannot sign check results; the runner key belongs to CI or a person".into(),
        ));
    }
    let opened =
        opts.whole_computer || opts.writes_only || !opts.see.is_empty() || !opts.write.is_empty();
    if opened && by.agent.is_some() {
        return Err(RepoError::Governance(
            "what the tests in the queue may reach on this computer is a person's to say, not an agent's"
                .into(),
        ));
    }
    if opts.writes_only {
        // A folder of the person's would stay open to all such programs.
        let folders = !opts.see.is_empty() || !opts.write.is_empty();
        if folders || opts.whole_computer {
            return Err(RepoError::Usage(
                "--writes-only goes without --see, --write and --whole-computer".into(),
            ));
        }
        // What one such test may write, every other one at work may too.
        if opts.lanes > 1 {
            return Err(RepoError::Usage(
                "--writes-only runs one test at a time, or they could change each other's copies: leave out --lanes"
                    .into(),
            ));
        }
        return match crate::boxed::cannot_hold_writes() {
            Some(why) => Err(RepoError::Usage(format!("--writes-only: {why}"))),
            None => Ok(()),
        };
    }
    match crate::boxed::cannot().filter(|_| !opts.whole_computer) {
        Some(why) => Err(RepoError::NoSandbox(
            why,
            match cfg!(windows) {
                true => {
                    ", or with --writes-only to hold what they write, but not what they read and send (\"On Windows\" there)"
                }
                false => "",
            },
        )),
        None => Ok(()),
    }
}

/// What the tests may reach: not the shared repository, not the bench but
/// for the copy each one is in, and nothing that is closed to agents.
fn walls(hub: &Repo, bench: &Path, opts: &LanderOpts, by: &By) -> Result<crate::boxed::Walls> {
    let mut closed = vec![hub.root.clone(), hub.dir.clone(), bench.to_path_buf()];
    closed.extend(opts.closed.iter().cloned());
    for p in &mut closed {
        *p = std::path::absolute(&p)?;
    }
    let to = crate::agent::Reach::of_checks(&closed, &opts.see, &opts.write)
        .map_err(|e| RepoError::Usage(e.to_string()))?;
    let me = opts
        .program
        .clone()
        .map_or_else(std::env::current_exe, Ok)?;
    let walls = crate::boxed::Walls::new(to, by.clone(), me);
    Ok(match opts.writes_only {
        true => walls.writes_only(bench, &closed),
        false => walls,
    })
}

/// [`Lander::test`] in a given copy of the bench.
fn test_on(
    bench: &Repo,
    hub: &Repo,
    commit: &str,
    onto: &str,
    runner: Option<(&str, &crypto::Key)>,
    by: &By,
    v: Option<&Vault>,
) -> Result<Tested> {
    // Results are told apart by the second, and of two in the same one
    // the failure counts: a second try is a new result only after it.
    // One from elsewhere can be dated a little ahead and still count.
    let seen = loop {
        let mut all = bench.check_records(commit)?;
        all.extend(hub.check_records(commit)?);
        let until = results_count_until();
        let seen = all.iter().map(|r| r.time).filter(|t| *t <= until).max();
        match seen {
            Some(t) if t == now() || t == until => {
                std::thread::sleep(Duration::from_millis(20));
            }
            seen => break seen.unwrap_or(0),
        }
    };
    let r = bench.verify_after(commit, onto, runner, by, v, seen)?;
    let rec = &r.record;
    if let Some(c) = rec.checks.iter().find(|c| !c.ok) {
        let said = r.output.into_iter().find(|(n, _)| *n == c.name);
        let said = said.map(|(_, o)| o).unwrap_or_default();
        return Ok(Tested::Failed(c.name.clone(), said));
    }
    let mut needs = Vec::new();
    if rec.replay == "failed" {
        needs.extend(rec.restored.clone());
    }
    let tip = bench.branches()?.get(onto).cloned();
    let gov = bench.branch_rules(onto, tip.as_deref(), v)?;
    needs.extend(rec.blocking_audits(&gov).iter().map(|a| audit_item(a)));
    Ok(if needs.is_empty() {
        Tested::Passed
    } else {
        Tested::NeedsPerson(needs)
    })
}

/// [`Lander::prove`] in a given copy of the bench.
fn prove_on(bench: &Repo, commit: &str, onto: &str, v: Option<&Vault>) -> Result<Tested> {
    let gov = bench.branch_rules(onto, Some(commit), v)?;
    let snap = bench.snapshot(commit, v)?;
    let copy = bench.scratch("queue")?;
    bench.export(&snap, &copy.at, v)?;
    let run = bench.run_checks(&copy, &gov.checks)?;
    Ok(match run.into_iter().find(|c| !c.ok) {
        Some(c) => Tested::Failed(c.name, c.tail),
        None => Tested::Passed,
    })
}

/// Best effort: whoever watches sees it a little later. `dir` is the shared
/// repository's own folder.
fn write_live(dir: &Path, l: &Live) {
    if let Ok(raw) = serde_json::to_vec(l) {
        let _ = Repo::inner_of(dir).map(|d| d.put("queue/live.json", &raw));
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

fn blocked(kind: &str, why: &str) -> Ready {
    Ready::Not(Blocked::new(kind, why))
}

fn refused(why: String) -> Why {
    Why {
        kind: "refused".into(),
        summary: why,
        ..Default::default()
    }
}

fn refused_by(err: &RepoError) -> Why {
    Why {
        quotes_rules: err.quotes_rules(),
        ..refused(err.to_string())
    }
}

/// `at` with `end` added to its name.
fn beside(at: &Path, end: &str) -> PathBuf {
    let mut name = at.file_name().unwrap_or_default().to_os_string();
    name.push(end);
    at.with_file_name(name)
}

/// What a lander's copy is called, after its own name, while it is made.
const PART: &str = ".part-";

/// Removes what landers that were killed left of the copy they made for `at`:
/// under exactly such a name, and with nothing in it but what a repository
/// without files has.
fn clear_parts(at: &Path) {
    let name = at.file_name().unwrap_or_default().to_string_lossy();
    let all = at.parent().and_then(|up| fs::read_dir(up).ok());
    for e in all.into_iter().flatten().flatten() {
        let hex = |h: &str| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit());
        let part = e.file_name().to_str().is_some_and(|n| {
            let rest = n.strip_prefix(&*name).and_then(|n| n.strip_prefix(PART));
            rest.is_some_and(hex)
        });
        let ours = || {
            let mut all = fs::read_dir(e.path())?;
            Ok::<_, io::Error>(all.all(|e| e.is_ok_and(|e| e.file_name() == DIR)))
        };
        if part && e.file_type().is_ok_and(|t| t.is_dir()) && ours().unwrap_or(false) {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

/// Whether `e` is all that a lander killed in its very first moments left in a
/// bench: the start of the file that marks it, under the name such a file has
/// until it is whole. It may stay, it is of no use to anybody.
fn begun_bench(e: io::Result<fs::DirEntry>, id: &str) -> bool {
    let Ok(e) = e else { return false };
    let name = e.file_name();
    let hex = name.to_str().and_then(|n| n.strip_prefix(".tmp-"));
    hex.is_some_and(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        && e.file_type().is_ok_and(|t| t.is_file())
        && read_capped(&e.path(), id.len() as u64).is_ok_and(|had| id.as_bytes().starts_with(&had))
}

/// Takes the directory `at` as this lander's bench, or says why it is not
/// one: a mark says that it is ours to clear, and a lock that nobody else
/// works in it.
fn own_bench(hub: &Repo, at: &Path) -> Result<crate::lockfile::Held> {
    let mark = at.join(BENCH_MARK);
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
            if fs::read_dir(at).is_ok_and(|mut d| d.any(|e| !begun_bench(e, &hub.id))) {
                return Err(RepoError::Usage(format!(
                    "{} is not empty and not a bench of a queue; give another directory",
                    at.display()
                )));
            }
            if let Some(up) = at.parent() {
                fs::create_dir_all(up)?;
            }
            if !at.exists() {
                stream::private_dir().create(at)?;
            }
            vault::write_atomic(&mark, hub.id.as_bytes())?;
        }
    }
    // Owner only: with a vault it holds private files as they are.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(at, fs::Permissions::from_mode(0o700))?;
    }
    crate::lockfile::lock(&at.join("bench.lock"), LOCK_WAIT)?.ok_or_else(|| {
        RepoError::Usage(format!(
            "another lander works in {}; give this one another --bench",
            at.display()
        ))
    })
}

/// Opens the bench in a directory [`own_bench`] took, or makes it: a clone in
/// `at/tree`. Anything half done in it (a lander was killed) is thrown away
/// and cloned again, with `anew` in any case; nothing in it is anyone's work.
fn open_bench(hub: &Repo, at: &Path, anew: bool) -> Result<Repo> {
    let mut b = bench_of(hub, at, anew)?;
    b.merges_for = Some(hub.root.clone());
    Ok(b)
}

fn bench_of(hub: &Repo, at: &Path, anew: bool) -> Result<Repo> {
    let tree = at.join("tree");
    let usable = || -> Result<Repo> {
        let b = Repo::open(&tree)?;
        b.set_remote(&hub.root)?;
        match b.merging().is_none() && b.status()?.is_empty() {
            true => Ok(b),
            false => Err(RepoError::Dirty(vec![])),
        }
    };
    if !anew && let Ok(b) = usable() {
        return Ok(b);
    }
    // Only what the lander needs comes in, as it needs it: a branch that is
    // damaged, or whose private files are missing, is nobody else's trouble.
    // Its own results stay: an approval may be of what they say.
    let (results, kept) = (tree.join(DIR).join("checks"), at.join("results"));
    if results.is_dir() && !kept.exists() {
        fs::rename(&results, &kept)?;
    }
    if tree.exists() {
        fs::remove_dir_all(&tree)?;
    }
    let b = Repo::init_clone(&tree, &hub.id, "main")?;
    if kept.exists() {
        fs::rename(&kept, &results)?;
    }
    b.set_remote(&hub.root)?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A repository with the branch `a` in line, and its lander.
    struct Line {
        d: tempfile::TempDir,
        w: Repo,
        l: Lander,
        id: u64,
    }

    impl Line {
        fn new(check: &str) -> Line {
            let d = tempfile::tempdir().unwrap();
            let by = ann();
            let (root, hub) = (d.path().join("w"), d.path().join("hub"));
            fs::create_dir(&root).unwrap();
            let w = Repo::init(&root).unwrap();
            fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
            let rules = format!("branch main\ncheck a {check}\n");
            fs::write(root.join(".sc-governance"), rules).unwrap();
            commit(&w);
            Repo::init_bare(&hub, None).unwrap();
            w.push(&hub, "main", &by, None, None).unwrap();
            w.set_remote(&hub).unwrap();
            let id = put(&w, "a");
            let l = start(d.path());
            Line { d, w, l, id }
        }

        fn entry(&self) -> Queued {
            self.w.queue_entry(self.id).unwrap()
        }
    }

    fn ann() -> By {
        By {
            person: Some("ann".into()),
            ..Default::default()
        }
    }

    fn commit(w: &Repo) {
        let opts = CommitOpts {
            message: "x".into(),
            by: ann(),
            ..Default::default()
        };
        w.commit(&opts, None).unwrap();
    }

    /// A branch with a file of its name, in line.
    fn put(w: &Repo, name: &str) -> u64 {
        w.switch("main", None, false, &ann()).unwrap();
        w.switch(name, None, true, &ann()).unwrap();
        fs::write(w.root.join(name), "x").unwrap();
        commit(w);
        let e = w.queue_add(name, "main", "", &ann(), None, None);
        e.unwrap().id
    }

    fn start(d: &Path) -> Lander {
        let opts = LanderOpts {
            retries: 0,
            batch: 1,
            // The checks are `cd .`, and a box would need `sc` itself in it:
            // this program is the tests, which start nothing there (#142).
            whole_computer: true,
            ..Default::default()
        };
        let (hub, bench) = (d.join("hub"), d.join("b"));
        Lander::start(&hub, &bench, opts, &ann(), None, None, None).unwrap()
    }

    /// What is given out while a merge is on its way still counts: the last
    /// look is where the branch moves, with nobody able to note more.
    #[test]
    fn t45_what_is_given_out_during_a_push_is_seen_before_the_branch_moves() {
        let d = tempfile::tempdir().unwrap();
        let by = By {
            person: Some("ann".into()),
            ..Default::default()
        };
        let opts = CommitOpts {
            message: "change".into(),
            by: by.clone(),
            ..Default::default()
        };
        // Not a bare one: only there can a commit store what was given out.
        let root = d.path().join("shared");
        fs::create_dir(&root).unwrap();
        let shared = Repo::init(&root).unwrap();
        fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
        fs::write(root.join(".sc-governance"), "check a cd .\n").unwrap();
        shared.commit(&opts, None).unwrap();
        shared.switch("work", None, true, &by).unwrap();

        let whole = LanderOpts {
            whole_computer: true,
            ..Default::default()
        };
        let at = d.path().join("b");
        let mut l = Lander::start(&root, &at, whole, &by, None, None, None).unwrap();
        let old = l.follow().unwrap();
        l.bench.switch("main", None, false, &by).unwrap();
        fs::write(l.bench.root.join("open"), "a merge of two halves\n").unwrap();
        l.bench.commit(&opts, None).unwrap();
        let new = l.bench.branches().unwrap()["main"].clone();
        assert_ne!(old, new);
        l.bench.send_objects(&shared, &new).unwrap();

        let mut to = Repo::open(&root).unwrap();
        to.asked = Some(shared.held_name().unwrap());
        l.bench.asked = to.asked.clone();
        let secret = "private text, long enough to be known by its contents alone\n".repeat(4);
        shared.shown_from_vault(None, secret.as_bytes()).unwrap();
        let late = to.receive("main", &new, &by, None);
        assert!(matches!(late, Err(RepoError::GivenOut)), "{late:?}");
        let early = l.bench.push(&root, "main", &by, None, None);
        assert!(matches!(early, Err(RepoError::GivenOut)));
        assert_eq!(shared.branches().unwrap()["main"], old);

        // Judged with it in mind, it goes in.
        l.bench.asked = Some(shared.held_name().unwrap());
        l.bench.push(&root, "main", &by, None, None).unwrap();
        assert_eq!(shared.branches().unwrap()["main"], new);
    }

    /// What this computer has run out of is no change's fault, also when the
    /// branch by itself would still pass: with little room left it does.
    #[test]
    fn rv114_what_runs_out_here_is_nobodys_fault() {
        let mut q = Line::new("cd .");
        let tip = q.l.follow().unwrap();
        let full = || io::Error::from(io::ErrorKind::StorageFull);
        let faults: [&dyn Fn() -> RepoError; 5] = [
            &|| full().into(),
            &|| VaultError::Io(full()).into(),
            &|| io::Error::from(io::ErrorKind::OutOfMemory).into(),
            &|| io::Error::from(io::ErrorKind::ReadOnlyFilesystem).into(),
            &|| RepoError::Computer("the shell is gone".into()),
        ];
        for f in faults {
            let before = q.entry();
            let e = q.l.update(&before, "trying", |e, _| e.begun = true);
            assert!(e.unwrap().unwrap().begun);
            let err = q.l.trouble(&before, &tip, f()).unwrap_err().to_string();
            assert!(err.contains("while #1 a was tested"), "{err}");
            let e = q.entry();
            assert_eq!((e.state, e.tries), (QueueState::Waiting, 0));
            assert!(!e.begun);
            // Nor is it when several are tested at once.
            q.l.tried_now = vec![q.entry()];
            assert!(q.l.trouble_together(&tip, f()).is_err());
            assert_eq!((q.entry().state, q.entry().tries), (QueueState::Waiting, 0));
        }
        // Anything else is, as the branch by itself passes.
        let odd = io::Error::from(io::ErrorKind::NotADirectory);
        q.l.trouble(&q.entry(), &tip, odd.into()).unwrap();
        assert_eq!(q.entry().state, QueueState::SentBack);
    }

    /// A stop is not a try: neither when it was asked for, nor when the
    /// lander was killed with no time to say so. Twenty tries send an entry
    /// back.
    #[test]
    fn rv114_a_stopped_lander_has_tried_nothing() {
        let mut q = Line::new("cd .");
        let tip = q.l.follow().unwrap();
        for _ in 0..22 {
            let before = q.entry();
            q.l.update(&before, "trying", |e, _| e.begun = true)
                .unwrap();
            q.l.limits.stop.store(true, Relaxed);
            let r = q.l.trouble(&before, &tip, RepoError::Stopped);
            assert!(matches!(r, Err(RepoError::Stopped)));
            q.l.limits.stop.store(false, Relaxed);
            let e = q.entry();
            assert_eq!((e.tries, e.begun, e.interrupted), (0, false, 0));
        }
        let b = put(&q.w, "b");
        let turns = |q: &Line| {
            let line = q.l.hub.read_queue().unwrap().line("main");
            line.iter().map(|e| e.id).collect::<Vec<_>>()
        };
        for n in 1..=22 {
            q.l.update(&q.entry(), "trying", |e, _| e.begun = true)
                .unwrap();
            // Killed here: the next one finds it like that.
            drop(q.l);
            q.l = start(q.d.path());
            let Step::Again { what } = q.l.step().unwrap() else {
                panic!("not noticed");
            };
            assert!(what.contains("#1 a"), "{what}");
            let e = q.entry();
            assert_eq!((e.tries, e.begun, e.interrupted), (0, false, n));
            // Once can be chance. Then the others go first.
            assert_eq!(turns(&q), if n == 1 { [q.id, b] } else { [b, q.id] });
        }
        while !matches!(q.l.step().unwrap(), Step::Idle { .. }) {}
        assert_eq!(q.entry().state, QueueState::Landed);
        assert_eq!(q.w.queue_entry(b).unwrap().state, QueueState::Landed);
    }

    /// Killed, or out of something, while it tested several: that may be one
    /// of them, so each is taken alone from then on. Told to stop: no.
    #[test]
    fn rv114_several_cut_short_are_taken_one_by_one() {
        let mut q = Line::new("cd .");
        let b = put(&q.w, "b");
        q.l.opts.batch = 8;
        let tip = q.l.follow().unwrap();
        let line = |q: &Line| q.l.hub.read_queue().unwrap().line("main");
        let begin = |q: &mut Line| {
            let these: Vec<_> = line(q).into_iter().map(|e| (e, tip.clone())).collect();
            assert!(q.l.say_trying(&these).unwrap().is_some());
            assert!(line(q).iter().all(|e| e.begun && e.tries == 0));
            q.l.tried_now = these.into_iter().map(|c| c.0).collect();
        };
        let stands = |q: &Line| -> Vec<_> {
            line(q)
                .iter()
                .map(|e| (e.id, e.begun, e.interrupted))
                .collect()
        };
        begin(&mut q);
        assert!(q.l.trouble_together(&tip, RepoError::Stopped).is_err());
        assert_eq!(stands(&q), [(q.id, false, 0), (b, false, 0)]);
        // Between two tests of several, too.
        begin(&mut q);
        drop(q.l);
        q.l = start(q.d.path());
        assert_eq!(stands(&q), [(q.id, false, 0), (b, false, 0)]);
        begin(&mut q);
        let full = io::Error::from(io::ErrorKind::StorageFull).into();
        let err = q.l.trouble_together(&tip, full).unwrap_err().to_string();
        assert!(err.contains("#1 a, #2 b were tested"), "{err}");
        assert_eq!(stands(&q), [(q.id, false, 1), (b, false, 1)]);
        q.l.opts.batch = 8;
        let all = line(&q);
        assert!(q.l.together(&all, &tip, &mut None).unwrap().is_none());
    }

    /// A compiler that Linux ends for want of memory: the check only says
    /// that it failed.
    #[test]
    #[cfg(unix)]
    fn rv114_a_program_of_the_check_killed_for_memory_is_not_a_failure() {
        let d = tempfile::tempdir().unwrap();
        let kills = d.path().join("kills");
        fs::write(&kills, "7\n").unwrap();
        let check = format!(
            "if test -e a; then echo 8 > '{}'; exit 101; fi",
            kills.display()
        );
        let mut q = Line::new(&check);
        OOM_KILLS.set(Some(kills));
        q.l.step().unwrap();
        assert_eq!(q.entry().why.map(|w| w.kind).as_deref(), Some(KILLED_KIND));
    }

    /// Everyone reads the queue: not where things are on this computer.
    #[test]
    fn rv114_a_reason_names_no_folder_of_this_computer() {
        let mut q = Line::new("cd .");
        q.l.fetch(&q.entry().commit, &[]).unwrap();
        let at = q.l.bench_at.join("tree").join("d");
        let why = format!("{} is a file, and {:?} too", at.display(), q.l.hub.root);
        q.l.send_back(&q.entry(), refused(why)).unwrap();
        let said = q.entry().why.unwrap().summary;
        let sep = std::path::MAIN_SEPARATOR;
        assert_eq!(
            said,
            format!("(the bench){sep}tree{sep}d is a file, and \"(the shared repository)\" too")
        );
    }

    /// A disk or a drive on the network that fails for a moment.
    #[test]
    #[cfg(unix)]
    fn who_a_disk_that_cannot_be_read_is_nobodys_fault() {
        let mut bad = vec![];
        for (code, what) in [
            (libc::EIO, "EIO"),
            (libc::ESTALE, "ESTALE"),
            (libc::ETIMEDOUT, "ETIMEDOUT"),
        ] {
            let mut q = Line::new("cd .");
            let tip = q.l.follow().unwrap();
            let e = q.entry();
            let _ =
                q.l.trouble(&e, &tip, io::Error::from_raw_os_error(code).into());
            if q.entry().state == QueueState::SentBack {
                bad.push(format!("{what}: {}", q.entry().why.unwrap().summary));
            }
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }
}
