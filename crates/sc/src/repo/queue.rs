//! The landing queue: branches waiting to go onto another branch (`main`),
//! one at a time, each tested as it will be there. This file is the line
//! itself, kept in the shared repository's `.sc/queue/`; [`super::lander`]
//! is what works through it. Design and limits: `docs/queue.md`.
//!
//! - `log.jsonl` is the record: every change to the line, hash-chained like
//!   the file locks' log. An event holds the whole entry as it became, so
//!   replaying the log gives the line back.
//! - `state.json` is a copy of what the log says, naming the log line it
//!   was built from.
//! - `live.json` is what the lander does right now, for whoever watches. It
//!   decides nothing.
//! - `lander.lock` is held while a lander works.
//!
//! An entry is one exact commit. A branch that moves on does not change
//! what was put in line.

use super::chain::{self, Chained};
use super::locks::{clean, clean_by, clean_path, page, same_holder};
use super::*;
use crate::gov::{Queueing, Vouch};

/// The queue's folder in the shared repository's `.sc/`.
const QUEUE_DIR: &str = "queue";
/// In a lander's copy of a host's repository: the host's line, as it was heard
/// of last (`.sc/local/`).
const HOST_QUEUE: &str = "host-queue.json";
/// Version of the JSON `sc queue` prints.
pub const QUEUE_SCHEMA: &str = "sc.queue/1";
/// Most entries waiting at once.
const MAX_WAITING: usize = 1_000;
/// Finished entries kept in the table (the log keeps all).
const KEEP_DONE: usize = 200;
/// Longest note, reason and explanation.
const MAX_NOTE: usize = 500;
/// Longest title.
const MAX_TITLE: usize = 200;
const MAX_WHY: usize = 2_000;
/// Most of a failing check's output kept with an entry.
const MAX_OUTPUT: usize = 2_000;
/// Most bytes of one entry that a lander elsewhere hands over: well over what
/// [`some_names`] and the limits above leave, or one lander could make the
/// queue too large to be read.
const MAX_SAID: usize = 128 << 10;
/// Most characters of file names kept with an entry.
const MAX_NAMES: usize = 8_000;
/// Failures of a branch (a failed try or being sent back) since it last
/// landed after which an agent has to ask a person to put it in line again:
/// three rounds of a try, another and being sent back.
const AGENT_FAILURES: u32 = 6;
/// Most branches one agent can have in line.
const AGENT_WAITING: usize = 100;
/// Branches whose failures are remembered.
const KEEP_FAILURES: usize = 1_000;

/// Where an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QueueState {
    /// In line.
    Waiting,
    /// On the branch it was for.
    Landed,
    /// Refused, with why. The branch is untouched.
    SentBack,
    /// Taken out by someone, or replaced by a newer commit.
    Removed,
}

/// Why an entry stays in line without being tried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocked {
    /// `needs-approval`, `needs-person`, `needs-key` or `locked`.
    pub kind: String,
    /// In words.
    pub why: String,
}

impl Blocked {
    pub(super) fn new(kind: &str, why: &str) -> Blocked {
        Blocked {
            kind: clean(kind, 40),
            why: clean(why, MAX_WHY),
        }
    }
}

/// Why an entry was sent back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Why {
    /// `check-failed`, `check-killed`, `conflict`, `needs-person`,
    /// `not-allowed` or `refused`.
    pub kind: String,
    /// In words, with what to do.
    pub summary: String,
    /// The check that failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    /// The end of what it printed, when that is known to be safe to share
    /// (docs/queue.md).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    /// The files that conflict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// What it does not work together with, once that was looked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clash: Option<Clash>,
    /// The branch's commit it failed on, until it was looked for what of
    /// that it clashes with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_on: Option<String>,
    /// The summary can quote `.sc-visibility`: not for everyone where that
    /// is private. Never written.
    #[serde(skip)]
    pub(super) quotes_rules: bool,
}

/// What a change that was sent back clashes with.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Clash {
    /// The commit that brought it onto the branch. `None`: nothing, the
    /// change fails by itself.
    pub landed_as: Option<String>,
    /// The entries that commit landed.
    pub entries: Vec<u64>,
}

/// One branch in line, or done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Its number in this repository's queue.
    pub id: u64,
    /// The branch it came from.
    pub branch: String,
    /// The commit that lands: what the branch was at when it was added.
    pub commit: String,
    /// The branch it is for.
    pub onto: String,
    /// Who added it, as they say. [`Entry::signed_by`] is who it was.
    pub by: By,
    /// The key of who put it in line, and their signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vouch: Option<Vouch>,
    /// Who that is, by the `queuer` lines of today, the signature checked.
    /// Only in what is shown: from the record itself it is never believed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<String>,
    /// Seconds since the Unix epoch.
    pub added: u64,
    /// The first line of that commit's message.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    /// In the words of whoever added it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// A person put it at the front.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub first: bool,
    /// Its place in line: the lowest is tried first. One that failed, or
    /// was replaced after a try, gets the last.
    pub turn: u64,
    /// Times it was tested.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub tries: u32,
    /// A newer commit took its place after it was tried.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub moves: bool,
    /// One is under way, or the lander ended without a word during it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub begun: bool,
    /// Times the lander ended while it was tested, other than by being told
    /// to. That may have been its doing or not.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub interrupted: u32,
    /// Where it is.
    pub state: QueueState,
    /// Why it waits without being tried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<Blocked>,
    /// Things in it a person has to approve that only testing showed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<String>,
    /// Times it failed so far. Once can be chance.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub failed: u32,
    /// Checks that failed and then passed on the very same files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flaky: Vec<String>,
    /// When it landed, was sent back or removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished: Option<u64>,
    /// The commit that brought it onto the branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landed_as: Option<String>,
    /// The queue tested exactly the files of `landed_as`. Not so when it
    /// only found the change on the branch already.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tested: bool,
    /// Why it was sent back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<Why>,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl Entry {
    /// "#12 fix-total".
    pub fn name(&self) -> String {
        format!("#{} {}", self.id, self.branch)
    }

    /// Order in line: what a person put first, then by turn.
    fn place(&self) -> (bool, u64) {
        (!self.first, self.turn)
    }

    /// The lander ended while this was tested. The first time that can be
    /// chance; after that the others go first, or it would stop them all.
    pub(super) fn interrupt(&mut self, last: u64) {
        (self.begun, self.interrupted) = (false, self.interrupted.saturating_add(1));
        if self.interrupted > 1 {
            (self.turn, self.first) = (last, false);
        }
    }

    /// The test under way came to an end. Counted then and not at its start:
    /// a lander that is stopped has tried nothing.
    pub(super) fn tested_once(&mut self) {
        self.tries = self.tries.saturating_add(u32::from(self.begun));
        self.begun = false;
    }

    pub(super) fn finish(&mut self, state: QueueState) {
        self.state = state;
        self.tested_once();
        self.finished = Some(now());
        self.blocked = None;
    }

    pub(super) fn send_back(&mut self, why: Why) {
        self.finish(QueueState::SentBack);
        self.why = Some(why);
    }

    /// Another process may have written it: what is shown is cleaned.
    /// Also done before it is written, so that what was written is what is
    /// read.
    pub(crate) fn cleaned(mut self) -> Result<Entry> {
        let bad = |what: &str| RepoError::Corrupt(format!("queue entry {}: {what}", self.id));
        if check_branch_name(&self.branch).is_err() || check_branch_name(&self.onto).is_err() {
            return Err(bad("bad branch name"));
        }
        if !is_id(&self.commit) || !self.landed_as.as_deref().is_none_or(is_id) {
            return Err(bad("bad commit id"));
        }
        let failed_on = self.why.as_ref().and_then(|w| w.failed_on.as_deref());
        if !failed_on.is_none_or(is_id) {
            return Err(bad("bad commit id"));
        }
        let clash = self.why.as_ref().and_then(|w| w.clash.as_ref());
        if !clash.is_none_or(|c| c.landed_as.as_deref().is_none_or(is_id)) {
            return Err(bad("bad commit id"));
        }
        self.by = clean_by(&self.by);
        self.signed_by = None;
        self.vouch.take_if(|v| !v.is_whole());
        self.title = clean(&self.title, MAX_TITLE);
        self.note = clean(&self.note, MAX_NOTE);
        for l in [&mut self.needs, &mut self.flaky] {
            l.iter_mut().for_each(|s| *s = clean(s, MAX_NOTE));
        }
        self.blocked = self.blocked.map(|b| Blocked::new(&b.kind, &b.why));
        if let Some(w) = &mut self.why {
            w.kind = clean(&w.kind, 40);
            w.summary = clean(&w.summary, MAX_WHY);
            w.check = w.check.as_ref().map(|c| clean(c, MAX_NOTE));
            w.output = w.output.as_ref().map(|o| clean_output(o));
            w.files.iter_mut().for_each(|f| *f = clean_path(f));
        }
        Ok(self)
    }
}

impl Entry {
    /// [`Entry::cleaned`] for one that a host shows, with its word for who
    /// signed.
    pub(crate) fn shown(mut self) -> Result<Entry> {
        let signed_by = self.signed_by.take();
        let mut e = self.cleaned()?;
        e.signed_by = signed_by.filter(|n| gov::check_person_name(n));
        Ok(e)
    }

    /// Why nothing of it may run, if so, by the rules `gov` of the branch it
    /// is for. `repository` is the shared one's id.
    pub(super) fn not_allowed(&self, gov: &gov::Governance, repository: &str) -> Option<String> {
        gov.refuses_queuer(self.vouch.as_ref(), &self.queueing(repository))
    }

    fn queueing<'a>(&'a self, repository: &'a str) -> Queueing<'a> {
        Queueing {
            repository,
            commit: &self.commit,
            branch: &self.branch,
            onto: &self.onto,
        }
    }
}

/// As many of these file names as an entry keeps. The rest is only missing
/// from what is shown: every rule looks at the change itself again.
pub(super) fn some_names(names: Vec<String>) -> Vec<String> {
    let (mut room, all) = (MAX_NAMES, names.len());
    let mut kept: Vec<String> = names
        .into_iter()
        .map_while(|n| {
            room = room.checked_sub(n.chars().count())?;
            Some(n)
        })
        .collect();
    if kept.len() < all {
        kept.push(format!("(and {} more)", all - kept.len()));
    }
    kept
}

/// The end of printed text, without what would act on a terminal.
pub(super) fn clean_output(s: &str) -> String {
    let s = all_shown(s);
    let skip = s.chars().count().saturating_sub(MAX_OUTPUT);
    s.chars().skip(skip).collect()
}

/// [`clean_output`] without its limit.
pub(super) fn all_shown(s: &str) -> String {
    let s = crate::text::without_escapes(s, "");
    let shown = |c: &char| *c == '\n' || !crate::text::is_hidden(*c);
    s.chars().filter(shown).collect()
}

/// The line stands still, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pause {
    /// Why, in words.
    pub why: String,
    /// Who stopped it.
    pub by: By,
    /// Since when.
    pub since: u64,
}

/// A branch that fails its own checks, before anything in line is added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Broken {
    /// The commit that fails.
    pub commit: String,
    /// The check.
    pub check: String,
    /// Since when that is known.
    pub since: u64,
}

/// The line, as the log leaves it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Table {
    format: u32,
    /// The log line this includes ("" for none).
    last: String,
    /// The number the next entry gets.
    next: u64,
    /// The turn the next one gets that goes to the back.
    turns: u64,
    waiting: BTreeMap<u64, Entry>,
    done: VecDeque<Entry>,
    /// By branch landed on.
    paused: BTreeMap<String, Pause>,
    broken: BTreeMap<String, Broken>,
    /// By [`failures_of`].
    failures: BTreeMap<String, Failures>,
}

/// How a branch did since it last landed, or since a person put it in line.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Failures {
    count: u32,
    /// The entry and commit last sent back.
    sent_back: Option<(u64, String)>,
    /// The commit that last failed a try, and how often it had by then.
    tried: Option<(String, u32)>,
    /// When the last one was.
    time: u64,
}

/// What a branch's failures are kept under.
fn failures_of(e: &Entry) -> String {
    format!("{} {}", e.onto, e.branch)
}

/// One change to the line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueEvent {
    /// Seconds since the Unix epoch.
    pub time: u64,
    /// `added`, `updated`, `first`, `removed`, `blocked`, `unblocked`,
    /// `trying`, `tried`, `not-tested`, `interrupted`, `failed` (tried
    /// again), `flaky`, `landed`, `sent-back`, `paused`, `resumed`,
    /// `explaining`, `explained`, `not-explained`, `broken` or `works`.
    pub action: String,
    /// Who did it.
    pub by: By,
    /// The branch landed on.
    pub onto: String,
    /// The entry as it is from here on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<Entry>,
    /// For `paused`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause: Option<Pause>,
    /// For `broken`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broken: Option<Broken>,
    /// BLAKE3 of the previous line.
    #[serde(default)]
    pub prev: String,
}

impl QueueEvent {
    /// Fit to be shown to someone who did not write it.
    pub(crate) fn cleaned(mut self) -> Result<QueueEvent> {
        (self.action, self.onto) = (clean(&self.action, 40), clean(&self.onto, MAX_TITLE));
        self.by = clean_by(&self.by);
        self.entry = self.entry.map(Entry::cleaned).transpose()?;
        self.pause = self.pause.map(Pause::cleaned);
        self.broken = self.broken.map(Broken::cleaned);
        Ok(self)
    }
}

impl Pause {
    fn cleaned(self) -> Pause {
        Pause {
            why: clean(&self.why, MAX_NOTE),
            by: clean_by(&self.by),
            ..self
        }
    }
}

impl Broken {
    fn cleaned(self) -> Broken {
        Broken {
            commit: clean(&self.commit, 64),
            check: clean(&self.check, MAX_NOTE),
            ..self
        }
    }
}

impl QueueStatus {
    /// The same for what a host says.
    pub(crate) fn cleaned(mut self) -> Result<QueueStatus> {
        check_branch_name(&self.onto)?;
        if !self.tip.as_deref().is_none_or(is_id) {
            return Err(RepoError::Corrupt("the queue: bad commit id".into()));
        }
        (self.schema, self.health) = (clean(&self.schema, 40), clean(&self.health, 40));
        self.stopped = self.stopped.map(|w| clean(&w, MAX_NOTE));
        self.cannot = self.cannot.map(|w| clean(&w, MAX_WHY));
        self.paused = self.paused.map(Pause::cleaned);
        self.broken = self.broken.map(Broken::cleaned);
        for t in &mut self.trying {
            t.check = clean(&t.check, MAX_NOTE);
        }
        let each = |l: Vec<Entry>| l.into_iter().map(Entry::shown).collect::<Result<_>>();
        (self.waiting, self.recent) = (each(self.waiting)?, each(self.recent)?);
        Ok(self)
    }
}

impl Chained for QueueEvent {
    fn prev(&mut self) -> &mut String {
        &mut self.prev
    }
}

impl Table {
    /// What was read is shown to people and names branches and commits.
    fn cleaned(mut self, file: &str) -> Result<Table> {
        for (id, e) in std::mem::take(&mut self.waiting) {
            if id != e.id {
                return Err(RepoError::Corrupt(format!("{file}: key {id}")));
            }
            self.waiting.insert(id, e.cleaned()?);
        }
        let done = std::mem::take(&mut self.done).into_iter();
        self.done = done.map(Entry::cleaned).collect::<Result<_>>()?;
        let paused = std::mem::take(&mut self.paused).into_iter();
        self.paused = paused.map(|(k, p)| (k, p.cleaned())).collect();
        let broken = std::mem::take(&mut self.broken).into_iter();
        self.broken = broken.map(|(k, b)| (k, b.cleaned())).collect();
        Ok(self)
    }

    /// Takes one event in. The table is never changed any other way, so it
    /// is always what the log says.
    fn apply(&mut self, e: &QueueEvent) {
        if let Some(entry) = &e.entry {
            self.count_failure(e, entry);
            self.next = self.next.max(entry.id.saturating_add(1));
            self.turns = self.turns.max(entry.turn.saturating_add(1));
            self.waiting.remove(&entry.id);
            self.done.retain(|d| d.id != entry.id);
            if entry.state == QueueState::Waiting {
                self.waiting.insert(entry.id, entry.clone());
            } else {
                self.done.push_front(entry.clone());
                if self.done.len() > KEEP_DONE {
                    // What was only taken out goes first: it says least.
                    let out = |d: &Entry| d.state == QueueState::Removed;
                    let i = self.done.iter().rposition(out);
                    self.done.remove(i.unwrap_or(self.done.len() - 1));
                }
            }
        }
        let onto = e.onto.clone();
        match e.action.as_str() {
            "paused" => {
                if let Some(p) = &e.pause {
                    self.paused.insert(onto, p.clone());
                }
            }
            "resumed" => drop(self.paused.remove(&onto)),
            "broken" => {
                if let Some(b) = &e.broken {
                    self.broken.insert(onto, b.clone());
                }
            }
            "works" => drop(self.broken.remove(&onto)),
            _ => {}
        }
    }

    fn count_failure(&mut self, e: &QueueEvent, entry: &Entry) {
        let key = failures_of(entry);
        match e.action.as_str() {
            "landed" => drop(self.failures.remove(&key)),
            "added" | "updated" if e.by.agent.is_none() => drop(self.failures.remove(&key)),
            // Whoever put it there without a right to says nothing of it.
            "sent-back" if (entry.why.as_ref()).is_some_and(|w| w.kind == NOT_ALLOWED) => {}
            "failed" | "sent-back" => {
                let f = self.failures.entry(key).or_default();
                (f.count, f.time) = (f.count.saturating_add(1), e.time);
                f.tried = Some((entry.commit.clone(), entry.failed));
                if e.action == "sent-back" {
                    f.sent_back = Some((entry.id, entry.commit.clone()));
                }
                if self.failures.len() > KEEP_FAILURES {
                    let oldest = self.failures.iter().min_by_key(|(_, f)| f.time);
                    let oldest = oldest.map(|(k, _)| k.clone());
                    oldest.map(|k| self.failures.remove(&k));
                }
            }
            _ => {}
        }
    }

    /// Everything waiting for `onto`, in the order it is tried.
    pub(super) fn line(&self, onto: &str) -> Vec<Entry> {
        let mut l: Vec<Entry> = self
            .waiting
            .values()
            .filter(|e| e.onto == onto)
            .cloned()
            .collect();
        l.sort_by_key(Entry::place);
        l
    }

    pub(super) fn entry(&self, id: u64) -> Option<&Entry> {
        self.waiting
            .get(&id)
            .or_else(|| self.done.iter().find(|e| e.id == id))
    }

    pub(super) fn last_turn(&self) -> u64 {
        self.turns
    }

    pub(super) fn pause(&self, onto: &str) -> Option<&Pause> {
        self.paused.get(onto)
    }

    pub(super) fn broken(&self, onto: &str) -> Option<&Broken> {
        self.broken.get(onto)
    }

    /// The first that was sent back and not looked into yet, with the commit
    /// it failed on.
    pub(super) fn unexplained(&self, onto: &str, not: &HashSet<u64>) -> Option<(u64, String)> {
        let mut back = (self.done.iter().rev())
            .filter(|e| e.onto == onto && e.state == QueueState::SentBack && !not.contains(&e.id));
        back.find_map(|e| Some((e.id, e.why.as_ref()?.failed_on.clone()?)))
    }

    /// The entries that landed with one of `commits`.
    pub(super) fn landed_by(&self, commits: &HashSet<String>) -> Vec<u64> {
        let by = |e: &&Entry| e.state == QueueState::Landed && commits.contains(&e.commit);
        let mut ids: Vec<u64> = self.done.iter().filter(by).map(|e| e.id).collect();
        ids.sort();
        ids
    }

    fn find(&self, id: u64) -> Result<Entry> {
        self.entry(id)
            .cloned()
            .ok_or_else(|| RepoError::Usage(format!("there is no #{id} in the queue (`sc queue`)")))
    }

    fn find_waiting(&self, id: u64) -> Result<Entry> {
        let e = self.find(id)?;
        if e.state != QueueState::Waiting {
            return Err(RepoError::Usage(format!(
                "{} is no longer in line: it {}",
                e.name(),
                match e.state {
                    QueueState::Landed => "landed",
                    QueueState::SentBack => "was sent back",
                    _ => "was removed",
                }
            )));
        }
        Ok(e)
    }
}

/// What the lander does right now. Written by it for whoever watches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Live {
    /// The branch it lands on.
    pub onto: String,
    /// What is being tested.
    pub trying: Vec<Trying>,
    /// It runs the tests without a sandbox: a person said so.
    #[serde(default)]
    pub whole_computer: bool,
    /// It holds only what they write (Windows): a person said so.
    #[serde(default)]
    pub writes_only: bool,
    /// Why it ended, when that was a fault of the computer it runs on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
}

impl Live {
    /// Fit to be kept by a host and shown to people.
    pub(super) fn cleaned(mut self) -> Live {
        self.onto = clean(&self.onto, MAX_TITLE);
        self.stopped = self.stopped.map(|w| clean(&w, MAX_NOTE));
        self.trying.truncate(16);
        for t in &mut self.trying {
            t.entries.truncate(MAX_WAITING);
            t.check = clean(&t.check, MAX_NOTE);
        }
        self
    }
}

/// One test under way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trying {
    /// The entries in it. Empty: the branch by itself.
    pub entries: Vec<u64>,
    /// The check that runs.
    pub check: String,
    /// Since when, in seconds since the Unix epoch.
    pub since: u64,
}

/// The queue for one branch, for people and agents to read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueStatus {
    /// [`QUEUE_SCHEMA`].
    pub schema: String,
    /// The branch landed on.
    pub onto: String,
    /// Its commit.
    pub tip: Option<String>,
    /// Why nothing can land here at all, and what to do about it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cannot: Option<String>,
    /// `works` (tested exactly as it is), `broken` or `not-tested`.
    pub health: String,
    /// What is known when it is broken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broken: Option<Broken>,
    /// Set while the line stands still.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<Pause>,
    /// Whether the rules name who may put a branch in line (`queuer`): then
    /// [`Entry::signed_by`] says who did, and nothing else does.
    #[serde(default)]
    pub queuers_named: bool,
    /// Whether a lander is at work.
    pub running: bool,
    /// Whether that one runs the tests without a sandbox, with all rights of
    /// whoever started it.
    pub whole_computer: bool,
    /// Whether its sandbox holds only what they write: they can read what
    /// that person can, and reach the network.
    #[serde(default)]
    pub writes_only: bool,
    /// Why the last one ended, when its computer was at fault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
    /// What it tests now.
    pub trying: Vec<Trying>,
    /// In line, next one first.
    pub waiting: Vec<Entry>,
    /// Done, latest first.
    pub recent: Vec<Entry>,
    /// Entries left out of both, because a host's answer has an end.
    #[serde(default, skip_serializing_if = "is_none_left")]
    pub more: usize,
}

fn is_none_left(n: &usize) -> bool {
    *n == 0
}

impl Repo {
    pub(super) fn queue_path(&self, file: &str) -> PathBuf {
        self.dir.join(QUEUE_DIR).join(file)
    }

    /// The repository that holds the queue: the shared one, as for file
    /// locks. `None` is this one.
    fn queue_store(&self) -> Result<Option<Repo>> {
        self.store_in_reach("queue")
            .map_err(|e| match (e, self.remote()) {
                (RepoError::Io(e), Some(at)) => RepoError::Usage(format!(
                    "the shared repository in {} cannot be opened ({e}). Is its folder or drive there?",
                    at.display()
                )),
                (e, _) => e,
            })
    }

    /// The line as it is. The table counts only when it names the log's
    /// last line; otherwise the log is replayed, and a table naming a line
    /// the log lacks is damage (as for file locks: RL-10, RL-12).
    pub(super) fn read_queue(&self) -> Result<Table> {
        if self.host_remote().is_some() {
            return self.host_queue();
        }
        let (log, table) = (self.queue_path("log.jsonl"), self.queue_path("state.json"));
        let table = match read_capped(&table, MAX_META) {
            Ok(raw) => Some(
                serde_json::from_slice::<Table>(&raw)
                    .map_err(|e| RepoError::Corrupt(format!("queue/state.json: {e}")))?,
            ),
            Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let (last, _) = chain::tail::<QueueEvent>(&log)?;
        let t = match table {
            Some(t) if t.last == last => t,
            table => {
                let events = chain::parse::<QueueEvent>(&chain::read_raw(&log)?, &log)?;
                if let Some(t) = &table
                    && !t.last.is_empty()
                    && !events.iter().any(|(_, h)| *h == t.last)
                {
                    return Err(RepoError::Corrupt(
                        "queue/state.json names a line queue/log.jsonl does not have (the log was cut short or the table edited)".into(),
                    ));
                }
                let mut t = Table::default();
                for (e, h) in &events {
                    t.apply(e);
                    t.last = h.clone();
                }
                t
            }
        };
        t.cleaned("queue/state.json")
    }

    /// An entry that waits to land from or on `branch`.
    pub(super) fn in_line(&self, branch: &str) -> Result<Option<String>> {
        let t = self.read_queue()?;
        let mut all = t.waiting.values();
        let of = all.find(|e| e.branch == branch || e.onto == branch);
        Ok(of.map(|e| format!("{} (for {})", e.name(), e.onto)))
    }

    /// In a lander's copy of a host's repository: the line as the host said
    /// last.
    fn host_queue(&self) -> Result<Table> {
        match read_capped(&self.dir.join("local").join(HOST_QUEUE), MAX_META) {
            Ok(raw) => serde_json::from_slice::<Table>(&raw)
                .map_err(|e| RepoError::Corrupt(format!("{HOST_QUEUE}: {e}")))?
                .cleaned(HOST_QUEUE),
            Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(Table::default()),
            Err(e) => Err(e),
        }
    }

    /// Keeps the line a host sent ([`Repo::queue_table`]).
    pub(crate) fn know_queue(&self, raw: &[u8]) -> Result<()> {
        let t: Table = serde_json::from_slice(raw)
            .map_err(|_| RepoError::Corrupt("the host sent a queue that cannot be read".into()))?;
        let t = t.cleaned("the host's queue")?;
        let raw = serde_json::to_vec(&t).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        self.put(Path::new("local").join(HOST_QUEUE), &raw)
    }

    /// Names the state of the line this repository knows.
    pub(crate) fn queue_tip(&self) -> Result<String> {
        Ok(self.read_queue()?.last)
    }

    /// All of the line, for a lander elsewhere, and its name.
    pub fn queue_table(&self) -> Result<(String, Vec<u8>)> {
        let t = self.read_queue()?;
        let raw = serde_json::to_vec(&t).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        Ok((t.last, raw))
    }

    /// The commits in line, and a name for the approvals and results they have
    /// now: one that comes in moves no branch.
    pub fn queue_waits(&self) -> Result<(Vec<String>, String)> {
        let t = self.read_queue()?;
        let mut commits: Vec<String> = t.waiting.into_values().map(|e| e.commit).collect();
        commits.sort();
        commits.dedup();
        let mut names = String::new();
        for n in self.record_names(&commits, false)? {
            names += &format!("{} {}\n", n.commit, n.name);
        }
        Ok((commits, content_hash(names.as_bytes())))
    }

    /// Takes the changes a lander elsewhere made to the line as it was at
    /// `last`. `false`, and nothing done: it is another one now. A lander may
    /// say how its work on an entry went, nothing else; that something landed
    /// is looked up here.
    pub fn queue_from_lander(
        &self,
        by: &By,
        onto: &str,
        last: &str,
        events: Vec<QueueEvent>,
    ) -> Result<bool> {
        self.change_queue(by, onto, |t, out| {
            if t.last != last {
                return Ok(false);
            }
            let Some(tip) = self.branches()?.remove(onto) else {
                return Err(RepoError::Usage(format!("no branch named {onto:?} here")));
            };
            for mut e in events {
                self.may_say(t, onto, &tip, &mut e)?;
                out.push(e);
            }
            Ok(true)
        })
    }

    fn may_say(&self, t: &Table, onto: &str, tip: &str, e: &mut QueueEvent) -> Result<()> {
        let no = |why: &str| Err(RepoError::Usage(format!("a lander cannot say that: {why}")));
        e.pause = None;
        let state = match e.action.as_str() {
            "broken" => {
                e.entry = None;
                e.broken = e.broken.take().map(Broken::cleaned);
                return match &e.broken {
                    Some(b) if b.commit == tip => Ok(()),
                    _ => no("the branch is at another commit"),
                };
            }
            "works" => {
                (e.entry, e.broken) = (None, None);
                return Ok(());
            }
            "blocked" | "unblocked" | "trying" | "tried" | "not-tested" | "interrupted"
            | "failed" | "flaky" => QueueState::Waiting,
            "explaining" | "explained" | "not-explained" => return self.may_explain(t, onto, e),
            "landed" => QueueState::Landed,
            "sent-back" => QueueState::SentBack,
            _ => return no("it is not a lander's to decide"),
        };
        e.broken = None;
        let Some(new) = &mut e.entry else {
            return no("which entry?");
        };
        let old = t.find(new.id)?;
        // What is not its business stays, whatever was sent.
        *new = Entry {
            id: old.id,
            branch: old.branch.clone(),
            commit: old.commit.clone(),
            onto: old.onto.clone(),
            by: old.by.clone(),
            vouch: old.vouch.clone(),
            added: old.added,
            title: old.title.clone(),
            note: old.note.clone(),
            // A place further back is all it can give.
            first: old.first && new.first,
            turn: new.turn.clamp(old.turn, t.last_turn().max(old.turn)),
            state,
            finished: (state != QueueState::Waiting).then(now),
            ..new.clone()
        };
        *new = new.clone().cleaned()?;
        if serde_json::to_vec(new).map_or(true, |v| v.len() > MAX_SAID) {
            return no("it is too long");
        }
        if old.onto != onto {
            return no("the entry is for another branch");
        }
        if state == QueueState::Landed {
            let there = |c: &str| self.has_object(c) && self.is_ancestor(c, tip).unwrap_or(false);
            let with_it = |c: &str| there(c) && self.is_ancestor(&old.commit, c).unwrap_or(false);
            if !new.landed_as.as_deref().is_some_and(with_it) {
                return no("it is not on the branch");
            }
        } else if old.state != QueueState::Waiting {
            return no("the entry is not in line any more");
        }
        Ok(())
    }

    /// Why one was sent back is a lander's to say, also when it finds out
    /// more later. Nothing else of the entry changes.
    fn may_explain(&self, t: &Table, onto: &str, e: &mut QueueEvent) -> Result<()> {
        let no = |why: &str| Err(RepoError::Usage(format!("a lander cannot say that: {why}")));
        e.broken = None;
        let Some(new) = &mut e.entry else {
            return no("which entry?");
        };
        let mut old = t.find(new.id)?;
        if old.onto != onto {
            return no("the entry is for another branch");
        }
        if old.state != QueueState::SentBack || new.commit != old.commit || new.why.is_none() {
            return no("it was not sent back");
        }
        old.why = new.why.take();
        *new = old.cleaned()?;
        if serde_json::to_vec(new).map_or(true, |v| v.len() > MAX_SAID) {
            return no("it is too long");
        }
        Ok(())
    }

    /// [`Repo::change_queue`] where the line is on a host: `f` decides by the
    /// line as known here, `send` hands over what it said, if the host's is
    /// still at that state; otherwise it learns the new one and `f` decides
    /// again.
    pub(super) fn change_host_queue<R>(
        &self,
        f: impl Fn(&Table, &mut Vec<QueueEvent>) -> Result<R>,
        send: impl Fn(&str, Vec<QueueEvent>) -> Result<bool>,
    ) -> Result<R> {
        for _ in 0..100 {
            let t = self.host_queue()?;
            let mut events = Vec::new();
            let r = f(&t, &mut events)?;
            if events.is_empty() || send(&t.last, events)? {
                return Ok(r);
            }
        }
        Err(RepoError::Away("the queue changes too fast".into()))
    }

    /// Changes the line under this repository's lock: `f` reads it and says
    /// what happens. This repository is the shared one.
    pub(super) fn change_queue<R>(
        &self,
        by: &By,
        onto: &str,
        f: impl FnOnce(&Table, &mut Vec<QueueEvent>) -> Result<R>,
    ) -> Result<R> {
        let _lock = self.lock()?;
        let mut t = self.read_queue()?;
        let mut events = Vec::new();
        let r = f(&t, &mut events)?;
        if events.is_empty() {
            return Ok(r);
        }
        for e in &mut events {
            (e.time, e.by, e.onto) = (now(), by.clone(), onto.to_string());
            e.entry = e.entry.take().map(Entry::cleaned).transpose()?;
            t.apply(e);
        }
        self.inner()?.make(QUEUE_DIR)?;
        t.format = 1;
        t.last = chain::append(self, &self.queue_path("log.jsonl"), &mut events)?;
        let raw = serde_json::to_vec(&t).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        self.put(self.queue_path("state.json"), &raw)?;
        Ok(r)
    }

    /// Sends `branch` to the shared repository and puts its commit in line
    /// for `onto`. A branch already in line keeps its place and gets the
    /// newer commit (at the back, when it was tried already); the same commit
    /// changes nothing.
    pub fn queue_add(
        &self,
        branch: &str,
        onto: &str,
        note: &str,
        by: &By,
        v: Option<&Vault>,
        shared_vault: Option<&Vault>,
    ) -> Result<Entry> {
        self.queue_add_as(branch, onto, note, by, None, v, shared_vault)
    }

    /// [`Repo::queue_add`], signed with a queuer's key, as the rules of `onto`
    /// ask where they name who may.
    #[allow(clippy::too_many_arguments)]
    pub fn queue_add_as(
        &self,
        branch: &str,
        onto: &str,
        note: &str,
        by: &By,
        key: Option<&crypto::Key>,
        v: Option<&Vault>,
        shared_vault: Option<&Vault>,
    ) -> Result<Entry> {
        if branch == onto {
            return Err(RepoError::Usage(format!(
                "put a branch in line for another one: {branch:?} for itself lands nothing"
            )));
        }
        check_branch_name(onto)?;
        self.check_not_followed(onto)?;
        let store = self.queue_store()?;
        let s = store.as_ref().unwrap_or(self);
        let gov = s.queue_can_land(onto, shared_vault)?;
        let commit = self
            .branches()?
            .get(branch)
            .cloned()
            .ok_or_else(|| RepoError::Usage(format!("no branch named {branch:?} here")))?;
        let vouch = s.vouch(key, branch, &commit, onto)?;
        s.may_queue(&gov, vouch.as_ref(), branch, &commit, onto)?;
        if let Some(s) = &store {
            self.push(&s.root, branch, by, v, shared_vault)?;
        }
        s.put_in_line(&gov, branch, &commit, onto, note, by, vouch)
    }

    /// Signs with a queuer's key that `commit` of `branch` is to go in line
    /// for `onto` in this repository, the shared one or a clone of it.
    pub(crate) fn vouch(
        &self,
        key: Option<&crypto::Key>,
        branch: &str,
        commit: &str,
        onto: &str,
    ) -> Result<Option<Vouch>> {
        let what = Queueing {
            repository: &self.id,
            commit,
            branch,
            onto,
        };
        let v = key.map(|k| Vouch::sign(k, &what)).transpose();
        v.map_err(RepoError::Usage)
    }

    fn may_queue(
        &self,
        gov: &gov::Governance,
        vouch: Option<&Vouch>,
        branch: &str,
        commit: &str,
        onto: &str,
    ) -> Result<()> {
        let what = Queueing {
            repository: &self.id,
            commit,
            branch,
            onto,
        };
        match gov.refuses_queuer(vouch, &what) {
            Some(why) => Err(RepoError::Governance(why)),
            None => Ok(()),
        }
    }

    /// [`Repo::queue_add`] for the host of a shared repository, where the
    /// branch was pushed to before: `commit` is what its owner means.
    pub fn queue_put(
        &self,
        branch: &str,
        commit: &str,
        onto: &str,
        note: &str,
        by: &By,
        vouch: Option<Vouch>,
    ) -> Result<Entry> {
        self.check_pushed(branch, commit, onto)?;
        let gov = self.queue_can_land(onto, None)?;
        self.put_in_line(&gov, branch, commit, onto, note, by, vouch)
    }

    /// Whether `branch` is at `commit` here and can go onto `onto` at all.
    pub(super) fn check_pushed(&self, branch: &str, commit: &str, onto: &str) -> Result<()> {
        check_branch_name(branch)?;
        check_branch_name(onto)?;
        if branch == onto || branch == SEALED || onto == SEALED {
            return Err(RepoError::Usage(format!(
                "{branch:?} cannot land on {onto:?}"
            )));
        }
        match self.branches()?.get(branch) {
            Some(at) if at == commit => Ok(()),
            Some(_) => Err(RepoError::Behind(format!(
                "{branch} is at another commit there now: push yours, then try again"
            ))),
            None => Err(RepoError::Usage(format!(
                "the shared repository has no branch named {branch:?}: push it first"
            ))),
        }
    }

    /// Puts a commit this repository, the shared one, has in its line, if
    /// its rules let whoever signed.
    #[allow(clippy::too_many_arguments)]
    fn put_in_line(
        &self,
        gov: &gov::Governance,
        branch: &str,
        commit: &str,
        onto: &str,
        note: &str,
        by: &By,
        vouch: Option<Vouch>,
    ) -> Result<Entry> {
        self.may_queue(gov, vouch.as_ref(), branch, commit, onto)?;
        let (s, commit) = (self, commit.to_string());
        let title = s.read_commit(&commit)?.message;
        let title = title.lines().next().unwrap_or_default().to_string();
        s.change_queue(by, onto, |t, events| {
            let tip = s.branches()?.get(onto).cloned().unwrap_or_default();
            if s.is_ancestor(&commit, &tip)? {
                return Err(RepoError::Usage(format!("{onto} already has {branch}")));
            }
            let mut e = Entry {
                id: t.next.max(1),
                branch: branch.into(),
                commit: commit.clone(),
                onto: onto.into(),
                by: by.clone(),
                vouch: vouch.clone(),
                signed_by: None,
                added: now(),
                title: clean(&title, MAX_TITLE),
                note: clean(note, MAX_NOTE),
                first: false,
                turn: t.last_turn(),
                tries: 0,
                moves: false,
                begun: false,
                interrupted: 0,
                state: QueueState::Waiting,
                blocked: None,
                needs: vec![],
                failed: 0,
                flaky: vec![],
                finished: None,
                landed_as: None,
                tested: false,
                why: None,
            };
            let same = |o: &&Entry| o.branch == branch && o.onto == onto;
            let mut replaced = None;
            if let Some(old) = t.waiting.values().find(same) {
                if old.commit == commit {
                    let mut old = old.clone();
                    // Put there by someone without a right to: now it is theirs
                    // who have it.
                    if old.not_allowed(gov, &s.id).is_some() {
                        (old.vouch, old.by) = (vouch.clone(), by.clone());
                        events.push(event("updated", &old));
                    }
                    return Ok(old);
                }
                if same_holder(&old.by, by) {
                    if by.agent.is_some() {
                        agent_may_retry(t, &e)?;
                    }
                    (e.id, e.added) = (old.id, old.added);
                    // Its place too, unless it had its turn already: or
                    // whoever keeps pushing would keep everyone waiting.
                    // What is known of the branch stays known.
                    e.interrupted = old.interrupted;
                    let had_its_turn = old.tries > 0 || old.begun || old.interrupted > 0;
                    e.moves = old.moves || had_its_turn;
                    if !had_its_turn {
                        (e.first, e.turn) = (old.first, old.turn);
                    }
                    if e.note.is_empty() {
                        e.note = old.note.clone();
                    }
                    events.push(event("updated", &e));
                    return Ok(e);
                }
                if by.agent.is_some() {
                    return Err(RepoError::Governance(format!(
                        "{} is {}'s; only they or a person put a newer commit of it in line",
                        old.name(),
                        old.by.display()
                    )));
                }
                // Someone else's newer commit does not get their place.
                let mut old = old.clone();
                old.finish(QueueState::Removed);
                replaced = Some(event("removed", &old));
            }
            if by.agent.is_some() {
                agent_may_add(t, &e)?;
                // Taken out and added again, it has the tries it had left.
                if let Some(Failures {
                    tried: Some((commit, n)),
                    ..
                }) = t.failures.get(&failures_of(&e))
                    && *commit == e.commit
                {
                    e.failed = *n;
                }
            }
            if t.waiting.len() >= MAX_WAITING {
                return Err(RepoError::Governance(format!(
                    "{MAX_WAITING} branches are in line already; wait until some have landed"
                )));
            }
            // In this order: stopped in between, both are in line, not neither.
            events.push(event("added", &e));
            events.extend(replaced);
            Ok(e)
        })
    }

    /// Whether changes can land on `onto` here by a queue, or why not.
    pub(super) fn queue_can_land(&self, onto: &str, v: Option<&Vault>) -> Result<gov::Governance> {
        self.check_not_followed(onto)?;
        let refs = self.read_refs()?;
        let Some(tip) = refs.branches.get(onto) else {
            return Err(RepoError::Usage(format!(
                "the shared repository has no branch named {onto:?} to land on"
            )));
        };
        if !self.bare && refs.head == onto {
            return Err(RepoError::Usage(format!(
                "a queue lands in a shared repository, and {} has a working tree on {onto}. Make one with `sc init --bare <directory>`, then `sc remote <directory>` and `sc push {onto}` here",
                self.root.display()
            )));
        }
        let gov = self.branch_rules(onto, Some(tip), v)?;
        if !gov.needs_record() {
            return Err(RepoError::Usage(format!(
                "{} on {onto} has no `check` line, so a queue has nothing to test. Add one (`check tests cargo test`), or use `sc land`",
                gov::GOV_FILE
            )));
        }
        Ok(gov)
    }

    /// Runs `f` on the entry `id` in the shared repository.
    fn change_entry(
        &self,
        id: u64,
        action: &str,
        by: &By,
        f: impl FnOnce(&mut Entry) -> Result<()>,
    ) -> Result<Entry> {
        let store = self.queue_store()?;
        let s = store.as_ref().unwrap_or(self);
        let onto = s.read_queue()?.find_waiting(id)?.onto;
        s.change_queue(by, &onto, |t, events| {
            let mut e = t.find_waiting(id)?;
            f(&mut e)?;
            events.push(event(action, &e));
            Ok(e)
        })
    }

    /// Takes an entry out of the line: whoever added it, or a person.
    pub fn queue_remove(&self, id: u64, by: &By) -> Result<Entry> {
        self.change_entry(id, "removed", by, |e| {
            if by.agent.is_some() && !same_holder(&e.by, by) {
                return Err(RepoError::Governance(format!(
                    "{} is {}'s; an agent takes out only its own",
                    e.name(),
                    e.by.display()
                )));
            }
            e.finish(QueueState::Removed);
            Ok(())
        })
    }

    /// Puts an entry at the front. A person's decision.
    pub fn queue_first(&self, id: u64, by: &By) -> Result<Entry> {
        self.change_entry(id, "first", by, |e| {
            people_only(by, "puts something at the front")?;
            e.first = true;
            Ok(())
        })
    }

    /// Stops the line for `onto` (with a reason), or lets it go on. What is
    /// being tested when it stops does not land. A person's decision.
    pub fn queue_pause(&self, onto: &str, why: Option<&str>, by: &By) -> Result<()> {
        people_only(by, "stops or restarts the queue")?;
        check_branch_name(onto)?;
        let why = why.map(|w| clean(w, MAX_NOTE));
        if why.as_ref().is_some_and(|w| w.trim().is_empty()) {
            return Err(RepoError::Usage("say why, for everyone who waits".into()));
        }
        let store = self.queue_store()?;
        let s = store.as_ref().unwrap_or(self);
        s.change_queue(by, onto, |t, events| {
            let mut e = plain_event(if why.is_some() { "paused" } else { "resumed" });
            e.pause = why.map(|why| Pause {
                why,
                by: by.clone(),
                since: now(),
            });
            if e.pause.is_some() || t.pause(onto).is_some() {
                events.push(e);
            }
            Ok(())
        })
    }

    /// One entry, waiting or done.
    pub fn queue_entry(&self, id: u64) -> Result<Entry> {
        let store = self.queue_store()?;
        let s = store.as_ref().unwrap_or(self);
        let table = s.read_queue()?;
        // The table forgets old ones; the record does not. (All of that is
        // read then: too much for a host to do for anyone who asks.)
        if table.entry(id).is_none() && id < table.next && !s.served {
            let last = |e: QueueEvent| e.entry.filter(|e| e.id == id);
            if let Some(e) = s.queue_events()?.into_iter().rev().find_map(last) {
                let gov = s.queue_rules(&e.onto);
                return Ok(s.with_signer(gov.as_ref(), e));
            }
        }
        let e = table.find(id)?;
        let gov = s.queue_rules(&e.onto);
        Ok(s.with_signer(gov.as_ref(), e))
    }

    /// The rules of `onto` as they are, for telling who may queue. `None`: there
    /// is no such branch, or they cannot be read.
    fn queue_rules(&self, onto: &str) -> Option<gov::Governance> {
        let tip = self.branches().ok()?.remove(onto)?;
        self.branch_rules(onto, Some(&tip), None).ok()
    }

    /// `e` for whoever looks: with who signed for it.
    fn with_signer(&self, gov: Option<&gov::Governance>, mut e: Entry) -> Entry {
        let who = gov.and_then(|g| g.queuer(e.vouch.as_ref(), &e.queueing(&self.id)));
        e.signed_by = who.map(String::from);
        e
    }

    /// Every change to the queue, oldest first, with the chain checked.
    pub fn queue_events(&self) -> Result<Vec<QueueEvent>> {
        let store = self.queue_store()?;
        let s = store.as_ref().unwrap_or(self);
        let log = s.queue_path("log.jsonl");
        let events = chain::parse::<QueueEvent>(&chain::read_raw(&log)?, &log)?;
        // A log cut short still chains: the table says where it ended.
        s.read_queue()?;
        events.into_iter().map(|(e, _)| e.cleaned()).collect()
    }

    /// Of [`Repo::queue_events`] about `most` bytes from number `from` on,
    /// and whether there are later ones.
    pub fn queue_events_from(&self, from: usize, most: usize) -> Result<(Vec<QueueEvent>, bool)> {
        Ok(page(self.queue_events()?.into_iter().skip(from), most))
    }

    /// [`Repo::queue_status`] in about `most` bytes: of what waits the next
    /// ones, of what is done the latest.
    pub fn queue_status_within(&self, onto: &str, most: usize) -> Result<QueueStatus> {
        let (store, gov, mut s) = self.queue_unsigned(onto)?;
        let all = s.waiting.len() + s.recent.len();
        // What is done says little when much waits, and the other way round.
        let (waiting, recent) = (
            std::mem::take(&mut s.waiting),
            std::mem::take(&mut s.recent),
        );
        // (Checked for what is shown only.)
        let store = store.as_ref().unwrap_or(self);
        let who = |e| store.with_signer(gov.as_ref(), e);
        s.waiting = page(waiting.into_iter().map(who), most * 3 / 4).0;
        s.recent = page(recent.into_iter().map(who), most / 4).0;
        s.more = all - s.waiting.len() - s.recent.len();
        Ok(s)
    }

    /// The queue for `onto`: what waits, what is being tested, what landed.
    pub fn queue_status(&self, onto: &str) -> Result<QueueStatus> {
        let (store, gov, mut s) = self.queue_unsigned(onto)?;
        let store = store.as_ref().unwrap_or(self);
        for l in [&mut s.waiting, &mut s.recent] {
            let all = std::mem::take(l).into_iter();
            *l = all.map(|e| store.with_signer(gov.as_ref(), e)).collect();
        }
        Ok(s)
    }

    /// [`Repo::queue_status`] without who signed, with the repository that
    /// holds the queue (`None`: this one) and its rules.
    #[allow(clippy::type_complexity)]
    fn queue_unsigned(
        &self,
        onto: &str,
    ) -> Result<(Option<Repo>, Option<gov::Governance>, QueueStatus)> {
        check_branch_name(onto)?;
        let store = self.queue_store()?;
        let s = store.as_ref().unwrap_or(self);
        let t = s.read_queue()?;
        let tip = s.branches()?.get(onto).cloned();
        let running = s.lander_at_work()?;
        let live: Option<Live> = read_capped(&s.queue_path("live.json"), MAX_META)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok());
        let live = live.filter(|l| l.onto == onto).unwrap_or_default();
        let stopped = live.stopped.filter(|_| !running);
        let mut trying = live.trying;
        trying.retain(|_| running);
        for x in &mut trying {
            x.check = clean(&x.check, MAX_NOTE);
        }
        let broken = t.broken(onto).filter(|b| Some(&b.commit) == tip.as_ref());
        // The queue tested exactly the files it moved the branch to.
        let tested = t
            .done
            .iter()
            .any(|d| d.tested && d.landed_as.is_some() && d.landed_as == tip);
        let gov = s.queue_rules(onto);
        let status = QueueStatus {
            schema: QUEUE_SCHEMA.into(),
            onto: onto.into(),
            health: match (broken, tested) {
                (Some(_), _) => "broken",
                (None, true) => "works",
                _ => "not-tested",
            }
            .into(),
            tip,
            // (What only a vault can tell is told when something is added.)
            cannot: match s.queue_can_land(onto, None) {
                Err(RepoError::Usage(why)) => Some(why),
                _ => None,
            },
            broken: broken.cloned(),
            paused: t.pause(onto).cloned(),
            queuers_named: gov.as_ref().is_some_and(|g| g.limits_queuers()),
            running,
            whole_computer: running && live.whole_computer,
            writes_only: running && live.writes_only,
            stopped: stopped.map(|w| clean(&w, MAX_NOTE)),
            trying,
            waiting: t.line(onto),
            recent: t.done.iter().filter(|e| e.onto == onto).cloned().collect(),
            more: 0,
        };
        Ok((store, gov, status))
    }

    fn lander_at_work(&self) -> Result<bool> {
        let p = self.queue_path("lander.lock");
        Ok(p.exists() && crate::lockfile::lock(&p, std::time::Duration::ZERO)?.is_none())
    }
}

/// [`Why::kind`] of a change whose check was killed.
pub(super) const KILLED_KIND: &str = "check-killed";

/// [`Why::kind`] of one that nobody put in line who may.
pub(super) const NOT_ALLOWED: &str = "not-allowed";

/// Keeps one agent from filling the line.
fn agent_may_add(t: &Table, e: &Entry) -> Result<()> {
    let its = |o: &&Entry| o.by.agent == e.by.agent;
    if t.waiting.values().filter(its).count() >= AGENT_WAITING {
        return Err(RepoError::Governance(format!(
            "{AGENT_WAITING} of this agent's branches are in line already; wait until some have landed"
        )));
    }
    agent_may_retry(t, e)
}

/// An agent whose branch keeps failing stops using the machine: after
/// [`AGENT_FAILURES`] a person decides. The commit last sent back is not
/// tried again for it at all.
fn agent_may_retry(t: &Table, e: &Entry) -> Result<()> {
    let Some(f) = t.failures.get(&failures_of(e)) else {
        return Ok(());
    };
    if let Some((id, commit)) = &f.sent_back
        && *commit == e.commit
    {
        let why = t.entry(*id).and_then(|d| d.why.as_ref());
        // That may have been the computer: it can be tried again as it is.
        if why.is_some_and(|w| w.kind == KILLED_KIND) {
            return Ok(());
        }
        return Err(RepoError::Governance(format!(
            "exactly this commit was sent back as #{id}. {} Commit a fix first",
            why.map_or("", |w| w.summary.as_str())
        )));
    }
    if f.count >= AGENT_FAILURES {
        return Err(RepoError::Governance(format!(
            "{} failed {} times since it last landed; a person puts it in line again",
            e.branch, f.count
        )));
    }
    Ok(())
}

fn people_only(by: &By, what: &str) -> Result<()> {
    match by.agent {
        Some(_) => Err(RepoError::Governance(format!("only a person {what}"))),
        None => Ok(()),
    }
}

pub(super) fn plain_event(action: &str) -> QueueEvent {
    QueueEvent {
        time: 0,
        action: action.into(),
        by: By::default(),
        onto: String::new(),
        entry: None,
        pause: None,
        broken: None,
        prev: String::new(),
    }
}

/// An event that leaves an entry as `e` is.
pub(super) fn event(action: &str, e: &Entry) -> QueueEvent {
    QueueEvent {
        entry: Some(e.clone()),
        ..plain_event(action)
    }
}
