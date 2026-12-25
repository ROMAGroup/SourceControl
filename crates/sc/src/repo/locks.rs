//! File locks (BUILD.md section 8): art, audio and level files cannot be
//! merged line by line, so whoever edits one locks it first, and nobody
//! else can commit or push a change to it until it is unlocked. Locks live
//! in the shared repository (the end of the chain of remotes, or this
//! repository when none is set), so every clone sees the same locks, and
//! they survive restarts. Every lock, unlock and break is appended to a
//! hash-chained log, which is the record; the table is a copy of it that
//! names the log line it was built from. Design and limits: `docs/locks.md`.

use super::chain::{self, Chained};
use super::*;
use std::collections::HashMap;

/// File holding the current locks, in the shared repository's `.sc/`.
const LOCKS_FILE: &str = "locks.json";
/// Append-only record of every lock, unlock and break.
const LOCKS_LOG: &str = "locks.jsonl";
/// In a working copy whose shared repository is on a host: its locks, as this
/// copy heard of them last (`.sc/local/`).
const HOST_LOCKS: &str = "host-locks.json";
/// Most paths one command may lock.
const MAX_PATHS: usize = 1_000;
/// Largest lock table written (well under the read cap, RL-9).
const MAX_TABLE: usize = 8 << 20;
/// Longest note on a lock.
const MAX_NOTE: usize = 500;
/// Longest name shown from a lock record.
const MAX_NAME: usize = 200;
/// Longest path shown from the log.
const MAX_OBJECT_NAME: usize = 4096;
/// Most remotes followed to find the shared repository.
const MAX_HOPS: usize = 8;

/// One held lock.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileLock {
    /// The locked path.
    pub path: String,
    /// Who holds it.
    pub by: By,
    /// Seconds since the Unix epoch.
    pub since: u64,
    /// Why, in the holder's words.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct LockTable {
    format: u32,
    /// BLAKE3 of the last log line this table includes ("" for none).
    #[serde(default)]
    last: String,
    locks: BTreeMap<String, FileLock>,
}

impl LockTable {
    /// What was read is shown to people and names files: neither may be more
    /// than it seems.
    fn cleaned(mut self, file: &str) -> Result<LockTable> {
        for (k, l) in self.locks.iter_mut() {
            if *k != l.path {
                return Err(RepoError::Corrupt(format!("{file}: key {k:?}")));
            }
            check_stored_path(k)?;
            l.by = clean_by(&l.by);
            l.note = clean_note(&l.note);
        }
        Ok(self)
    }
}

/// One line of the locks log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockEvent {
    /// Seconds since the Unix epoch.
    pub time: u64,
    /// `lock`, `unlock` or `break`.
    pub action: String,
    /// The path.
    pub path: String,
    /// Who did it.
    pub by: By,
    /// For a break: who held the lock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<By>,
    /// For a break: why.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// For a lock: the holder's note.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// BLAKE3 of the previous line, so the log is tamper-evident.
    #[serde(default)]
    pub prev: String,
}

/// The same person and the same agent (or both no agent). A person's lock
/// is not an agent's lock, even an agent working for that person: the
/// person may be editing the file by hand.
pub(super) fn same_holder(a: &By, b: &By) -> bool {
    a.person == b.person && a.agent == b.agent
}

pub(super) fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !crate::text::is_hidden(*c))
        .take(max)
        .collect()
}

/// A file's name to show: as it is if a repository can have it.
pub(super) fn clean_path(p: &str) -> String {
    match check_stored_path(p) {
        Ok(()) => p.into(),
        Err(_) => clean(p, MAX_OBJECT_NAME),
    }
}

impl LockEvent {
    /// Fit to be shown to someone who did not write it.
    pub(crate) fn cleaned(mut self) -> LockEvent {
        self.path = clean_path(&self.path);
        self.action = clean(&self.action, MAX_NAME);
        self.by = clean_by(&self.by);
        self.holder = self.holder.as_ref().map(clean_by);
        self.reason = clean_note(&self.reason);
        self.note = clean_note(&self.note);
        self
    }
}

fn clean_note(note: &str) -> String {
    clean(note, MAX_NOTE)
}

/// Names read back from the shared repository are shown to every reader,
/// so they are cleaned (RL-13), of just what `sc` leaves out of a name it is
/// told: they are compared, and whoever holds a lock must stay its holder.
pub(super) fn clean_by(b: &By) -> By {
    let shown = |c: &char| !c.is_control() && !crate::text::is_format_char(*c);
    let f = |s: &String| s.chars().filter(shown).take(MAX_NAME).collect();
    let f = |o: &Option<String>| o.as_ref().map(f);
    By {
        person: f(&b.person),
        agent: f(&b.agent),
        model: f(&b.model),
    }
}

fn private_lock(p: &str, how: &str) -> RepoError {
    RepoError::Usage(format!(
        "{p} is {how}: a lock names its file in the shared repository, so only public files can be locked for now (docs/locks.md)"
    ))
}

fn not_a_directory(p: &str) -> RepoError {
    RepoError::Usage(format!("{p} is a directory: lock the files in it"))
}

/// The first of `all`, one at least, that take `most` bytes together, and
/// whether something is left.
pub(super) fn page<T: Serialize>(all: impl Iterator<Item = T>, most: usize) -> (Vec<T>, bool) {
    let (mut out, mut bytes) = (Vec::new(), 0);
    for one in all {
        bytes += serde_json::to_vec(&one).map_or(0, |v| v.len() + 1);
        if bytes > most && !out.is_empty() {
            return (out, true);
        }
        out.push(one);
    }
    (out, false)
}

impl Chained for LockEvent {
    fn prev(&mut self) -> &mut String {
        &mut self.prev
    }
}

/// Builds the table from the log.
fn replay(events: &[(LockEvent, String)]) -> LockTable {
    let mut t = LockTable {
        format: 1,
        ..Default::default()
    };
    for (e, h) in events {
        if e.action == "lock" {
            t.locks.insert(
                e.path.clone(),
                FileLock {
                    path: e.path.clone(),
                    by: e.by.clone(),
                    since: e.time,
                    note: e.note.clone(),
                },
            );
        } else {
            t.locks.remove(&e.path);
        }
        t.last = h.clone();
    }
    t
}

impl Repo {
    /// The repository that holds the locks: the end of the chain of
    /// remotes (a clone of a clone shares its locks with the hub, RL-8),
    /// otherwise this one. Every hop must be the same repository.
    pub(super) fn lock_store(&self) -> Result<Option<Repo>> {
        let mut cur: Option<Repo> = None;
        let mut dirs = vec![self.dir.clone()];
        for _ in 0..MAX_HOPS {
            let next = match &cur {
                Some(r) => r.remote(),
                None => self.remote(),
            };
            let Some(next) = next else {
                return Ok(cur);
            };
            if next.to_string_lossy().starts_with(crate::remote::SCHEME) {
                // On a host: this copy, or the one it was cloned from, knows
                // what the host said last.
                return Ok(cur);
            }
            let store = Repo::open(&next)?;
            if store.id != self.id {
                return Err(RepoError::Usage(
                    "the remote is a different repository; locks live in this repository's remote"
                        .into(),
                ));
            }
            if dirs.contains(&store.dir) {
                return Err(RepoError::Usage(
                    "the remotes point back at each other; set the remote to the shared repository"
                        .into(),
                ));
            }
            dirs.push(store.dir.clone());
            cur = Some(store);
        }
        Err(RepoError::Usage(format!(
            "more than {MAX_HOPS} remotes in a chain; set the remote to the shared repository"
        )))
    }

    fn parsed_lock_log(&self) -> Result<Vec<(LockEvent, String)>> {
        let p = self.dir.join(LOCKS_LOG);
        chain::parse(&chain::read_raw(&p)?, &p)
    }

    /// The current locks. The table is trusted only when it names the
    /// log's last line; otherwise (a crash between the two writes, or a
    /// deleted table) it is rebuilt from the log, and a table that names
    /// no line of the log (the log was cut short, or the table edited) is
    /// corruption (RL-10, RL-12).
    fn read_lock_table(&self) -> Result<LockTable> {
        let p = self.dir.join(LOCKS_FILE);
        let table = match read_capped(&p, MAX_META) {
            Ok(raw) => Some(
                serde_json::from_slice::<LockTable>(&raw)
                    .map_err(|e| RepoError::Corrupt(format!("{LOCKS_FILE}: {e}")))?,
            ),
            Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let (last, _) = chain::tail::<LockEvent>(&self.dir.join(LOCKS_LOG))?;
        let t = match table {
            Some(t) if t.last == last => t,
            table => {
                let events = self.parsed_lock_log()?;
                if let Some(t) = &table
                    && !t.last.is_empty()
                    && !events.iter().any(|(_, h)| *h == t.last)
                {
                    return Err(RepoError::Corrupt(format!(
                        "{LOCKS_FILE} names a line {LOCKS_LOG} does not have (the log was cut short or the table edited)"
                    )));
                }
                replay(&events)
            }
        };
        t.cleaned(LOCKS_FILE)
    }

    /// Runs `f` on the lock table under the store's lock, then writes the
    /// table back (log first; the table names the log line it includes).
    fn with_locks<R>(
        &self,
        f: impl FnOnce(&mut LockTable, &mut Vec<LockEvent>) -> Result<R>,
    ) -> Result<R> {
        let store = self.locks_in_reach()?;
        let s = store.as_ref().unwrap_or(self);
        let _lock = s.lock()?;
        let mut t = s.read_lock_table()?;
        let mut events = Vec::new();
        let r = f(&mut t, &mut events)?;
        if !events.is_empty() {
            t.format = 1;
            let size = serde_json::to_vec_pretty(&t)
                .map_err(|e| RepoError::Corrupt(e.to_string()))?
                .len();
            if size > MAX_TABLE {
                return Err(RepoError::Usage(format!(
                    "too many locks: the table would be {size} bytes (limit {MAX_TABLE}); unlock some first"
                )));
            }
            t.last = chain::append(s, &s.dir.join(LOCKS_LOG), &mut events)?;
            let raw =
                serde_json::to_vec_pretty(&t).map_err(|e| RepoError::Corrupt(e.to_string()))?;
            s.put(LOCKS_FILE, &raw)?;
        }
        Ok(r)
    }

    /// Refuses paths this working copy may not name in the shared repository:
    /// a lock does that in plaintext, so only public files, and no private
    /// directory, can have one. Asked before anything leaves this copy.
    pub fn check_public(&self, paths: &[String]) -> Result<()> {
        self.check_public_but(paths, &self.private_names()?)
    }

    /// The files of the current commit that are private, as far as this side
    /// can see. The rules may have been opened since, by whoever may push.
    fn private_names(&self) -> Result<HashSet<String>> {
        let head = self.head_here_visible(None)?;
        let private = head.iter().filter(|(_, e)| e.class != Class::Public);
        Ok(private.map(|(p, _)| fold_name(p)).collect())
    }

    fn check_public_but(&self, paths: &[String], private: &HashSet<String>) -> Result<()> {
        let pol = Policy::load(&self.root)?;
        for p in paths {
            check_stored_path(p)
                .map_err(|_| RepoError::Usage(format!("{p:?} is not a path in this repository")))?;
            for q in [p.clone(), format!("{p}/_")] {
                match pol.classify(&q) {
                    Class::Public if private.contains(&fold_name(p)) => {
                        return Err(private_lock(p, "private in the current commit"));
                    }
                    Class::Public => {}
                    c => {
                        return Err(private_lock(
                            p,
                            if c == Class::Never {
                                "never stored"
                            } else {
                                "private"
                            },
                        ));
                    }
                }
            }
            if self.root.join(p).is_dir() {
                return Err(not_a_directory(p));
            }
        }
        Ok(())
    }

    /// Those of `paths` whose names the shared repository may hear, or has as a
    /// lock already.
    pub fn may_name(&self, paths: &[String]) -> Result<Vec<String>> {
        let known: HashSet<String> = (self.file_locks()?.iter())
            .map(|l| fold_name(&l.path))
            .collect();
        let private = self.private_names()?;
        let may = |p: &String| {
            known.contains(&fold_name(p))
                || self
                    .check_public_but(std::slice::from_ref(p), &private)
                    .is_ok()
        };
        Ok(paths.iter().filter(|p| may(p)).cloned().collect())
    }

    /// Checks paths before locking: stored-path rules, never a directory, no
    /// rules files for an agent (RL-20).
    fn lockable(&self, paths: &[String], by: &By) -> Result<()> {
        if paths.is_empty() || paths.len() > MAX_PATHS {
            return Err(RepoError::Usage(format!(
                "give between 1 and {MAX_PATHS} paths"
            )));
        }
        let head = match self.head()? {
            Some(h) => Some(self.public_snapshot(&h, &self.read_commit(&h)?)?),
            None => None,
        };
        // Its own rules, where a client did not ask its own.
        let rules = match head.as_ref().map(|s| s.get(policy::POLICY_FILE)) {
            None => None,
            Some(None) => Some(Policy::parse("")?),
            Some(Some(e)) => {
                let raw = self.get_object("blob", &e.key)?;
                Policy::parse(&String::from_utf8_lossy(&raw)).ok()
            }
        };
        // Every directory once, not every file for every path.
        let mut dirs: HashSet<&str> = HashSet::new();
        for k in head.iter().flat_map(|s| s.keys()) {
            let mut inside = k.as_str();
            while let Some((dir, _)) = inside.rsplit_once('/') {
                if !dirs.insert(dir) {
                    break;
                }
                inside = dir;
            }
        }
        let dirs: HashSet<String> = dirs.into_iter().map(fold_name).collect();
        for p in paths {
            check_stored_path(p)
                .map_err(|_| RepoError::Usage(format!("{p:?} is not a path in this repository")))?;
            let closed = |r: &Policy| {
                [p.clone(), format!("{p}/_")]
                    .iter()
                    .any(|q| r.classify(q) != Class::Public)
            };
            if rules.as_ref().is_some_and(closed)
                && !head.as_ref().is_some_and(|s| s.contains_key(p))
            {
                return Err(private_lock(p, "not public by the rules on the main line"));
            }
            if dirs.contains(&fold_name(p)) {
                return Err(not_a_directory(p));
            }
            let base = p.rsplit('/').next().unwrap_or(p);
            if by.agent.is_some() && base.starts_with(".sc-") {
                return Err(RepoError::Usage(format!(
                    "an agent cannot lock {p}: the rules files are changed by people"
                )));
            }
        }
        Ok(())
    }

    /// Locks `paths` for `by`. All or nothing: refuses (exit 1) when any is
    /// locked by someone else, in any spelling that is the same file on
    /// Windows or macOS (RL-3, RL-4, RL-5). Locking a file you already
    /// hold is fine.
    pub fn lock_files(&self, paths: &[String], note: &str, by: &By) -> Result<Vec<FileLock>> {
        self.check_public(paths)?;
        self.take_locks(paths, note, by)
    }

    /// [`Repo::lock_files`] in the shared repository itself, for someone who
    /// asks from elsewhere. Which files are private is known only there:
    /// whoever asks has checked it ([`Repo::check_public`]). Here the rules
    /// can be asked, and are.
    pub fn take_locks(&self, paths: &[String], note: &str, by: &By) -> Result<Vec<FileLock>> {
        self.lockable(paths, by)?;
        let note = clean_note(note);
        self.with_locks(|t, events| {
            let folded: HashMap<String, FileLock> = t
                .locks
                .values()
                .map(|l| (fold_name(&l.path), l.clone()))
                .collect();
            let mut taken = Vec::new();
            for p in paths {
                if let Some(l) = folded.get(&fold_name(p))
                    && !same_holder(&l.by, by)
                {
                    taken.push(format!(
                        "{p} (by {} since {})",
                        l.by.display(),
                        utc_time(l.since)
                    ));
                }
            }
            if !taken.is_empty() {
                return Err(RepoError::FileLocked(format!(
                    "already locked by someone else: {}. Ask them to `sc unlock`; a person can break a stale lock with `sc unlock --break --reason ...`",
                    taken.join(", ")
                )));
            }
            let now = now();
            let mut out = Vec::new();
            let mut added = HashSet::new();
            for p in paths {
                let f = fold_name(p);
                if let Some(l) = folded.get(&f) {
                    out.push(l.clone());
                    continue;
                }
                if !added.insert(f) {
                    continue;
                }
                let l = FileLock {
                    path: p.clone(),
                    by: by.clone(),
                    since: now,
                    note: note.clone(),
                };
                t.locks.insert(p.clone(), l.clone());
                events.push(LockEvent {
                    time: now,
                    action: "lock".into(),
                    path: p.clone(),
                    by: by.clone(),
                    holder: None,
                    reason: String::new(),
                    note: note.clone(),
                    prev: String::new(),
                });
                out.push(l);
            }
            Ok(out)
        })
    }

    /// Unlocks `paths` (in any spelling of the same file). Your own locks
    /// go without a reason. Someone else's lock is only broken with
    /// `break_reason`, by a person (an agent cannot break another's lock),
    /// and the break is logged with who held it. A path that is not
    /// locked is not an error.
    pub fn unlock_files(
        &self,
        paths: &[String],
        by: &By,
        break_reason: Option<&str>,
    ) -> Result<Vec<String>> {
        if paths.is_empty() || paths.len() > MAX_PATHS {
            return Err(RepoError::Usage(format!(
                "give between 1 and {MAX_PATHS} paths"
            )));
        }
        let reason = break_reason
            .map(clean_note)
            .filter(|r| !r.trim().is_empty());
        if break_reason.is_some() && reason.is_none() {
            return Err(RepoError::Usage("--break needs a reason".into()));
        }
        self.with_locks(|t, events| {
            let wanted: HashSet<String> = paths.iter().map(|p| fold_name(p)).collect();
            let hits: Vec<FileLock> = t
                .locks
                .values()
                .filter(|l| wanted.contains(&fold_name(&l.path)))
                .cloned()
                .collect();
            let others: Vec<String> = hits
                .iter()
                .filter(|l| !same_holder(&l.by, by))
                .map(|l| format!("{} (by {})", l.path, l.by.display()))
                .collect();
            if !others.is_empty() {
                if reason.is_none() {
                    return Err(RepoError::FileLocked(format!(
                        "locked by someone else: {}. A person can break a stale lock with `sc unlock --break --reason ...`",
                        others.join(", ")
                    )));
                }
                if by.agent.is_some() {
                    return Err(RepoError::FileLocked(format!(
                        "an agent cannot break someone else's lock ({}); a person does",
                        others.join(", ")
                    )));
                }
            }
            let now = now();
            let mut out = Vec::new();
            for l in hits {
                t.locks.remove(&l.path);
                let own = same_holder(&l.by, by);
                events.push(LockEvent {
                    time: now,
                    action: if own { "unlock" } else { "break" }.into(),
                    path: l.path.clone(),
                    by: by.clone(),
                    holder: (!own).then(|| l.by.clone()),
                    reason: if own {
                        String::new()
                    } else {
                        reason.clone().unwrap_or_default()
                    },
                    note: String::new(),
                    prev: String::new(),
                });
                out.push(l.path);
            }
            Ok(out)
        })
    }

    /// Every held lock, by path. If they are on a host, as this copy heard of
    /// them last.
    pub fn file_locks(&self) -> Result<Vec<FileLock>> {
        Ok(self.shared_lock_table()?.locks.into_values().collect())
    }

    /// The locks log, oldest first, with its chain checked and names and
    /// notes cleaned for display.
    pub fn lock_events(&self) -> Result<Vec<LockEvent>> {
        let store = self.locks_in_reach()?;
        let s = store.as_ref().unwrap_or(self);
        let events = s.parsed_lock_log()?;
        // A log cut short at its end still chains: the table says where it
        // ended (RL-12).
        s.read_lock_table()?;
        Ok(events.into_iter().map(|(e, _)| e.cleaned()).collect())
    }

    /// The repository that keeps the locks, if it is a directory. One on a
    /// host is asked over the network ([`crate::remote::Remote::lock`]): a
    /// lock kept only here would stop nobody.
    fn locks_in_reach(&self) -> Result<Option<Repo>> {
        self.store_in_reach("locks")
    }

    /// The shared repository, if it is a directory, for its `what`.
    pub(super) fn store_in_reach(&self, what: &str) -> Result<Option<Repo>> {
        let store = self.lock_store()?;
        let s = store.as_ref().unwrap_or(self);
        match s.host_remote() {
            Some(url) => Err(RepoError::Usage(format!(
                "the {what} is on {url}: run this in {}, which is connected to it",
                s.root.display()
            ))),
            None => Ok(store),
        }
    }

    /// The locks that bind a commit or a push here: the shared table.
    fn shared_lock_table(&self) -> Result<LockTable> {
        let store = self.lock_store()?;
        let s = store.as_ref().unwrap_or(self);
        if s.host_remote().is_some() {
            return s.host_locks();
        }
        s.read_lock_table()
    }

    fn host_locks_path(&self) -> PathBuf {
        self.dir.join("local").join(HOST_LOCKS)
    }

    /// The host's locks as it told this copy last; none before it did. The
    /// host judges every push by its own.
    fn host_locks(&self) -> Result<LockTable> {
        match read_capped(&self.host_locks_path(), MAX_META) {
            Ok(raw) => serde_json::from_slice::<LockTable>(&raw)
                .map_err(|_| ())
                .and_then(|t| t.cleaned(HOST_LOCKS).map_err(|_| ()))
                .map_err(|()| {
                    RepoError::Corrupt(format!(
                        "{HOST_LOCKS} does not read: `sc locks` asks the host again"
                    ))
                }),
            Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                Ok(LockTable::default())
            }
            Err(e) => Err(e),
        }
    }

    /// Names the locks as they are now: the hash of the log's last line, ""
    /// for no log. For whoever knows them already.
    pub fn locks_tip(&self) -> Result<String> {
        Ok(chain::tail::<LockEvent>(&self.dir.join(LOCKS_LOG))?.0)
    }

    /// The same for the locks this copy has from its host.
    pub fn known_locks_tip(&self) -> Option<String> {
        self.host_locks().ok().map(|t| t.last)
    }

    /// Keeps what the host said about its locks.
    pub fn know_locks(&self, tip: &str, locks: Vec<FileLock>) -> Result<()> {
        let t = LockTable {
            format: 1,
            last: tip.into(),
            locks: locks.into_iter().map(|l| (l.path.clone(), l)).collect(),
        }
        .cleaned("the host's list of locks")?;
        let raw = serde_json::to_vec(&t).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        self.put(self.host_locks_path(), &raw)
    }

    /// The locks after the path `after`, of about `most` bytes at most; the
    /// name of this state of them; and whether there are more.
    pub fn locks_after(&self, after: &str, most: usize) -> Result<(String, Vec<FileLock>, bool)> {
        let t = self.read_lock_table()?;
        let all = t.locks.into_values().filter(|l| l.path.as_str() > after);
        let (page, more) = page(all, most);
        Ok((t.last, page, more))
    }

    /// The same for the log, from line `from` on, oldest first.
    pub fn lock_events_from(&self, from: usize, most: usize) -> Result<(Vec<LockEvent>, bool)> {
        Ok(page(self.lock_events()?.into_iter().skip(from), most))
    }

    /// Changed paths that someone other than `by` has locked, in any
    /// spelling of the same file: what a commit by `by` may not change.
    pub(super) fn locked_by_others(&self, paths: &[&str], by: &By) -> Result<Vec<String>> {
        if paths.is_empty() {
            return Ok(vec![]);
        }
        let t = self.shared_lock_table()?;
        if t.locks.is_empty() {
            return Ok(vec![]);
        }
        let folded: HashMap<String, &FileLock> =
            t.locks.values().map(|l| (fold_name(&l.path), l)).collect();
        Ok(paths
            .iter()
            .filter_map(|p| folded.get(&fold_name(p)).map(|l| (*p, *l)))
            .filter(|(_, l)| !same_holder(&l.by, by))
            .map(|(p, l)| {
                format!(
                    "{p} (locked by {} since {})",
                    l.by.display(),
                    utc_time(l.since)
                )
            })
            .collect())
    }

    /// The receiving side's check, for a push, a landing or a Git import:
    /// refuses when a commit in `tip`'s new history (what `old` lacks, or
    /// for a new branch what no branch here has) changes a file that
    /// someone other than that commit's author has locked.
    ///
    /// A plain commit changes a file when its version differs from its
    /// parent's. A merge changes it when its version differs from what a
    /// clean three-way merge of its parents gives (the side that changed it
    /// since their merge base), so a crafted merge with an old parent
    /// cannot bring back an earlier version (RL-2). Costs nothing while no
    /// file is locked.
    pub(super) fn check_received_locks(
        &self,
        refs: &Refs,
        old: Option<&str>,
        tip: &str,
    ) -> Result<()> {
        let t = self.shared_lock_table()?;
        if t.locks.is_empty() {
            return Ok(());
        }
        let locks: HashMap<String, &FileLock> =
            t.locks.values().map(|l| (fold_name(&l.path), l)).collect();
        let tips: Vec<&str> = match old {
            Some(o) => vec![o],
            None => refs.branches.values().map(String::as_str).collect(),
        };
        let new: HashSet<String> = self.range_from(&tips, &[tip])?.into_iter().collect();
        let tree = |id: &str| Ok::<_, RepoError>(self.read_commit(id)?.tree);
        let mut seen = HashSet::new();
        let mut q = VecDeque::from([tip.to_string()]);
        while let Some(id) = q.pop_front() {
            if !new.contains(&id) || !seen.insert(id.clone()) {
                continue;
            }
            let c = self.read_commit(&id)?;
            let parents = c.parents.iter().map(|p| tree(p));
            let parents = parents.collect::<Result<Vec<String>>>()?;
            // Only what differs from a parent at all: a history has as many
            // trees as commits, and each may have as many files as locks.
            let mut touched = BTreeSet::new();
            for p in &parents {
                touched.extend(self.tree_changes(p, &c.tree)?);
            }
            if parents.is_empty() {
                touched.extend(self.read_tree(&c.tree)?.into_keys());
            }
            let touched: BTreeSet<String> = touched.iter().map(|p| fold_name(p)).collect();
            let mut base: Option<Option<String>> = None;
            for (f, l) in touched.iter().filter_map(|f| locks.get_key_value(f)) {
                if same_holder(&l.by, &c.by) {
                    continue;
                }
                // Spelling and contents: a case-only rename of a locked file
                // is a change to it.
                let now = self.version_at(&c.tree, f)?;
                let was = parents.iter().map(|p| self.version_at(p, f));
                let was = was.collect::<Result<Vec<Option<String>>>>()?;
                let changed = match was.as_slice() {
                    [] => now.is_some(),
                    [p] => *p != now,
                    [a, b] if a == b => *a != now,
                    [a, b] => {
                        if base.is_none() {
                            let mb = self.merge_base(&c.parents[0], &c.parents[1])?;
                            base = Some(mb.map(|m| tree(&m)).transpose()?);
                        }
                        let bv = match base.as_ref().and_then(|t| t.as_ref()) {
                            Some(t) => self.version_at(t, f)?,
                            None => None,
                        };
                        let clean = if *a == bv {
                            Some(b)
                        } else if *b == bv {
                            Some(a)
                        } else {
                            None
                        };
                        // Both sides changed it: any result is a change.
                        clean != Some(&now)
                    }
                    many => many.iter().any(|p| *p != now),
                };
                // To be exact before it refuses: a damaged `commit-graph`
                // takes old commits for new ones.
                if changed && !self.is_on_any(&tips, &id)? {
                    return Err(RepoError::FileLocked(format!(
                        "the remote refuses commit {} by {}: it changes {}, which {} has locked since {}. Wait for `sc unlock`, then make the change again on top of theirs",
                        &id[..12.min(id.len())],
                        c.by.display(),
                        l.path,
                        l.by.display(),
                        utc_time(l.since)
                    )));
                }
            }
            q.extend(c.parents.iter().cloned());
        }
        Ok(())
    }

    /// The spelling and contents of the file at `folded`, which is a path as
    /// [`fold_name`] writes it, in `tree`.
    pub(super) fn version_at(&self, tree: &str, folded: &str) -> Result<Option<String>> {
        let mut found: Option<(String, String)> = None;
        let mut look = vec![(tree.to_string(), String::new(), folded)];
        while let Some((id, at, rest)) = look.pop() {
            let t = self.read_tree_node(&id)?;
            for (name, blob) in t.files {
                if fold_name(&name) == rest {
                    let one = (format!("{at}{name}"), blob);
                    found = found.max(Some(one));
                }
            }
            for (name, sub) in t.dirs {
                let inside = rest.strip_prefix(&*fold_name(&name));
                if let Some(inside) = inside.and_then(|r| r.strip_prefix('/')) {
                    look.push((sub, format!("{at}{name}/"), inside));
                }
            }
        }
        Ok(found.map(|(p, blob)| format!("{p}\0{blob}")))
    }
}
