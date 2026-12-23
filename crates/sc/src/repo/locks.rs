//! File locks (BUILD.md section 8): art, audio and level files cannot be
//! merged line by line, so whoever edits one locks it first, and nobody
//! else can commit or push a change to it until it is unlocked. Locks live
//! in the shared repository (the end of the chain of remotes, or this
//! repository when none is set), so every clone sees the same locks, and
//! they survive restarts. Every lock, unlock and break is appended to a
//! hash-chained log, which is the record; the table is a copy of it that
//! names the log line it was built from. Design and limits: `docs/locks.md`.

use super::*;
use std::collections::HashMap;
use std::io::Seek;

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
fn same_holder(a: &By, b: &By) -> bool {
    a.person == b.person && a.agent == b.agent
}

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !crate::text::is_format_char(*c))
        .take(max)
        .collect()
}

impl LockEvent {
    /// Fit to be shown to someone who did not write it.
    pub(crate) fn cleaned(mut self) -> LockEvent {
        self.path = clean(&self.path, MAX_OBJECT_NAME);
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
/// so they are cleaned like notes (RL-13).
fn clean_by(b: &By) -> By {
    let f = |o: &Option<String>| o.as_ref().map(|s| clean(s, MAX_NAME));
    By {
        person: f(&b.person),
        agent: f(&b.agent),
        model: f(&b.model),
    }
}

fn not_a_directory(p: &str) -> RepoError {
    RepoError::Usage(format!("{p} is a directory: lock the files in it"))
}

/// The first of `all`, one at least, that take `most` bytes together, and
/// whether something is left.
fn page<T: Serialize>(all: impl Iterator<Item = T>, most: usize) -> (Vec<T>, bool) {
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

fn line_hash(line: &[u8]) -> String {
    crypto::hex(blake3::hash(line).as_bytes())
}

/// The complete lines of a log (a torn last line, left by a crash before
/// its table was written, is not part of the record: RL-11), with the
/// chain checked.
fn parse_log(raw: &[u8]) -> Result<Vec<(LockEvent, String)>> {
    let whole = match raw.iter().rposition(|&b| b == b'\n') {
        Some(i) => &raw[..=i],
        None => &[][..],
    };
    let mut prev = String::new();
    let mut out = Vec::new();
    for (n, line) in whole
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .enumerate()
    {
        let e: LockEvent = serde_json::from_slice(line)
            .map_err(|e| RepoError::Corrupt(format!("{LOCKS_LOG} line {}: {e}", n + 1)))?;
        if e.prev != prev {
            return Err(RepoError::Corrupt(format!(
                "{LOCKS_LOG} line {}: the chain is broken (a line was edited or removed)",
                n + 1
            )));
        }
        prev = line_hash(line);
        out.push((e, prev.clone()));
    }
    Ok(out)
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
    fn lock_store(&self) -> Result<Option<Repo>> {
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

    fn read_log_raw(&self) -> Result<Vec<u8>> {
        match read_capped(&self.dir.join(LOCKS_LOG), MAX_OBJECT) {
            Ok(r) => Ok(r),
            Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e),
        }
    }

    /// The hash of the log's last complete line and the length of the
    /// complete lines, read from its end only (RL-16).
    fn log_tail(&self) -> Result<(String, u64)> {
        let p = self.dir.join(LOCKS_LOG);
        let mut f = match fs::File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((String::new(), 0)),
            Err(e) => return Err(e.into()),
        };
        if fs::symlink_metadata(&p)?.file_type().is_symlink() {
            return Err(RepoError::Corrupt(format!(
                "{LOCKS_LOG} is a link; it must be a plain file"
            )));
        }
        let len = f.metadata()?.len();
        // A line holds at most a path, a note and names: well under this.
        let take = len.min(1 << 20);
        f.seek(io::SeekFrom::Start(len - take))?;
        let mut buf = Vec::with_capacity(take as usize);
        f.read_to_end(&mut buf)?;
        let Some(end) = buf.iter().rposition(|&b| b == b'\n') else {
            if take < len {
                return Err(RepoError::Corrupt(format!(
                    "{LOCKS_LOG}: its last 1 MiB holds no complete line"
                )));
            }
            return Ok((String::new(), 0));
        };
        let complete = len - take + end as u64 + 1;
        let body = &buf[..end];
        let start = body.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        if start == 0 && take < len {
            // The last line is longer than the window: read it all.
            let h = parse_log(&self.read_log_raw()?)?
                .last()
                .map(|(_, h)| h.clone())
                .unwrap_or_default();
            return Ok((h, complete));
        }
        Ok((line_hash(&body[start..]), complete))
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
        let (last, _) = self.log_tail()?;
        let t = match table {
            Some(t) if t.last == last => t,
            table => {
                let events = parse_log(&self.read_log_raw()?)?;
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

    /// Appends events to the log, chained to its last complete line, and
    /// flushes. A torn last line (a crash mid-write) is cut off first.
    /// Returns the hash of the new last line.
    fn log_lock_events(&self, events: &mut [LockEvent]) -> Result<String> {
        let p = self.dir.join(LOCKS_LOG);
        let (mut prev, keep) = self.log_tail()?;
        let mut out = Vec::new();
        for e in events.iter_mut() {
            e.prev = prev.clone();
            let line = serde_json::to_vec(&e).map_err(|e| RepoError::Corrupt(e.to_string()))?;
            prev = line_hash(&line);
            out.extend_from_slice(&line);
            out.push(b'\n');
        }
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&p)?;
        if keep < f.metadata()?.len() {
            f.set_len(keep)?;
        }
        f.seek(io::SeekFrom::End(0))?;
        f.write_all(&out)?;
        f.sync_all()?;
        Ok(prev)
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
            t.last = s.log_lock_events(&mut events)?;
            let raw =
                serde_json::to_vec_pretty(&t).map_err(|e| RepoError::Corrupt(e.to_string()))?;
            vault::write_atomic(&s.dir.join(LOCKS_FILE), &raw)?;
        }
        Ok(r)
    }

    /// Refuses paths this working copy may not name in the shared repository:
    /// a lock does that in plaintext, so only public files, and no private
    /// directory, can have one. Asked before anything leaves this copy.
    pub fn check_public(&self, paths: &[String]) -> Result<()> {
        let pol = Policy::load(&self.root)?;
        for p in paths {
            check_stored_path(p)
                .map_err(|_| RepoError::Usage(format!("{p:?} is not a path in this repository")))?;
            for q in [p.clone(), format!("{p}/_")] {
                match pol.classify(&q) {
                    Class::Public => {}
                    c => {
                        return Err(RepoError::Usage(format!(
                            "{p} is {}: a lock names its file in the shared repository, so only public files can be locked for now (docs/locks.md)",
                            if c == Class::Never {
                                "never stored"
                            } else {
                                "private"
                            }
                        )));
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
        let may = |p: &String| {
            known.contains(&fold_name(p)) || self.check_public(std::slice::from_ref(p)).is_ok()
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
        for p in paths {
            check_stored_path(p)
                .map_err(|_| RepoError::Usage(format!("{p:?} is not a path in this repository")))?;
            let dir_prefix = format!("{}/", fold_name(p));
            let is_dir = head
                .as_ref()
                .is_some_and(|s| s.keys().any(|k| fold_name(k).starts_with(&dir_prefix)));
            if is_dir {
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
    /// asks from elsewhere. What is private is known only there: whoever asks
    /// has checked it ([`Repo::check_public`]).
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
        let events = parse_log(&s.read_log_raw()?)?;
        // A log cut short at its end still chains: the table says where it
        // ended (RL-12).
        s.read_lock_table()?;
        Ok(events.into_iter().map(|(e, _)| e.cleaned()).collect())
    }

    /// The repository that keeps the locks, if it is a directory. One on a
    /// host is asked over the network ([`crate::remote::Remote::lock`]): a
    /// lock kept only here would stop nobody.
    fn locks_in_reach(&self) -> Result<Option<Repo>> {
        let store = self.lock_store()?;
        let s = store.as_ref().unwrap_or(self);
        match s.host_remote() {
            Some(url) => Err(RepoError::Usage(format!(
                "the locks are on {url}: run this in {}, which is connected to it",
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
        Ok(self.log_tail()?.0)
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
        fs::create_dir_all(self.dir.join("local"))?;
        Ok(vault::write_atomic(&self.host_locks_path(), &raw)?)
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
        // A commit's versions (spelling and contents) of the locked files,
        // by folded name.
        let versions = |id: &str| -> Result<HashMap<String, String>> {
            let c = self.read_commit(id)?;
            Ok(self
                .public_snapshot(id, &c)?
                .iter()
                .filter_map(|(p, e)| {
                    let f = fold_name(p);
                    // The spelling counts too: a case-only rename of a
                    // locked file is a change to it.
                    locks
                        .contains_key(&f)
                        .then(|| (f, format!("{p}\0{}", e.key)))
                })
                .collect())
        };
        let mut known = HashSet::new();
        match old {
            Some(o) => known = self.ancestors(o)?,
            None => {
                for b in refs.branches.values() {
                    known.extend(self.ancestors(b)?);
                }
            }
        }
        let mut seen = HashSet::new();
        let mut q = VecDeque::from([tip.to_string()]);
        while let Some(id) = q.pop_front() {
            if known.contains(&id) || !seen.insert(id.clone()) {
                continue;
            }
            let c = self.read_commit(&id)?;
            let mine = versions(&id)?;
            let parents = c
                .parents
                .iter()
                .map(|p| versions(p))
                .collect::<Result<Vec<_>>>()?;
            let mut base: Option<HashMap<String, String>> = None;
            for (f, l) in &locks {
                if same_holder(&l.by, &c.by) {
                    continue;
                }
                let now = mine.get(f);
                let changed = match parents.as_slice() {
                    [] => now.is_some(),
                    [p] => p.get(f) != now,
                    [a, b] if a.get(f) == b.get(f) => a.get(f) != now,
                    [a, b] => {
                        if base.is_none() {
                            let mb = self.merge_base(&c.parents[0], &c.parents[1])?;
                            base = Some(match mb {
                                Some(m) => versions(&m)?,
                                None => HashMap::new(),
                            });
                        }
                        let bv = base.as_ref().and_then(|m| m.get(f));
                        let clean = if a.get(f) == bv {
                            Some(b.get(f))
                        } else if b.get(f) == bv {
                            Some(a.get(f))
                        } else {
                            None
                        };
                        // Both sides changed it: any result is a change.
                        clean != Some(now)
                    }
                    many => many.iter().any(|p| p.get(f) != now),
                };
                if changed {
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
}
