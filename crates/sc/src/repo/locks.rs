//! File locks (BUILD.md section 8): art, audio and level files cannot be
//! merged line by line, so whoever edits one locks it first, and nobody
//! else can commit a change to it until it is unlocked. Locks live in the
//! shared repository (the remote, or this repository when none is set), so
//! every clone sees the same locks, and they survive restarts. Every lock,
//! unlock and break is appended to a hash-chained log. Design and limits:
//! `docs/locks.md`.

use super::*;

/// File holding the current locks, in the shared repository's `.sc/`.
const LOCKS_FILE: &str = "locks.json";
/// Append-only record of every lock, unlock and break.
const LOCKS_LOG: &str = "locks.jsonl";
/// Most paths one command may lock.
const MAX_PATHS: usize = 10_000;
/// Longest note on a lock.
const MAX_NOTE: usize = 500;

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
    locks: BTreeMap<String, FileLock>,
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

fn clean_note(note: &str) -> String {
    note.chars()
        .filter(|c| !c.is_control() && !crate::text::is_format_char(*c))
        .take(MAX_NOTE)
        .collect()
}

impl Repo {
    /// The repository that holds the locks: the remote when one is set,
    /// otherwise this one.
    fn lock_store(&self) -> Result<Option<Repo>> {
        match self.remote() {
            Some(r) => {
                let store = Repo::open(&r)?;
                if store.id != self.id {
                    return Err(RepoError::Usage(
                        "the remote is a different repository; locks live in this repository's remote"
                            .into(),
                    ));
                }
                Ok(Some(store))
            }
            None => Ok(None),
        }
    }

    fn read_lock_table(&self) -> Result<LockTable> {
        let p = self.dir.join(LOCKS_FILE);
        match read_capped(&p, MAX_META) {
            Ok(raw) => {
                let t: LockTable = serde_json::from_slice(&raw)
                    .map_err(|e| RepoError::Corrupt(format!("{LOCKS_FILE}: {e}")))?;
                for (k, l) in &t.locks {
                    if *k != l.path {
                        return Err(RepoError::Corrupt(format!("{LOCKS_FILE}: key {k:?}")));
                    }
                    check_stored_path(k)?;
                }
                Ok(t)
            }
            Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                Ok(LockTable::default())
            }
            Err(e) => Err(e),
        }
    }

    /// Appends events to the log, chained to its last line, flushed.
    fn log_lock_events(&self, events: &mut [LockEvent]) -> Result<()> {
        let p = self.dir.join(LOCKS_LOG);
        let mut prev = match read_capped(&p, MAX_OBJECT) {
            Ok(raw) => match raw
                .strip_suffix(b"\n")
                .unwrap_or(&raw)
                .rsplit(|&b| b == b'\n')
                .next()
            {
                Some(last) if !last.is_empty() => crypto::hex(blake3::hash(last).as_bytes()),
                _ => String::new(),
            },
            Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        for e in events.iter_mut() {
            e.prev = prev.clone();
            let line = serde_json::to_vec(&e).map_err(|e| RepoError::Corrupt(e.to_string()))?;
            prev = crypto::hex(blake3::hash(&line).as_bytes());
            out.extend_from_slice(&line);
            out.push(b'\n');
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&p)?;
        f.write_all(&out)?;
        f.sync_all()?;
        Ok(())
    }

    /// Runs `f` on the lock table under the store's lock, then writes the
    /// table back (log first, so a crash never hides a change).
    fn with_locks<R>(
        &self,
        f: impl FnOnce(&mut LockTable, &mut Vec<LockEvent>) -> Result<R>,
    ) -> Result<R> {
        let store = self.lock_store()?;
        let s = store.as_ref().unwrap_or(self);
        let _lock = s.lock()?;
        let mut t = s.read_lock_table()?;
        let mut events = Vec::new();
        let r = f(&mut t, &mut events)?;
        if !events.is_empty() {
            s.log_lock_events(&mut events)?;
            t.format = 1;
            let raw =
                serde_json::to_vec_pretty(&t).map_err(|e| RepoError::Corrupt(e.to_string()))?;
            vault::write_atomic(&s.dir.join(LOCKS_FILE), &raw)?;
        }
        Ok(r)
    }

    /// Checks paths before locking: stored-path rules, and public only.
    /// A lock names its path in the shared repository, in plaintext; a
    /// private file's name must never be there (docs/locks.md).
    fn lockable(&self, paths: &[String]) -> Result<()> {
        if paths.is_empty() || paths.len() > MAX_PATHS {
            return Err(RepoError::Usage(format!(
                "give between 1 and {MAX_PATHS} paths"
            )));
        }
        let pol = Policy::load(&self.root)?;
        for p in paths {
            check_stored_path(p)
                .map_err(|_| RepoError::Usage(format!("{p:?} is not a path in this repository")))?;
            match pol.classify(p) {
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
        Ok(())
    }

    /// Locks `paths` for `by`. All or nothing: refuses (exit 1) when any is
    /// locked by someone else. Locking a file you already hold is fine.
    pub fn lock_files(&self, paths: &[String], note: &str, by: &By) -> Result<Vec<FileLock>> {
        self.lockable(paths)?;
        let note = clean_note(note);
        self.with_locks(|t, events| {
            let mut taken = Vec::new();
            for p in paths {
                if let Some(l) = t.locks.get(p)
                    && !same_holder(&l.by, by)
                {
                    taken.push(format!("{p} (by {} since {})", l.by.display(), utc_time(l.since)));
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
            for p in paths {
                if let Some(l) = t.locks.get(p) {
                    out.push(l.clone());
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
                    prev: String::new(),
                });
                out.push(l);
            }
            Ok(out)
        })
    }

    /// Unlocks `paths`. Your own locks go without a reason. Someone else's
    /// lock is only broken with `break_reason`, by a person (an agent
    /// cannot break another's lock), and the break is logged with who held
    /// it. A path that is not locked is not an error.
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
            let mut others = Vec::new();
            for p in paths {
                if let Some(l) = t.locks.get(p)
                    && !same_holder(&l.by, by)
                {
                    others.push(format!("{p} (by {})", l.by.display()));
                }
            }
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
            for p in paths {
                let Some(l) = t.locks.remove(p) else { continue };
                let own = same_holder(&l.by, by);
                events.push(LockEvent {
                    time: now,
                    action: if own { "unlock" } else { "break" }.into(),
                    path: p.clone(),
                    by: by.clone(),
                    holder: (!own).then(|| l.by.clone()),
                    reason: if own { String::new() } else { reason.clone().unwrap_or_default() },
                    prev: String::new(),
                });
                out.push(p.clone());
            }
            Ok(out)
        })
    }

    /// Every held lock, by path.
    pub fn file_locks(&self) -> Result<Vec<FileLock>> {
        let store = self.lock_store()?;
        let s = store.as_ref().unwrap_or(self);
        Ok(s.read_lock_table()?.locks.into_values().collect())
    }

    /// The locks log, oldest first.
    pub fn lock_events(&self) -> Result<Vec<LockEvent>> {
        let store = self.lock_store()?;
        let s = store.as_ref().unwrap_or(self);
        let p = s.dir.join(LOCKS_LOG);
        let raw = match read_capped(&p, MAX_OBJECT) {
            Ok(r) => r,
            Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e),
        };
        // Check the chain: each line names the hash of the line before it,
        // so an edited or removed line shows up here.
        let mut prev = String::new();
        let mut out = Vec::new();
        for (n, line) in raw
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
            prev = crypto::hex(blake3::hash(line).as_bytes());
            out.push(e);
        }
        Ok(out)
    }

    /// Changed paths that someone other than `by` has locked: what a
    /// commit by `by` may not change.
    pub(super) fn locked_by_others(&self, paths: &[&str], by: &By) -> Result<Vec<String>> {
        if paths.is_empty() {
            return Ok(vec![]);
        }
        let store = self.lock_store()?;
        let s = store.as_ref().unwrap_or(self);
        let t = s.read_lock_table()?;
        Ok(paths
            .iter()
            .filter_map(|p| t.locks.get(*p))
            .filter(|l| !same_holder(&l.by, by))
            .map(|l| {
                format!(
                    "{} (locked by {} since {})",
                    l.path,
                    l.by.display(),
                    utc_time(l.since)
                )
            })
            .collect())
    }

    /// The receiving side's check: refuses when a commit in `tip`'s new
    /// history (what no branch here has yet, or what `old` lacks) changes
    /// a file that someone other than that commit's author has locked. A
    /// change counts when the file differs from every parent, so a merge
    /// that only brings the holder's own commit is fine. Costs nothing
    /// while no file is locked.
    pub(super) fn check_received_locks(
        &self,
        refs: &Refs,
        old: Option<&str>,
        tip: &str,
    ) -> Result<()> {
        let t = self.read_lock_table()?;
        if t.locks.is_empty() {
            return Ok(());
        }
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
            let snap = self.public_snapshot(&id, &c)?;
            let parents = c
                .parents
                .iter()
                .map(|p| {
                    self.read_commit(p)
                        .and_then(|pc| self.public_snapshot(p, &pc))
                })
                .collect::<Result<Vec<_>>>()?;
            for (path, l) in &t.locks {
                if same_holder(&l.by, &c.by) {
                    continue;
                }
                let now = snap.get(path).map(|e| &e.key);
                let changed = if parents.is_empty() {
                    now.is_some()
                } else {
                    parents.iter().all(|ps| ps.get(path).map(|e| &e.key) != now)
                };
                if changed {
                    return Err(RepoError::FileLocked(format!(
                        "the remote refuses commit {} by {}: it changes {path}, which {} has locked since {}. Wait for `sc unlock`, then make the change again on top of theirs",
                        &id[..12.min(id.len())],
                        c.by.display(),
                        l.by.display(),
                        utc_time(l.since)
                    )));
                }
            }
            q.extend(c.parents);
        }
        Ok(())
    }
}
