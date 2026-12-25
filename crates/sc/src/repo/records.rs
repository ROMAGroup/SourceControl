//! Approvals and check results on their way between two computers, and how
//! many of them one commit has room for on a host (docs/host.md, "Approvals
//! and check results"). They travel like objects do: one side says for which
//! commits it has some and names them by their contents, the other says which
//! it lacks, and those go in messages of a bounded size, however many there
//! are. What a record is worth is judged where it is used; here only whether
//! it is one.

use super::*;
use crate::sync::PART;

/// Approvals and check results that belong to one commit, as stored lines.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Records {
    /// The commit.
    pub commit: String,
    /// Lines of its approvals.
    pub approvals: Vec<String>,
    /// Lines of its check results.
    pub checks: Vec<String>,
}

/// The records of a commit, by name: who has the same name for them has the
/// same ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The commit.
    pub commit: String,
    /// The BLAKE3 of its records.
    pub name: String,
    /// Bytes of them.
    pub bytes: u64,
}

/// One kind of record of one commit in one push: the newest of them, up to so
/// many bytes. A host takes no more.
const MOST_SENT: usize = 1 << 20;
/// The same in a clone: more than a host keeps, unless its rules list hundreds
/// of people.
const MOST_TAKEN: usize = 8 << 20;
/// Places on a host, for each commit, that all share whom no rules name: how
/// many, and their bytes.
const SHARED: (usize, usize) = (64, 256 << 10);
/// Places for the approvals of one listed person for one branch.
const PERSONS: (usize, usize) = (16, 2 << 20);
/// Places for the results of one listed runner.
const RUNNERS: (usize, usize) = (256, 2 << 20);
/// In a parcel: the files of records that its landing writes in the
/// repository, with their sizes before and after. Written before the first
/// is there.
const NOTED: &str = "landed-records";

/// The two kinds there are. The word is their directory in `.sc`.
const APPROVALS: &str = "approvals";
const CHECKS: &str = "checks";
const KINDS: [&str; 2] = [APPROVALS, CHECKS];

/// One of either kind, read.
enum Record {
    Approval(Approval),
    Check(CheckRecord),
}

impl Record {
    fn read(kind: &str, line: &str) -> Option<Record> {
        if line.len() > MAX_RECORD {
            return None;
        }
        match kind {
            APPROVALS => serde_json::from_str(line).ok().map(Record::Approval),
            _ => serde_json::from_str(line).ok().map(Record::Check),
        }
    }

    /// The one way to write it: another spelling of the same signed record
    /// would take another place.
    fn line(&self) -> Option<String> {
        match self {
            Record::Approval(a) => serde_json::to_string(a),
            Record::Check(c) => serde_json::to_string(c),
        }
        .ok()
        .filter(|l| l.len() <= MAX_RECORD)
    }

    fn time(&self) -> u64 {
        match self {
            Record::Approval(a) => a.time,
            Record::Check(c) => c.time,
        }
    }

    /// The branch it is for.
    fn branch(&self) -> &str {
        match self {
            Record::Approval(a) => &a.branch,
            Record::Check(c) => &c.into,
        }
    }

    /// Whether it is what it says it is, for `commit` of `repository`.
    fn genuine(&self, repository: &str, commit: &str) -> std::result::Result<(), String> {
        match self {
            Record::Approval(a) => a.genuine(repository, commit),
            Record::Check(c) => c.genuine(repository, commit),
        }
    }
}

/// The rules by which records get their places while a push is judged: those of
/// `main`, and those on each branch that a record is for. More than one where
/// the push changes them: then it lands only if the old ones allow that.
#[derive(Default)]
pub(super) struct Places {
    main: Vec<Governance>,
    /// Whether `main`'s rules protect the branch, and its rules.
    branches: HashMap<String, (bool, Vec<Governance>)>,
}

/// A record with what decides whether it stays when there is no room for all.
struct Placed {
    line: String,
    /// Whose place it takes: a listed key's own, or one that the rest share.
    whose: Option<String>,
    /// What it is a result of. Of the same, the newest decides.
    what: String,
    /// Whether it counts by the rules on its branch.
    counts: bool,
    time: u64,
    new: bool,
}

/// What a commit's file of one kind becomes.
#[derive(Default)]
struct Merged {
    /// All of it, if something that was there makes room.
    whole: Option<String>,
    /// Lines to add otherwise.
    add: String,
    /// How many of the new ones find no place.
    left: usize,
}

impl Places {
    /// Everybody whose key the rules name has places of their own, which
    /// nobody else can fill. A branch that only its own rules protect may name
    /// anybody, so those it names share places with the rest, before them.
    fn place(&self, repository: &str, commit: &str, r: &Record, line: String, new: bool) -> Placed {
        static NONE: (bool, Vec<Governance>) = (false, Vec::new());
        let (protected, rules) = self.branches.get(r.branch()).unwrap_or(&NONE);
        let trusted = || (self.main.iter()).chain(rules.iter().filter(|_| *protected));
        let (whose, what, counts) = match r {
            Record::Approval(a) => {
                let own = (trusted().any(|g| g.lists_approver(&a.name, &a.key)))
                    .then(|| format!("{} {} {}", a.key, a.override_freeze, a.branch));
                let ok = |g: &Governance| a.verify(g, repository, commit, &a.branch).is_ok();
                (own, String::new(), rules.iter().any(ok))
            }
            Record::Check(c) => {
                let runner = c.runner.as_deref().zip(c.key.as_deref());
                let own = runner
                    .filter(|(n, k)| c.sig.is_some() && trusted().any(|g| g.lists_runner(n, k)))
                    .map(|(_, k)| k.to_string());
                let commands: Vec<_> = (c.checks.iter().map(|r| (&r.name, &r.command)))
                    .chain(c.audits.iter().map(|a| (&a.name, &a.command)))
                    .collect();
                let what = serde_json::to_string(&(&c.into, &c.base, commands));
                let ok = |g: &Governance| c.verify(g, repository, commit, &c.into).is_ok();
                let counts = c.time <= results_count_until() && rules.iter().any(ok);
                (own, what.unwrap_or_default(), counts)
            }
        };
        // The time of an approval by just anybody says nothing: who was first
        // stays.
        let timeless = whose.is_none() && matches!(r, Record::Approval(_));
        Placed {
            time: if timeless { 0 } else { r.time() },
            line,
            whose,
            what,
            counts,
            new,
        }
    }

    /// Finds places for the lines `new` of `kind` beside `old`, which are those
    /// of `commit` that are there. What was there stays unless something newer
    /// or better needs its place.
    fn merge(&self, repository: &str, commit: &str, kind: &str, old: &str, new: &str) -> Merged {
        let mut all: Vec<Placed> = Vec::new();
        let mut have = HashSet::new();
        for (text, new) in [(old, false), (new, true)] {
            for l in text.lines() {
                let Some(r) = Record::read(kind, l) else {
                    continue;
                };
                let line = match new {
                    true => r.line(),
                    false => Some(l.to_string()),
                };
                if let Some(line) = line.filter(|l| have.insert(l.clone())) {
                    all.push(self.place(repository, commit, &r, line, new));
                }
            }
        }
        if !all.iter().any(|p| p.new) {
            return Merged::default();
        }
        let mut of: BTreeMap<Option<&String>, Vec<usize>> = BTreeMap::new();
        for (n, p) in all.iter().enumerate() {
            of.entry(p.whose.as_ref()).or_default().push(n);
        }
        let mut gone: HashSet<usize> = HashSet::new();
        for (whose, mut some) in of {
            let (mut n, mut bytes) = match (whose, kind) {
                (None, _) => SHARED,
                (_, APPROVALS) => PERSONS,
                _ => RUNNERS,
            };
            // What came by another way may be more already.
            let old: Vec<usize> = (some.iter().filter(|i| !all[**i].new))
                .map(|i| all[*i].line.len())
                .collect();
            (n, bytes) = (n.max(old.len()), bytes.max(old.iter().sum()));
            // The best first; of two alike the one that is there.
            some.sort_by_key(|i| std::cmp::Reverse((all[*i].counts, all[*i].time, !all[*i].new)));
            if whose.is_some() {
                // The newest result of each kind before the second of any.
                let mut seen: HashMap<&str, usize> = HashMap::new();
                let mut nth: Vec<(usize, usize)> = Vec::new();
                for i in some {
                    let k = seen.entry(&all[i].what).or_default();
                    *k += 1;
                    nth.push((*k, i));
                }
                nth.sort_by_key(|(k, _)| *k);
                some = nth.into_iter().map(|(_, i)| i).collect();
            }
            for i in some {
                let len = all[i].line.len();
                if n == 0 || len > bytes {
                    gone.insert(i);
                } else {
                    (n, bytes) = (n - 1, bytes - len);
                }
            }
        }
        let left = gone.iter().filter(|i| all[**i].new).count();
        let mut out = Merged {
            left,
            ..Merged::default()
        };
        if gone.len() > left {
            let mut dropped: HashSet<&str> = HashSet::new();
            dropped.extend(gone.iter().map(|i| all[*i].line.as_str()));
            let mut whole = String::new();
            for l in old.lines().filter(|l| !dropped.contains(l)) {
                whole.push_str(l);
                whole.push('\n');
            }
            out.whole = Some(whole);
        }
        for (i, p) in all.iter().enumerate() {
            if p.new && !gone.contains(&i) {
                out.add.push_str(&p.line);
                out.add.push('\n');
            }
        }
        out
    }
}

/// A change to one file of records.
enum Change {
    Add(String),
    Whole(String),
}

fn name_of(mut lines: Vec<(&str, &str)>) -> String {
    lines.sort_unstable();
    lines.dedup();
    let mut h = blake3::Hasher::new();
    for (kind, l) in lines {
        h.update(format!("{kind} {} ", l.len()).as_bytes());
        h.update(l.as_bytes());
    }
    crypto::hex(h.finalize().as_bytes())
}

impl Records {
    fn is_empty(&self) -> bool {
        self.approvals.is_empty() && self.checks.is_empty()
    }

    fn of(&mut self, kind: &str) -> &mut Vec<String> {
        match kind {
            APPROVALS => &mut self.approvals,
            _ => &mut self.checks,
        }
    }

    fn lines(&self) -> impl Iterator<Item = (&'static str, &String)> {
        (self.approvals.iter().map(|l| (APPROVALS, l)))
            .chain(self.checks.iter().map(|l| (CHECKS, l)))
    }
}

/// Records on their way out, one message after the other.
pub struct Outbound {
    /// Those that wait, the next one last.
    wanted: Vec<String>,
    mine: bool,
    now: Option<(String, VecDeque<(&'static str, String)>)>,
}

impl Outbound {
    /// The records of the commits `wanted`; `mine` as in
    /// [`Repo::record_names`].
    pub fn new(mut wanted: Vec<String>, mine: bool) -> Outbound {
        wanted.reverse();
        Outbound {
            wanted,
            mine,
            now: None,
        }
    }

    /// The next message, [`PART`] bytes at most, or nothing when all are out.
    pub fn next(&mut self, repo: &Repo) -> Result<Option<Vec<u8>>> {
        let mut out: Vec<Records> = Vec::new();
        let mut size = 2;
        loop {
            let Some((commit, lines)) = &mut self.now else {
                let Some(commit) = self.wanted.pop() else {
                    break;
                };
                let r = repo.sendable(&commit, self.mine)?;
                let lines = r.lines().map(|(k, l)| (k, l.clone())).collect();
                self.now = Some((commit, lines));
                continue;
            };
            let Some((kind, line)) = lines.front() else {
                self.now = None;
                continue;
            };
            let long = serde_json::to_string(line).map_or(0, |s| s.len()) + 1;
            let same = out.last().is_some_and(|r| r.commit == *commit);
            let head = if same { 0 } else { 120 };
            if size + head + long > PART && !out.is_empty() {
                break;
            }
            if !same {
                out.push(Records {
                    commit: commit.clone(),
                    ..Records::default()
                });
            }
            size += head + long;
            let r = out.last_mut().expect("just looked at");
            r.of(kind).push(line.clone());
            lines.pop_front();
        }
        if out.is_empty() {
            return Ok(None);
        }
        serde_json::to_vec(&out)
            .map(Some)
            .map_err(|e| RepoError::Corrupt(e.to_string()))
    }
}

impl Repo {
    pub(super) fn records_path(&self, kind: &str, commit: &str) -> PathBuf {
        self.dir.join(kind).join(format!("{commit}.jsonl"))
    }

    fn records_text(dir: &Path, kind: &str, commit: &str) -> Result<String> {
        match read_capped(&dir.join(kind).join(format!("{commit}.jsonl")), MAX_META) {
            Ok(raw) => Ok(String::from_utf8_lossy(&raw).into_owned()),
            Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(e),
        }
    }

    /// `commits` and those they merged: whose records go with them.
    fn with_parents(&self, commits: &[String]) -> Result<BTreeSet<String>> {
        let mut ids: BTreeSet<String> = commits.iter().cloned().collect();
        for c in commits {
            ids.extend(self.read_commit(c)?.parents);
        }
        Ok(ids)
    }

    /// The records of `commit` as others get them. `mine`: from this person to
    /// a host, which refuses a push that brings one that is not genuine, or
    /// more of them than one commit may have.
    fn sendable(&self, commit: &str, mine: bool) -> Result<Records> {
        let mut out = Records {
            commit: commit.into(),
            ..Records::default()
        };
        for kind in KINDS {
            let mut some: Vec<(u64, String)> = Vec::new();
            for l in Repo::records_text(&self.dir, kind, commit)?.lines() {
                let l = match kind {
                    CHECKS => self.for_others(commit, l.to_string())?,
                    _ => Some(l.to_string()),
                };
                let Some(r) = l.and_then(|l| Record::read(kind, &l)) else {
                    continue;
                };
                if mine && r.genuine(&self.id, commit).is_err() {
                    continue;
                }
                some.extend(r.line().map(|l| (r.time(), l)));
            }
            let mut have = HashSet::new();
            some.retain(|s| have.insert(s.1.clone()));
            if mine && some.iter().map(|s| s.1.len()).sum::<usize>() > MOST_SENT {
                let mut newest: Vec<(u64, usize)> = Vec::new();
                newest.extend(some.iter().map(|s| (s.0, s.1.len())));
                newest.sort_unstable_by_key(|s| std::cmp::Reverse(s.0));
                let mut room = MOST_SENT;
                let gone = newest.iter().find(|s| {
                    room = room.saturating_sub(s.1);
                    room == 0
                });
                let gone = gone.map_or(0, |s| s.0);
                some.retain(|s| s.0 > gone);
            }
            *out.of(kind) = some.into_iter().map(|s| s.1).collect();
        }
        Ok(out)
    }

    /// Those of `commits`, and of what they merged, that have approvals or
    /// check results, with a name for them. `mine`: for a push to a host.
    pub fn record_names(&self, commits: &[String], mine: bool) -> Result<Vec<Named>> {
        let ids: Vec<String> = self.with_parents(commits)?.into_iter().collect();
        let all = try_par_map(&ids, 64, |commit| {
            let r = self.sendable(commit, mine)?;
            Ok((!r.is_empty()).then(|| Named {
                commit: commit.clone(),
                name: name_of(r.lines().map(|(k, l)| (k, l.as_str())).collect()),
                bytes: r.lines().map(|(_, l)| l.len() as u64 + 1).sum(),
            }))
        })?;
        Ok(all.into_iter().flatten().collect())
    }

    /// For a parcel: the commits of `offered` (with the name of their records)
    /// for which it and where it goes do not have just these. All of those
    /// come now, so what an earlier connection left of them here goes.
    pub fn lacking_records(&self, offered: &[(String, String)]) -> Result<Vec<String>> {
        let there = self.also.as_deref().and_then(Path::parent);
        let lacks = try_par_map(offered, 64, |(commit, name)| {
            if !is_id(commit) {
                return Err(RepoError::Usage("the other side sent a bad record".into()));
            }
            let dirs: Vec<&Path> = [Some(&*self.dir), there].into_iter().flatten().collect();
            if Repo::name_in(&dirs, commit)? == *name {
                return Ok(None);
            }
            for kind in KINDS {
                match fs::remove_file(self.records_path(kind, commit)) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                }
            }
            Ok(Some(commit.clone()))
        })?;
        Ok(lacks.into_iter().flatten().collect())
    }

    /// The name of all records of `commit` in `dirs`.
    fn name_in(dirs: &[&Path], commit: &str) -> Result<String> {
        let mut lines = Vec::new();
        for dir in dirs {
            for kind in KINDS {
                let text = Repo::records_text(dir, kind, commit)?;
                let read = text.lines().filter_map(|l| Record::read(kind, l)?.line());
                lines.extend(read.map(|l| (kind, l)));
            }
        }
        Ok(name_of(
            lines.iter().map(|(k, l)| (*k, l.as_str())).collect(),
        ))
    }

    /// Whether the parcel at `parcel`, by itself or with what is here, has
    /// just the records in `offered` ([`Repo::lacking_records`]). Only looks,
    /// without a lock: a job may be taking that parcel in, and it may be gone
    /// at any moment. What cannot be read then is not there.
    pub fn has_records(&self, parcel: &Path, offered: &[(String, String)]) -> bool {
        let parcel = parcel.join(DIR);
        // By itself: the first connection sent all there were, and here are
        // others too.
        offered.iter().all(|(commit, name)| {
            let is = |dirs: &[&Path]| Repo::name_in(dirs, commit).is_ok_and(|n| n == *name);
            is_id(commit) && (is(&[&parcel, &self.dir]) || is(&[&parcel]))
        })
    }

    /// Puts records that came in into this parcel. `strict`, as a host is: one
    /// that is not genuine, or more of a commit than there may be, is an
    /// error. Otherwise it is passed over: what a host kept from before
    /// must not stop a clone, and what it is worth is judged where it is used.
    pub fn take_records(&self, came: &[Records], strict: bool) -> Result<()> {
        for r in came {
            let bad = |why: &str| {
                let short = r.commit.get(..12).unwrap_or_default();
                RepoError::Usage(format!("a record of commit {short} is not taken: it {why}"))
            };
            if !is_id(&r.commit) {
                return Err(bad("is of no commit"));
            }
            let most = if strict { MOST_SENT } else { MOST_TAKEN };
            for kind in KINDS {
                let had = Repo::records_text(&self.dir, kind, &r.commit)?;
                let mut have: HashSet<String> = had.lines().map(str::to_string).collect();
                let mut size = had.len() - had.lines().count();
                let mut add = String::new();
                for (_, l) in r.lines().filter(|(k, _)| *k == kind) {
                    let read = Record::read(kind, l);
                    let why = match &read {
                        None => Some("does not read".to_string()),
                        Some(r1) => r1.genuine(&self.id, &r.commit).err().filter(|_| strict),
                    };
                    let line = read.and_then(|r| r.line());
                    let (Some(line), None) = (line, &why) else {
                        match strict {
                            true => return Err(bad(why.as_deref().unwrap_or("is too long"))),
                            false => continue,
                        }
                    };
                    if have.contains(&line) {
                        continue;
                    }
                    size += line.len();
                    if size > most {
                        match strict {
                            true => return Err(bad("is one of too many for one commit")),
                            false => break,
                        }
                    }
                    add.push_str(&line);
                    add.push('\n');
                    have.insert(line);
                }
                if !add.is_empty() {
                    // Not flushed, like the objects of a parcel.
                    let at = self.records_path(kind, &r.commit);
                    let mut f = self.inner()?.append(self.below(&at))?;
                    f.write_all(add.as_bytes())?;
                }
            }
        }
        Ok(())
    }

    /// Room that the records `came` need in this parcel, likewise.
    pub fn new_record_room(&self, came: &[Records]) -> (u64, u64) {
        let mut files = BTreeSet::new();
        let mut bytes = 0;
        for r in came {
            for (kind, l) in r.lines() {
                bytes += l.len() as u64 + 1;
                files.insert((kind, r.commit.as_str()));
            }
        }
        files.retain(|(kind, c)| is_id(c) && !self.records_path(kind, c).exists());
        (files.len() as u64, bytes)
    }

    /// Room that the records in a parcel take: each file, and its bytes.
    pub fn record_room(&self) -> Result<(u64, u64)> {
        let mut out = (0, 0);
        for kind in KINDS {
            let all = match fs::read_dir(self.dir.join(kind)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                all => all?,
            };
            for f in all {
                out = (out.0 + 1, out.1 + f?.metadata()?.len());
            }
        }
        Ok(out)
    }

    /// The check result `line` of `commit` as others may read it. `sc` of
    /// before wrote the names of private files into it and a plain hash of what
    /// the checks printed. A signed one cannot be changed: it stays here.
    fn for_others(&self, commit: &str, line: String) -> Result<Option<String>> {
        let Ok(mut r) = serde_json::from_str::<gov::CheckRecord>(&line) else {
            return Ok(Some(line));
        };
        let mut runs = r.checks.iter().chain(&r.replay_checks);
        let hashed = runs.any(|c| !c.output_hash.is_empty());
        if r.restored.is_empty() && !hashed {
            return Ok(Some(line));
        }
        let base = r.base.as_ref().filter(|b| is_id(b) && self.has_object(b));
        let mut trees = Vec::new();
        let mut private = false;
        for id in [Some(&commit.to_string()), base].into_iter().flatten() {
            let c = self.read_commit(id)?;
            private |= c.private.is_some();
            trees.push(c.tree);
        }
        // Not all of each tree: a history has as many as it has commits.
        let mut public = HashSet::new();
        for p in &r.restored {
            for t in &trees {
                if self.tree_has(t, p)? {
                    public.insert(p.clone());
                }
            }
        }
        let names = public_names(&r.restored, |p| public.contains(p));
        if names == r.restored && !(hashed && private) {
            return Ok(Some(line));
        }
        if r.sig.is_some() {
            return Ok(None);
        }
        r.restored = names;
        for c in r.checks.iter_mut().chain(&mut r.replay_checks) {
            c.output_hash.clear();
        }
        serde_json::to_string(&r)
            .map(Some)
            .map_err(|e| RepoError::Corrupt(e.to_string()))
    }

    /// Whether the public file `path` is in `tree`, read only along the way.
    pub(super) fn tree_has(&self, tree: &str, path: &str) -> Result<bool> {
        let (mut node, mut rest) = (self.read_tree_node(tree)?, path);
        loop {
            if node.files.contains_key(rest) {
                return Ok(true);
            }
            let Some((dir, more)) = rest.split_once('/') else {
                return Ok(false);
            };
            let Some(next) = node.dirs.get(dir) else {
                return Ok(false);
            };
            (node, rest) = (self.read_tree_node(next)?, more);
        }
    }

    // ---- places ----

    /// The rules by which the records in `parcel` get their places here, while
    /// `branch` is to move to `tip` with `commits`.
    pub(super) fn places_for(
        &self,
        parcel: &Repo,
        branch: &str,
        tip: &str,
        commits: &[String],
    ) -> Result<Places> {
        let mut named = BTreeSet::new();
        for id in self.with_parents(commits)? {
            for kind in KINDS {
                for l in Repo::records_text(&parcel.dir, kind, &id)?.lines() {
                    named.extend(Record::read(kind, l).map(|r| r.branch().to_string()));
                }
            }
        }
        if named.is_empty() {
            return Ok(Places::default());
        }
        let refs = self.read_refs()?.branches;
        let mut index = self.rules_index();
        let mut at = |name: &str| -> Result<Vec<Governance>> {
            let now = refs.get(name).map(String::as_str);
            let then = (name == branch).then_some(tip);
            let mut out: Vec<Governance> = Vec::new();
            for id in [now, then].into_iter().flatten() {
                // One that is private or does not parse is no reason to stop
                // here: whoever judges by it says so.
                if let RulesAt::Public(blob) = index.rules_of(self, id)?
                    && let Ok(g) = self.parsed_rules(&blob)
                    && !out.iter().any(|o| o.hash == g.hash)
                {
                    out.push(g);
                }
            }
            Ok(out)
        };
        let main = at("main")?;
        let day = (now() / 86_400) as i64;
        let mut branches = HashMap::new();
        for name in named {
            if name == "main" {
                branches.insert(name, (true, main.clone()));
                continue;
            }
            if !refs.contains_key(&name) && name != branch {
                continue;
            }
            let own = at(&name)?;
            let mut rules = Vec::new();
            for m in &main {
                rules.extend(
                    own.iter()
                        .map(|o| Governance::merge(m.clone(), o.clone(), &name, day)),
                );
            }
            if rules.is_empty() {
                rules = if own.is_empty() { main.clone() } else { own };
            }
            let protected = main.iter().any(|g| g.is_protected_branch(&name));
            branches.insert(name, (protected, rules));
        }
        Ok(Places { main, branches })
    }

    /// The rules file `blob`, read once.
    pub(super) fn parsed_rules(&self, blob: &str) -> Result<Governance> {
        if let Some(g) = self.rules.lock().expect("rules cache").get(blob) {
            return Ok(g.clone());
        }
        let raw = self.get_object("blob", blob)?;
        let g = Governance::parse(&String::from_utf8_lossy(&raw))
            .map_err(|e| RepoError::Usage(e.to_string()))?;
        let mut all = self.rules.lock().expect("rules cache");
        all.insert(blob.to_string(), g.clone());
        Ok(g)
    }

    /// The lines of `kind` stored for a commit; while a parcel is judged, those
    /// that would be there with it.
    pub(super) fn stored_lines(&self, kind: &str, commit: &str) -> Result<String> {
        let mut own = Repo::records_text(&self.dir, kind, commit)?;
        if let Some((dir, places)) = &self.brought {
            let new = Repo::records_text(dir, kind, commit)?;
            let m = places.merge(&self.id, commit, kind, &own, &new);
            own = m.whole.unwrap_or(own);
            if !own.is_empty() && !own.ends_with('\n') {
                own.push('\n');
            }
            own.push_str(&m.add);
        }
        Ok(own)
    }

    /// Puts the records that came in this parcel with `commits` into `to`, each
    /// where it has a place. Returns how many found none. The caller holds the
    /// lock of `to`, and moves the branch only after this.
    pub(super) fn bring_records(
        &self,
        to: &Repo,
        commits: &[String],
        places: &Places,
    ) -> Result<usize> {
        let mut left = 0;
        let mut changes = Vec::new();
        let mut noted = self.noted()?;
        for id in self.with_parents(commits)? {
            for kind in KINDS {
                let new = Repo::records_text(&self.dir, kind, &id)?;
                if new.is_empty() {
                    continue;
                }
                let old = Repo::records_text(&to.dir, kind, &id)?;
                let m = places.merge(&to.id, &id, kind, &old, &new);
                left += m.left;
                if m.add.is_empty() {
                    continue;
                }
                let size = m.whole.as_ref().unwrap_or(&old).len() + m.add.len();
                let of = noted.entry(format!("{kind}/{id}.jsonl"));
                of.or_insert((old.len() as u64, 0)).1 = size as u64;
                changes.push((
                    to.records_path(kind, &id),
                    match m.whole {
                        Some(w) => Change::Whole(w + &m.add),
                        None => Change::Add(m.add),
                    },
                ));
            }
        }
        if !changes.is_empty() {
            let text: String = (noted.iter())
                .map(|(p, (was, is))| format!("{p} {was} {is}\n"))
                .collect();
            self.put(NOTED, text.as_bytes())?;
            to.change_records(&changes)?;
        }
        Ok(left)
    }

    fn noted(&self) -> Result<BTreeMap<String, (u64, u64)>> {
        let raw = match fs::read_to_string(self.dir.join(NOTED)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            other => other?,
        };
        let one = |l: &str| {
            let mut it = l.split(' ');
            let (p, was, is) = (
                it.next()?,
                it.next()?.parse().ok()?,
                it.next()?.parse().ok()?,
            );
            Some((p.to_string(), (was, is)))
        };
        Ok(raw.lines().filter_map(one).collect())
    }

    /// How many files of records this parcel has made in `into`, and how many
    /// bytes more there are.
    pub(super) fn records_brought(&self, into: &Repo) -> Result<(u64, u64)> {
        let mut out = (0, 0);
        for (p, (was, is)) in self.noted()? {
            let now = fs::metadata(into.dir.join(&p)).map_or(0, |m| m.len());
            out.0 += u64::from(was == 0 && now > 0);
            out.1 += now.min(is).saturating_sub(was);
        }
        Ok(out)
    }

    /// Writes files of records, many at a time: each is flushed.
    fn change_records(&self, changes: &[(PathBuf, Change)]) -> Result<()> {
        let dirs: BTreeSet<PathBuf> = changes
            .iter()
            .filter_map(|(p, _)| p.parent().map(Path::to_path_buf))
            .collect();
        let dirs: Vec<PathBuf> = dirs.into_iter().collect();
        self.make_folders(&dirs)?;
        try_par_map(changes, 2, |(p, c)| match c {
            Change::Add(l) => self.append_lines(p, l.as_bytes()),
            Change::Whole(t) => self.put(p, t.as_bytes()),
        })?;
        Ok(sync_dirs(&dirs)?)
    }

    /// Adds whole lines to a file. After a crash it may end inside one: that
    /// one stays by itself.
    pub(super) fn append_lines(&self, p: &Path, lines: &[u8]) -> Result<()> {
        use std::io::{Seek, SeekFrom};
        let torn = match fs::File::open(p) {
            Ok(mut f) if f.metadata()?.len() > 0 => {
                let mut last = [0];
                f.seek(SeekFrom::End(-1))?;
                f.read_exact(&mut last)?;
                last != *b"\n"
            }
            Ok(_) => false,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        match torn {
            true => self.append(p, &[b"\n", lines].concat()),
            false => self.append(p, lines),
        }
    }

    // ---- between two directories ----

    /// Copies approvals and check results for `commits` (and the tips they
    /// merged) that `to` does not have yet.
    pub(super) fn send_records(&self, to: &Repo, commits: &[String]) -> Result<()> {
        self.send_records_of(to, commits, true)
    }

    /// [`Repo::send_records`]; without `results`, approvals only.
    pub(super) fn send_records_of(
        &self,
        to: &Repo,
        commits: &[String],
        results: bool,
    ) -> Result<()> {
        // Read-check-append on the receiver's record files: under its lock,
        // so two senders cannot interleave or duplicate lines (RA-20).
        let _lock = to.lock()?;
        let mut changes = Vec::new();
        for id in self.with_parents(commits)? {
            for kind in &KINDS[..1 + usize::from(results)] {
                let new = Repo::records_text(&self.dir, kind, &id)?;
                if new.is_empty() {
                    continue;
                }
                let add = new_records(&Repo::records_text(&to.dir, kind, &id)?, &new);
                if !add.is_empty() {
                    changes.push((to.records_path(kind, &id), Change::Add(add)));
                }
            }
        }
        if changes.is_empty() {
            return Ok(());
        }
        to.change_records(&changes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO: &str = "0123456789abcdef0123456789abcdef";

    fn commit() -> String {
        "c".repeat(64)
    }

    fn rules(who: &[(&str, &str, &crypto::Key)], more: &str) -> Governance {
        let mut text = format!("branch main\nbranch release\ncheck tests true\n{more}\n");
        for (what, name, key) in who {
            text += &format!("{what} {name} {}\n", gov::public_key_hex(key).unwrap());
        }
        Governance::parse(&text).unwrap()
    }

    fn approval(key: &crypto::Key, name: &str, branch: &str, time: u64) -> String {
        let a = Approval::sign(key, REPO, &commit(), branch, name, time, false, "").unwrap();
        serde_json::to_string(&a).unwrap()
    }

    fn result(by: Option<&crypto::Key>, base: &str, time: u64) -> String {
        let mut r: CheckRecord = serde_json::from_value(serde_json::json!({
            "format": 1, "repository": REPO, "commit": commit(), "into": "main", "base": base,
            "checks": [{"name": "tests", "command": "true", "ok": true, "exit": 0, "ms": 1,
                        "output_hash": "", "tail": ""}],
            "replay": "not-needed", "restored": [], "replay_checks": [], "time": time,
            "runner": null, "key": null, "sig": null,
        }))
        .unwrap();
        if let Some(k) = by {
            r.sign(k, "ci").unwrap();
        }
        serde_json::to_string(&r).unwrap()
    }

    fn text(lines: &[String]) -> String {
        lines.iter().map(|l| format!("{l}\n")).collect()
    }

    impl Places {
        /// The lines of `kind` there are after `new` came to `old`.
        fn after(&self, kind: &str, old: &[String], new: &[String]) -> (Vec<String>, usize) {
            let old = text(old);
            let m = self.merge(REPO, &commit(), kind, &old, &text(new));
            let all = m.whole.unwrap_or(old) + &m.add;
            (all.lines().map(String::from).collect(), m.left)
        }
    }

    /// T391: whose approval has a place of its own, and whose has not.
    #[test]
    fn t391_who_the_rules_name_has_places_of_their_own() {
        let k = || crypto::Key::generate().unwrap();
        let (carol, dan, eve) = (k(), k(), k());
        let main = rules(&[("approver", "carol", &carol)], "");
        let own = rules(&[("approver", "dan", &dan), ("approver", "eve", &eve)], "");
        let on = |b: &str| Governance::merge(main.clone(), own.clone(), b, 0);
        let places = Places {
            main: vec![main.clone()],
            branches: HashMap::from([
                ("main".to_string(), (true, vec![main.clone()])),
                ("release".to_string(), (true, vec![on("release")])),
                ("theirs".to_string(), (false, vec![on("theirs")])),
            ]),
        };
        let full: Vec<String> = (0..70).map(|_| approval(&k(), "x", "main", 9)).collect();
        let (full, left) = places.after(APPROVALS, &[], &full);
        assert_eq!((full.len(), left), (64, 6));
        for (key, name, branch, place) in [
            (&carol, "carol", "main", true),
            (&carol, "carol", "nowhere", true),
            // By the rules of a branch that `main` protects.
            (&dan, "dan", "release", true),
            (&dan, "dan", "main", false),
            (&dan, "carol", "main", false),
            (&carol, "dan", "main", false),
        ] {
            let one = approval(key, name, branch, 5);
            let (now, left) = places.after(APPROVALS, &full, std::slice::from_ref(&one));
            assert_eq!(left, usize::from(!place), "{name} {branch}");
            assert_eq!(now.contains(&one), place, "{name} {branch}");
            assert_eq!(now[..64], full, "nobody else's went");
        }
        // On a branch that only its own rules protect: before those that count
        // for nothing, but not in the place of another that counts.
        let eves: Vec<String> = (0..80)
            .map(|t| approval(&eve, "eve", "theirs", t))
            .collect();
        let (now, left) = places.after(APPROVALS, &full, &eves[..64]);
        assert_eq!((now.as_slice(), left), (&eves[..64], 0));
        let (now, left) = places.after(APPROVALS, &now, &[approval(&dan, "dan", "theirs", 99)]);
        assert_eq!((now.as_slice(), left), (&eves[..64], 1));
        // One person's own places: the newest.
        let many: Vec<String> = (0..20)
            .map(|t| approval(&carol, "carol", "main", t))
            .collect();
        let (now, left) = places.after(APPROVALS, &many[..16], &many[16..]);
        assert_eq!((now.as_slice(), left), (&many[4..], 0));
        assert_eq!(places.after(APPROVALS, &now, &many[..4]), (now.clone(), 4));
    }

    /// A runner tests one commit again and again: what it found is kept by the
    /// newest, and the only result for something else is never what goes.
    #[test]
    fn t391_a_runners_places_go_to_the_newest_of_each_kind() {
        let ci = crypto::Key::generate().unwrap();
        let main = rules(&[("runner", "ci", &ci)], "");
        let places = Places {
            main: vec![main.clone()],
            branches: HashMap::from([("main".to_string(), (true, vec![main]))]),
        };
        let first = result(Some(&ci), &"a".repeat(64), 1);
        let again = |n: std::ops::Range<u64>| {
            n.map(|t| result(Some(&ci), &"b".repeat(64), t))
                .collect::<Vec<_>>()
        };
        let (all, left) = places.after(CHECKS, std::slice::from_ref(&first), &again(2..300));
        assert_eq!((all.len(), left), (256, 43));
        assert_eq!(all[0], first);
        assert_eq!(all[1..], again(45..300));
        let (all, left) = places.after(CHECKS, &all, &again(300..301));
        assert_eq!((all.len(), left), (256, 0));
        assert!(all.contains(&first) && !all.contains(&again(45..46)[0]));
        // Whoever is not the runner takes none of these.
        let other = crypto::Key::generate().unwrap();
        let junk: Vec<String> = (0..99)
            .map(|t| result((t % 2 == 0).then_some(&other), "", t + 1000))
            .collect();
        let (now, left) = places.after(CHECKS, &all, &junk);
        assert_eq!((now.len(), left), (256 + 64, 35));
        assert_eq!(now[..256], all);
    }

    #[test]
    fn t391_large_ones_take_the_places_of_several() {
        let places = Places::default();
        let long = |t: u64| {
            let mut r: CheckRecord = serde_json::from_str(&result(None, "", t)).unwrap();
            r.checks[0].command = "x".repeat(60_000);
            serde_json::to_string(&r).unwrap()
        };
        let all: Vec<String> = (0..9).map(long).collect();
        let (now, left) = places.after(CHECKS, &[], &all);
        assert_eq!((now.as_slice(), left), (&all[5..], 5));
        // More than there may be, from another way: none goes for nothing.
        let (now, left) = places.after(CHECKS, &all, &[result(None, "", 0)]);
        assert_eq!((now.as_slice(), left), (&all[..], 1));
        let new = result(None, "", 50);
        let (now, left) = places.after(CHECKS, &all, std::slice::from_ref(&new));
        assert_eq!(left, 0);
        assert_eq!(now.len(), 9);
        assert!(now.contains(&new) && !now.contains(&all[0]));
    }

    /// A line that a crash cut off takes no other with it.
    #[test]
    fn a_torn_record_stays_by_itself() {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(d.path()).unwrap();
        let p = r.records_path(CHECKS, &commit());
        r.append_lines(&p, b"one\n").unwrap();
        r.append(&p, b"tw").unwrap();
        r.append_lines(&p, b"three\n").unwrap();
        r.append_lines(&p, b"four\n").unwrap();
        assert_eq!(fs::read_to_string(p).unwrap(), "one\ntw\nthree\nfour\n");
    }
}
