//! Objects on their way between two computers (docs/host.md, "Push and
//! pull"). They arrive in a *parcel*: a bare repository of its own that
//! nobody sees, whose missing objects are looked up where they are going. Once
//! everything is there, the ordinary push or pull takes them from it, with
//! every rule it always applies. So nothing here decides what is accepted.

use super::*;

/// Commits and directories are read whole into memory by whoever checks
/// them, so a stranger may not send large ones.
const MAX_NODE: u64 = if cfg!(test) { 1 << 20 } else { 64 << 20 };
/// `sc-tree\n` and an empty object.
const MIN_OBJECT: u64 = 8;
/// Bytes that tell what kind of object it is.
const HEAD: usize = 10;
/// In a parcel: what its landing brings into the repository, with the sizes.
/// Written before the first of it is there.
const LANDED: &str = "landed";

/// What one side has and the other lacks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outgoing {
    /// New commits, oldest first.
    pub commits: Vec<String>,
    /// Their objects, commits included, in the order to send them.
    pub objects: Vec<String>,
    /// Bytes of all of them.
    pub bytes: u64,
}

/// An object that comes in piece by piece. It gets its name only when all of
/// it is there and right. Cut off before that, what came stays in the parcel,
/// and [`Repo::halves`] goes on with it; what came wrong is removed.
pub struct Incoming {
    /// Locked while it is written to: a connection that is over may not have
    /// noticed yet, and two that write one file would spoil it.
    file: Option<fs::File>,
    /// The `.sc` of the parcel, held; and its name in [`HALVES`] there.
    inner: Folder,
    tmp: String,
    id: String,
    /// Not known yet for one whose beginning was found here.
    total: Option<u64>,
    got: u64,
    head: Vec<u8>,
    hash: blake3::Hasher,
    /// How many bytes from an earlier connection are in `hash`, while not all
    /// of them are. They go in bit by bit while others come: all at once,
    /// a large file would take longer than the other side waits.
    behind: Option<u64>,
    wrong: bool,
}

impl Drop for Incoming {
    fn drop(&mut self) {
        if self.file.take().is_some() && (self.wrong || self.got < WORTH_KEEPING) {
            self.forget();
        }
    }
}

/// Reads and writes at a place of its own, whatever was read or written last:
/// Windows lets nobody read a locked file but through what locked it.
struct Place<'a>(&'a fs::File, u64);

impl Read for Place<'_> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::read_at(self.0, to, self.1)?;
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(self.0, to, self.1)?;
        self.1 += n as u64;
        Ok(n)
    }
}

impl Write for Place<'_> {
    fn write(&mut self, from: &[u8]) -> io::Result<usize> {
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::write_at(self.0, from, self.1)?;
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_write(self.0, from, self.1)?;
        self.1 += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A beginning shorter than this is sent again: most files are, and looking
/// after what is left of them costs more.
const WORTH_KEEPING: u64 = 1 << 20;
/// Bytes of a beginning that are read back with each piece that comes.
const CATCH_UP: u64 = if cfg!(test) { 300_000 } else { 32 << 20 };
/// This part of a beginning is sent again. So however little is missing,
/// enough pieces come to read all of it back meanwhile.
const AGAIN: u64 = 100;
/// In a working copy's `.sc`: the parcel of a pull.
pub(super) const INCOMING: &str = "local/incoming";
/// Where objects are that have not all come.
const HALVES: &str = "halves";

impl Incoming {
    /// The object's id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Bytes received so far: where the next piece must begin.
    pub fn got(&self) -> u64 {
        self.got
    }

    /// Whether all of it is here.
    pub fn whole(&self) -> bool {
        self.total == Some(self.got)
    }

    /// Goes on with one whose beginning was here, unless this piece is not
    /// what follows or cannot be of the same object.
    pub(crate) fn goes_on(mut self, from: u64, total: u64) -> Option<Incoming> {
        self.total = Some(total);
        (self.got == from && from < total && total <= MAX_BLOB).then_some(self)
    }

    /// Adds the next piece.
    pub fn add(&mut self, bytes: &[u8]) -> Result<()> {
        let left = self.total.map_or(0, |t| t.saturating_sub(self.got));
        if bytes.len() as u64 > left {
            return Err(self.wrong("more bytes than announced"));
        }
        if self.head.len() < HEAD {
            let n = bytes.len().min(HEAD - self.head.len());
            self.head.extend_from_slice(&bytes[..n]);
            // As soon as it can be told, not when all of it was stored.
            if self.head.len() == HEAD || bytes.len() as u64 == left {
                self.judge_kind()?;
            }
        }
        if let Some(f) = &self.file {
            Place(f, self.got).write_all(bytes)?;
        }
        self.got += bytes.len() as u64;
        if self.behind.is_some() {
            self.catch_up(CATCH_UP)?;
        } else {
            self.hash.update(bytes);
        }
        Ok(())
    }

    /// Reads up to `most` bytes back that are not in the hash yet.
    fn catch_up(&mut self, most: u64) -> Result<()> {
        let (Some(done), Some(f)) = (&mut self.behind, &self.file) else {
            return Ok(());
        };
        let n = most.min(self.got - *done);
        self.hash.update_reader(Place(f, *done).take(n))?;
        *done += n;
        if *done == self.got {
            self.behind = None;
        }
        Ok(())
    }

    fn judge_kind(&mut self) -> Result<()> {
        let node = self.head.starts_with(b"sc-tree\n") || self.head.starts_with(b"sc-commit\n");
        if !node && !self.head.starts_with(BLOB_HEAD) {
            return Err(self.wrong("it is no kind of object"));
        }
        if node && self.total.is_some_and(|t| t > MAX_NODE) {
            return Err(self.wrong("a commit or directory this large is not taken"));
        }
        Ok(())
    }

    fn wrong(&mut self, why: &str) -> RepoError {
        self.wrong = true;
        RepoError::Corrupt(format!("object {} arrived wrong: {why}", self.id))
    }

    /// Checks the whole object against its id and gives it its name.
    pub fn finish(mut self) -> Result<()> {
        if !self.whole() {
            return Err(self.wrong("bytes are missing"));
        }
        self.catch_up(u64::MAX)?;
        if crypto::hex(self.hash.finalize().as_bytes()) != self.id {
            return Err(self.wrong("it does not match its id"));
        }
        // Not flushed: a parcel is thrown away after a power cut anyway, and
        // the push or pull that empties it checks and flushes every object.
        // Locked until it has its name: `halves` would cut the end off.
        let _locked = self.file.take();
        let done = (|| {
            let halves = self.inner.at(HALVES)?;
            let shard = self.inner.make(Path::new("objects").join(&self.id[..2]))?;
            halves.rename(&self.tmp, &shard, &self.id[2..])
        })();
        if done.is_err() {
            self.forget();
        }
        Ok(done?)
    }

    fn forget(&self) {
        let _ = self.inner.at(HALVES).map(|d| d.remove_file(&self.tmp));
    }
}

impl Repo {
    /// Opens the parcel at `at` for objects of repository `id` on their way
    /// into `into`, making it if it is not there.
    pub fn parcel(at: &Path, id: &str, into: &Repo) -> Result<Repo> {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(RepoError::Usage("that is not a repository's id".into()));
        }
        let half = at.join(DIR);
        let made = match half.join("config.json").is_file() {
            true => Some(Repo::open(at)?).filter(|p| p.id == id),
            false => None,
        };
        let mut p = match made {
            Some(p) => p,
            // Not there, or left by a crash while it was made: until the last
            // step it has no config, or one with an id of its own.
            None => {
                if half.symlink_metadata().is_ok() {
                    // (Of a link only the link.)
                    fs::remove_dir_all(&half)?;
                }
                Repo::init_bare(at, Some(id))?
            }
        };
        p.also = Some(into.dir.join("objects"));
        Ok(p)
    }

    /// The objects of which only the beginning came, before a connection broke
    /// or a program ended, ready to go on. What no connection can go on with
    /// is removed. One that another connection still writes to is left alone;
    /// if that one is over, its object comes again from the beginning.
    pub fn halves(&self) -> Result<HashMap<String, Incoming>> {
        let mut out: HashMap<String, Incoming> = HashMap::new();
        let dir = self.dir.join(HALVES);
        if !dir.is_dir() {
            return Ok(out);
        }
        let held = self.inner()?.at(HALVES)?;
        for f in fs::read_dir(&dir)? {
            let tmp = f?.file_name().to_string_lossy().into_owned();
            let id = tmp.split('-').next().unwrap_or_default().to_string();
            let file = match held.open_both(&tmp) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if file.try_lock().is_err() {
                continue;
            }
            let got = file.metadata()?.len();
            let got = got - got.div_ceil(AGAIN);
            let better = out.get(&id).is_some_and(|o| o.got >= got);
            if !is_id(&id) || got < WORTH_KEEPING || better || self.has_object(&id) {
                drop(file);
                match held.remove_file(&tmp) {
                    // The other connection had it whole, or gave it up.
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                    _ => continue,
                }
            }
            let mut head = vec![0; HEAD];
            Place(&file, 0).read_exact(&mut head)?;
            file.set_len(got)?;
            let one = Incoming {
                file: Some(file),
                inner: self.inner()?,
                tmp,
                id: id.clone(),
                total: None,
                got,
                head,
                hash: blake3::Hasher::new(),
                behind: Some(0),
                wrong: false,
            };
            if let Some(mut shorter) = out.insert(id, one) {
                shorter.wrong = true;
            }
        }
        Ok(out)
    }

    /// Those of `ids` that are neither here nor where the parcel is going.
    pub fn lacking(&self, ids: &[String]) -> Vec<String> {
        ids.iter()
            .filter(|id| !self.has_object(id))
            .cloned()
            .collect()
    }

    /// Removes from this parcel what the place it is going to has meanwhile,
    /// so that only what a push still needs takes room here.
    pub fn drop_what_is_there(&self) -> Result<()> {
        let Some(there) = &self.also else {
            return Ok(());
        };
        for id in self.object_ids()? {
            if there.join(&id[..2]).join(&id[2..]).is_file() {
                let shard = self.inner()?.at(Path::new("objects").join(&id[..2]));
                match shard.and_then(|d| d.remove_file(&id[2..])) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Gets ready to receive object `id` of `total` bytes.
    pub fn incoming(&self, id: &str, total: u64) -> Result<Incoming> {
        if !is_id(id) || !(MIN_OBJECT..=MAX_BLOB).contains(&total) {
            return Err(RepoError::Usage("no object has such an id or size".into()));
        }
        let inner = self.inner()?;
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
        let tmp = format!("{id}-{}", crypto::hex(&rnd));
        let file = inner.make(HALVES)?.create_new(&tmp, false)?;
        // Where a disk has no locks, a beginning just is not gone on with
        // while its connection lives.
        let _ = file.try_lock();
        Ok(Incoming {
            file: Some(file),
            inner,
            tmp,
            id: id.to_string(),
            total: Some(total),
            got: 0,
            head: Vec::new(),
            hash: blake3::Hasher::new(),
            behind: None,
            wrong: false,
        })
    }

    /// Size of a stored object and up to `most` of its bytes from `from` on,
    /// as they are on disk. The receiver checks them against the id.
    pub fn object_piece(&self, id: &str, from: u64, most: usize) -> Result<(u64, Vec<u8>)> {
        use std::io::{Seek, SeekFrom};
        let path = self.open_object_path(id)?;
        let mut f = fs::File::open(&path).map_err(|e| missing(id, e))?;
        let total = f.metadata()?.len();
        f.seek(SeekFrom::Start(from))?;
        let mut out = Vec::with_capacity(
            most.min(usize::try_from(total.saturating_sub(from)).unwrap_or(most)),
        );
        f.take(most as u64).read_to_end(&mut out)?;
        Ok((total, out))
    }

    /// Everything `tips` hold that a side with the commits `have` lacks.
    /// Commits it does not know here are ignored. It can name a few objects
    /// too many (a file put back as it once was); the other side is asked
    /// which it really lacks.
    pub fn outgoing(&self, tips: &[String], have: &[String]) -> Result<Outgoing> {
        let known = |h: &&str| self.has_object(h) && self.read_commit(h).is_ok();
        let theirs: Vec<&str> = have.iter().map(String::as_str).filter(known).collect();
        let tips: Vec<&str> = tips.iter().map(String::as_str).collect();
        let new = self.range_from(&theirs, &tips)?;
        let news: HashSet<&String> = new.iter().collect();
        let mut edge: BTreeSet<String> = BTreeSet::new();
        for id in &new {
            edge.extend(self.read_commit(id)?.parents);
        }
        edge.extend(tips.iter().map(|t| t.to_string()));
        edge.retain(|e| !news.contains(e));
        let commits = self.oldest_first(new)?;
        // What the last commits both sides have hold does not travel.
        let mut nodes: HashSet<String> = HashSet::new();
        let mut skip = Vec::new();
        for e in &edge {
            self.objects_below(&self.read_commit(e)?.tree, &mut nodes, &mut skip)?;
        }
        let mut objects = Vec::new();
        for c in &commits {
            self.objects_below(&self.read_commit(c)?.tree, &mut nodes, &mut objects)?;
        }
        objects.extend(commits.iter().cloned());
        let mut bytes = 0;
        for id in &objects {
            bytes += fs::metadata(self.open_object_path(id)?)
                .map_err(|e| missing(id, e))?
                .len();
        }
        Ok(Outgoing {
            commits,
            objects,
            bytes,
        })
    }

    /// Whether whoever has `have` may lack more than `few` commits of `tips`.
    /// Looks at no more than about so many.
    pub fn lacks_more_than(&self, few: usize, tips: &[String], have: &[String]) -> Result<bool> {
        let mut seen: HashSet<String> = have.iter().cloned().collect();
        let had = seen.len();
        let mut q: Vec<String> = tips.to_vec();
        while let Some(id) = q.pop() {
            if seen.insert(id.clone()) {
                if seen.len() - had > few {
                    return Ok(true);
                }
                q.extend(self.read_commit(&id)?.parents);
            }
        }
        Ok(false)
    }

    /// Orders commits so that each comes after its parents.
    pub(super) fn oldest_first(&self, commits: Vec<String>) -> Result<Vec<String>> {
        let all: HashSet<&String> = commits.iter().collect();
        let mut done: HashSet<String> = HashSet::new();
        let mut out = Vec::with_capacity(commits.len());
        for c in commits.iter().rev() {
            let mut stack = vec![c.clone()];
            while let Some(top) = stack.last().cloned() {
                if done.contains(&top) {
                    stack.pop();
                    continue;
                }
                let before = self.read_commit(&top)?.parents;
                let open: Vec<_> = before
                    .into_iter()
                    .filter(|p| all.contains(p) && !done.contains(p))
                    .collect();
                if open.is_empty() {
                    stack.pop();
                    done.insert(top.clone());
                    out.push(top);
                } else {
                    stack.extend(open);
                }
            }
        }
        Ok(out)
    }

    /// Adds files and directories below `tree` that are not in `seen`.
    fn objects_below(
        &self,
        tree: &str,
        seen: &mut HashSet<String>,
        out: &mut Vec<String>,
    ) -> Result<()> {
        let mut stack = vec![(tree.to_string(), 0usize)];
        while let Some((t, depth)) = stack.pop() {
            if !seen.insert(t.clone()) {
                continue;
            }
            if depth > MAX_DEPTH {
                return Err(RepoError::Corrupt(format!("tree {t}: nested too deeply")));
            }
            let node = self.read_tree_node(&t)?;
            out.extend(
                node.files
                    .values()
                    .filter(|b| seen.insert((*b).clone()))
                    .cloned(),
            );
            stack.extend(node.dirs.into_values().map(|d| (d, depth + 1)));
            out.push(t);
        }
        Ok(())
    }

    /// Puts the branches that came with a push or pull into the parcel, at
    /// their tips: all of it is here.
    pub fn seal_parcel(&self, head: &str, branches: &BTreeMap<String, String>) -> Result<()> {
        let bad = |what: &str| RepoError::Usage(format!("the other side sent a bad {what}"));
        check_branch_name(head)?;
        for (b, tip) in branches {
            check_branch_name(b)?;
            if !is_id(tip) {
                return Err(bad("commit id"));
            }
            self.read_commit(tip)?;
        }
        self.write_refs(&Refs::carried(head, branches))
    }

    /// Sends `branch` of this parcel to the repository at `into`, which the
    /// parcel was made for: [`Repo::push`] where nothing gets there before it
    /// was judged. The repository reads what it judges from the parcel; once
    /// every rule has said yes, under the same lock, each object gets a name
    /// there and the branch moves. So a refused push leaves nothing, and one
    /// that lands takes its room once. Stopped halfway, the same call again
    /// goes on; [`Repo::brought_into`] says what is there by then. An error
    /// when `stop` was set before anything of it is there.
    pub fn land_parcel(
        &self,
        into: &Path,
        branch: &str,
        by: &By,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        last: Option<super::Last>,
    ) -> Result<SyncResult> {
        check_branch_name(branch)?;
        // `there` sees what the repository has, `judge` also what came.
        let there = Repo::open(into)?;
        let mut judge = Repo::open(into)?;
        judge.also = Some(self.dir.join("objects"));
        judge.served = true;
        judge.stop = Some(stop);
        judge.last = last;
        // As in `push`: one nothing was pushed to yet takes this one's id.
        judge.id = self.id.clone();
        let tip = self
            .branches()?
            .get(branch)
            .cloned()
            .ok_or_else(|| RepoError::Usage(format!("no branch named {branch:?} here")))?;
        let missing = self.missing_there(&there, std::slice::from_ref(&tip))?;
        self.flush(&missing)?;
        let mut commits: Vec<String> = missing.commits.iter().map(|c| c.0.clone()).collect();
        let (n, private_skipped) = (
            commits.len(),
            missing.commits.iter().try_fold(0, |n, c| {
                Ok::<_, RepoError>(n + usize::from(self.read_commit(&c.0)?.private.is_some()))
            })?,
        );
        if !commits.contains(&tip) {
            commits.push(tip.clone());
        }
        let places = std::sync::Arc::new(judge.places_for(self, branch, &tip, &commits)?);
        judge.brought = Some((self.dir.clone(), places.clone()));
        // Reading every new file takes long, and nobody else should wait for
        // it. What was looked at is not read again under the lock.
        let refs = judge.read_refs()?;
        let old = refs.branches.get(branch).map(String::as_str);
        if branch != SEALED && old != Some(tip.as_str()) {
            judge.check_brought(&judge, &refs, branch, old, &tip, by)?;
        }
        judge.go_on()?;
        let _lock = judge.lock()?;
        let mut refs = judge.read_refs()?;
        // Asked under the lock: another push may have been the first.
        let anew = Repo::open(into)?.id != self.id;
        if anew && !(there.bare && refs.branches.is_empty()) {
            return Err(RepoError::Usage(
                "the remote is a different repository; only clones of one repository sync".into(),
            ));
        }
        let (mut objects, mut no_place) = (0, 0);
        let outcome = judge.receive_then(&mut refs, branch, &tip, by, None, || {
            if anew {
                Repo::adopt(into, &self.id)?;
            }
            objects = self.name_there(&there, &missing)?;
            no_place = self.bring_records(&there, &commits, &places)?;
            Ok(())
        })?;
        if outcome == "up-to-date" {
            // An approval given after an earlier push still has to get there.
            no_place = self.bring_records(&there, &commits, &places)?;
        }
        Ok(SyncResult {
            branch: branch.to_string(),
            outcome,
            tip: Some(tip),
            commits: n,
            objects,
            private: 0,
            private_skipped,
            no_place,
            locked: None,
            // As the journal has them: the host sends them on, and `sc` there
            // makes sentences of them.
            notes: judge
                .yes_brought()
                .into_iter()
                .take(MOST_NAMED + 1)
                .collect(),
        })
    }

    /// Checks each file of `m` against its id and makes it last, here in the
    /// parcel. (Commits and directories were checked when they were read.)
    fn flush(&self, m: &Missing) -> Result<()> {
        let nodes = m
            .trees
            .iter()
            .chain(&m.commits)
            .map(|n| (n.0.as_str(), false));
        let all: Vec<(&str, bool)> = (m.blobs.iter().map(|b| (b.as_str(), true)))
            .chain(nodes)
            .collect();
        for done in par_map_min(&all, 2, |(id, blob)| {
            if *blob {
                self.stream_object("blob", id, MAX_BLOB, |_| Ok(()))?;
            }
            // Windows flushes only what may be written to.
            let f = fs::File::options().write(true).open(self.object_path(id));
            match f {
                Ok(f) => Ok(f.sync_all()?),
                // The repository got it another way since.
                Err(e) if e.kind() == io::ErrorKind::NotFound && self.has_object(id) => Ok(()),
                Err(e) => Err(missing(id, e)),
            }
        }) {
            done?;
        }
        Ok(())
    }

    /// Gives the objects of `m` a name in `to` as well: files first, then
    /// directories, each after those in it, then commits, oldest first. A kill
    /// at any point so leaves nothing there that lacks what is beneath it.
    /// Returns how many were new. The caller holds the lock of `to`.
    fn name_there(&self, to: &Repo, m: &Missing) -> Result<usize> {
        let blobs = m.blobs.iter().map(|b| (b.as_str(), "blob"));
        let trees = m.trees.iter().map(|t| (t.0.as_str(), "tree"));
        let commits = m.commits.iter().rev().map(|c| (c.0.as_str(), "commit"));
        let under: Vec<(&str, &str)> = blobs
            .chain(trees)
            .filter(|(id, _)| !to.object_path(id).is_file())
            .collect();
        let commits: Vec<(&str, &str)> = commits
            .filter(|(id, _)| !to.object_path(id).is_file())
            .collect();
        self.note_landing(under.iter().chain(&commits).map(|o| o.0))?;
        for part in [&under, &commits] {
            let objects = to.inner()?.make("objects")?;
            let mut shards = BTreeMap::new();
            for (id, _) in part {
                if !shards.contains_key(&id[..2]) {
                    shards.insert(&id[..2], objects.make(&id[..2])?);
                }
            }
            for (id, kind) in part {
                self.name_one(to, kind, id)?;
            }
            for d in shards.values() {
                d.sync()?;
            }
            if !shards.is_empty() {
                objects.sync()?;
            }
        }
        Ok(under.len() + commits.len())
    }

    fn name_one(&self, to: &Repo, kind: &str, id: &str) -> Result<()> {
        let (from, at) = (self.object_path(id), to.object_path(id));
        // A second name for the same bytes takes no room and leaves the parcel
        // whole. Where a disk has no such names the file moves, and from one
        // disk to another it is copied, which needs its room twice.
        if fs::hard_link(&from, &at).is_ok()
            || at.is_file()
            || fs::rename(&from, &at).is_ok()
            || at.is_file()
        {
            return Ok(());
        }
        to.copy_object_from(self, kind, id)
    }

    /// Adds `ids` to the list of what this parcel brings.
    fn note_landing<'a>(&self, ids: impl Iterator<Item = &'a str>) -> Result<()> {
        let mut all = self.landing()?;
        for id in ids {
            let m = fs::metadata(self.open_object_path(id)?).map_err(|e| missing(id, e))?;
            all.insert(id.to_string(), m.len());
        }
        let text: String = all.iter().map(|(id, n)| format!("{id} {n}\n")).collect();
        self.put(LANDED, text.as_bytes())
    }

    fn landing(&self) -> Result<BTreeMap<String, u64>> {
        let raw = match fs::read_to_string(self.dir.join(LANDED)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            other => other?,
        };
        Ok(raw
            .lines()
            .filter_map(|l| l.split_once(' '))
            .filter(|(id, _)| is_id(id))
            .filter_map(|(id, n)| Some((id.to_string(), n.parse().ok()?)))
            .collect())
    }

    /// How many files this parcel has brought into `into`, and their bytes, of
    /// objects and of records: all of them if it landed, some if that was
    /// stopped halfway.
    pub fn brought_into(&self, into: &Repo) -> Result<(u64, u64)> {
        let all = self.landing()?;
        let there = all.iter().filter(|(id, _)| into.object_path(id).is_file());
        let records = self.records_brought(into)?;
        Ok(there.fold(records, |(n, bytes), (_, b)| (n + 1, bytes + b)))
    }

    /// What a host checks in a parcel before the ordinary push judges it,
    /// because only a host knows who is at the other end:
    /// - private files came before the commit they belong to, encrypted;
    /// - every new commit says it is by `by`, unless `others` (a person
    ///   with admin rights bringing in someone's work or an imported history). Otherwise a
    ///   person could write a change in someone else's name and approve it
    ///   themselves (T348).
    pub fn check_parcel(&self, to: &Repo, tip: &str, by: &By, others: bool) -> Result<()> {
        let mut seen = HashSet::new();
        let mut q = VecDeque::from([tip.to_string()]);
        while let Some(id) = q.pop_front() {
            if !seen.insert(id.clone()) || to.has_object(&id) {
                continue;
            }
            let c = self.read_commit(&id)?;
            let short = &id[..12];
            to.check_sealed_there(&id, &c)?;
            let own = c.by.person == by.person && (by.agent.is_none() || c.by.agent == by.agent);
            if !own && !others {
                return Err(RepoError::Governance(format!(
                    "commit {short} is by {}, and you are signed in as {}: push only your own commits, or let a person with admin rights here push it",
                    c.by.display(),
                    by.display()
                )));
            }
            q.extend(c.parents);
        }
        Ok(())
    }

    /// Takes `branch` from a parcel sealed with the host's branches, as
    /// [`Repo::pull`] would from a directory.
    pub fn pull_parcel(
        &self,
        parcel: &Repo,
        branch: &str,
        take_remote: bool,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<SyncResult> {
        self.pull_opened(parcel, branch, take_remote, by, v, None, true)
    }

    /// Fills a working copy just made by [`Repo::new_clone`].
    pub fn clone_parcel(
        &self,
        parcel: &Repo,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<Vec<SyncResult>> {
        let refs = parcel.read_refs()?;
        let others = |b: &String| *b != SEALED && *b != refs.head;
        let tips: BTreeMap<&String, &String> =
            (refs.branches.iter()).filter(|(b, _)| others(b)).collect();
        // All in one go: a repository has thousands of branches after a while,
        // and writing the list of them for each would take longer than all
        // the rest.
        let all: Vec<String> = tips.values().map(|t| t.to_string()).collect();
        let (commits, objects) = parcel.send_all_objects(self, &all)?;
        parcel.send_records(self, &commits)?;
        {
            let _lock = self.lock()?;
            let mut here = self.read_refs()?;
            let new = tips
                .iter()
                .filter(|(b, _)| !here.branches.contains_key(**b));
            let new = new.map(|(b, tip)| Cleared::clone(b, tip)).collect();
            self.move_branches(&mut here, new, by)?;
        }
        let mut out: Vec<SyncResult> = tips
            .into_iter()
            .map(|(b, tip)| SyncResult {
                branch: b.clone(),
                outcome: "created",
                tip: Some(tip.clone()),
                commits: 0,
                objects: 0,
                private: 0,
                private_skipped: 0,
                no_place: 0,
                locked: None,
                notes: Vec::new(),
            })
            .collect();
        if let Some(first) = out.first_mut() {
            (first.commits, first.objects) = (commits.len(), objects);
        }
        if refs.branches.contains_key(&refs.head) {
            out.push(self.pull_opened(parcel, &refs.head, false, by, v, None, false)?);
        }
        Ok(out)
    }

    /// An empty working copy of repository `id` in the new directory `dst`,
    /// on branch `head`, with `remote` remembered.
    pub fn new_clone(dst: &Path, id: &str, head: &str, remote: &str) -> Result<Repo> {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(RepoError::Corrupt(
                "the host sent a bad repository id".into(),
            ));
        }
        check_branch_name(head)?;
        if dst.join(DIR).exists() {
            return Err(RepoError::Setup(format!(
                "{} is already a repository",
                dst.display()
            )));
        }
        let r = Repo::init_clone(dst, id, head)?;
        r.set_host_remote(remote)?;
        Ok(r)
    }

    /// Remembers a host's repository (`sc://...`) as the remote.
    pub fn set_host_remote(&self, url: &str) -> Result<()> {
        self.put("local/remote", url.as_bytes())
    }

    /// The remembered remote, if it is a host's repository.
    pub fn host_remote(&self) -> Option<String> {
        self.remote()
            .map(|p| p.to_string_lossy().into_owned())
            .filter(|s| s.starts_with(crate::remote::SCHEME))
    }

    /// The parcel of a pull into this working copy. Folders on the way are
    /// made and looked at first: a link in place of one would lead it all to
    /// somewhere else.
    pub fn parcel_here(&self, id: &str) -> Result<Repo> {
        self.inner()?.make(INCOMING)?;
        Repo::parcel(&self.parcel_dir(), id, self)
    }

    /// Removes that parcel.
    pub fn drop_parcel(&self) -> Result<()> {
        let inner = self.inner()?;
        inner.at(INCOMING)?;
        fs::remove_dir_all(self.parcel_dir())?;
        Ok(())
    }

    /// Where this working copy keeps a parcel while a pull runs.
    pub fn parcel_dir(&self) -> PathBuf {
        self.dir.join(INCOMING)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T220: a link where a pull keeps what comes in leads nothing elsewhere.
    #[cfg(unix)]
    #[test]
    fn t220_a_pull_follows_no_link_out_of_its_folder() {
        let id = "0123456789abcdef0123456789abcdef";
        let good = b"sc-blob\nhello";
        let take = |p: Repo| -> Result<()> {
            let mut o = p.incoming(&content_hash(good), good.len() as u64)?;
            o.add(good)?;
            o.finish()
        };
        for part in [
            "local",
            "local/incoming",
            "local/incoming/.sc",
            "local/incoming/.sc/objects",
            "local/incoming/.sc/halves",
        ] {
            // What the link leads to is a whole parcel, or empty; and it was
            // put there before the pull, or while it runs.
            for (empty, runs) in [(false, false), (true, false), (false, true), (true, true)] {
                let d = tempfile::tempdir().unwrap();
                let r = Repo::init(&d.path().join("w")).unwrap();
                let out = d.path().join("out");
                let begun = r.parcel_here(id).unwrap();
                begun.inner().unwrap().make(HALVES).unwrap();
                let at = r.dir.join(part);
                fs::rename(&at, &out).unwrap();
                if empty {
                    fs::remove_dir_all(&out).unwrap();
                    fs::create_dir(&out).unwrap();
                }
                std::os::unix::fs::symlink(&out, &at).unwrap();
                let all = || {
                    let mut all = vec![];
                    let mut q = vec![out.clone()];
                    while let Some(p) = q.pop() {
                        if p.is_dir() {
                            q.extend(fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
                        }
                        all.push(p);
                    }
                    all.sort();
                    all
                };
                let before = all();
                let got = match runs {
                    true => take(begun),
                    false => r.parcel_here(id).and_then(take),
                };
                let _ = r.drop_parcel();
                assert_eq!(all(), before, "{part} {empty} {runs}: {got:?}");
            }
        }
    }

    /// T347: each check by itself, since the push after it has its own.
    #[test]
    fn t347_an_object_that_comes_in_wrong_is_not_kept() {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(d.path()).unwrap();
        let id_of = |b: &[u8]| blake3::hash(b).to_hex().to_string();
        let take = |id: &str, total: u64, parts: &[&[u8]]| -> Result<()> {
            let mut o = r.incoming(id, total)?;
            parts.iter().try_for_each(|p| o.add(p))?;
            o.finish()
        };
        let good = b"sc-blob\nhello";
        let says = |e: Result<()>, what: &str| {
            let e = e.unwrap_err().to_string();
            assert!(e.contains(what), "{e}");
        };
        says(take(&id_of(b"other"), 13, &[good]), "does not match its id");
        says(take(&id_of(good), 14, &[good]), "bytes are missing");
        says(take(&id_of(good), 12, &[good]), "more bytes than announced");
        says(
            take(&id_of(good), 13, &[good, b"x"]),
            "more bytes than announced",
        );
        let junk = b"not an object";
        says(take(&id_of(junk), 13, &[junk]), "no kind of object");
        // Refused at its first bytes, not after 64 MB were stored.
        says(
            take(&id_of(good), MAX_NODE + 1, &[b"sc-tree\n12"]),
            "this large",
        );
        says(
            take(&id_of(good), MAX_NODE + 1, &[b"sc-commit\n", b"1"]),
            "this large",
        );
        says(take(&id_of(good), MAX_BLOB + 1, &[]), "no object has");
        says(take("../../../up", 13, &[good]), "no object has");
        assert!(!r.has_object(&id_of(good)) && !r.has_object(&id_of(b"other")));
        let files = |r: &Repo| {
            fs::read_dir(r.dir.join("objects"))
                .unwrap()
                .flat_map(|s| fs::read_dir(s.unwrap().path()).unwrap())
                .count()
        };
        assert_eq!(files(&r), 0, "nothing is left of them");
        // Byte by byte it is the same object.
        let bytes: Vec<&[u8]> = good.chunks(1).collect();
        take(&id_of(good), 13, &bytes).unwrap();
        assert!(r.has_object(&id_of(good)));
    }

    /// T349: a large object goes on where it was, and nothing wrong gets in.
    #[test]
    fn t349_the_beginning_of_a_large_object_is_kept_and_gone_on_with() {
        let d = tempfile::tempdir().unwrap();
        let into = Repo::init(&d.path().join("into")).unwrap();
        let p = Repo::parcel(&d.path().join("p"), into.id(), &into).unwrap();
        let mut all = BLOB_HEAD.to_vec();
        all.extend((0..1_000_000u32).flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes()));
        let (id, total) = (crypto::hex(blake3::hash(&all).as_bytes()), all.len() as u64);
        let halves = || fs::read_dir(d.path().join("p/.sc/halves")).unwrap().count();
        let begin = |bytes: &[u8]| {
            let mut o = p.incoming(&id, total).unwrap();
            bytes.chunks(200_000).for_each(|c| o.add(c).unwrap());
            o
        };
        let go_on = |o: Incoming| {
            let from = o.got();
            let mut o = o.goes_on(from, total).unwrap();
            let rest = &all[from as usize..];
            rest.chunks(200_000).try_for_each(|c| o.add(c))?;
            o.finish()
        };

        // Another connection still writes: two in one file would spoil it.
        let busy = begin(&all[..2_000_000]);
        assert!(p.halves().unwrap().is_empty());
        drop(busy);
        // A shorter one beside it goes, the longer one is taken.
        let (a, b) = (begin(&all[..3_000_000]), begin(&all[..1_500_000]));
        drop((a, b));
        assert_eq!(halves(), 3);
        let mut found = p.halves().unwrap();
        assert_eq!((found.len(), halves()), (1, 1));
        let o = found.remove(&id).unwrap();
        assert_eq!(o.got(), 2_970_000, "a hundredth comes again");
        // Broken again before anything came.
        drop(o);
        let o = p.halves().unwrap().remove(&id).unwrap();
        assert!(p.halves().unwrap().is_empty(), "it is in use");
        go_on(o).unwrap();
        assert!(p.has_object(&id) && halves() == 0);
        assert_eq!(p.object_piece(&id, 0, all.len()).unwrap().1, all);

        // What does not fit is not gone on with, and what was spoiled on the
        // disk meanwhile is found at the end and does not stay.
        fs::remove_file(p.object_path(&id)).unwrap();
        for (more, of) in [(1, total), (0, 1000), (0, MAX_BLOB + 1)] {
            drop(begin(&all[..2_000_000]));
            let o = p.halves().unwrap().remove(&id).unwrap();
            let from = o.got() + more;
            assert!(o.goes_on(from, of).is_none(), "{more} {of}");
        }
        let at = p.halves().unwrap().remove(&id).unwrap().tmp.clone();
        let at = p.dir.join(HALVES).join(at);
        let mut bytes = fs::read(&at).unwrap();
        bytes[1_000_000] ^= 1;
        fs::write(&at, bytes).unwrap();
        let e = go_on(p.halves().unwrap().remove(&id).unwrap());
        assert!(e.unwrap_err().to_string().contains("does not match its id"));
        assert_eq!(halves(), 0);
        assert!(!p.has_object(&id));
    }

    /// T349: a client that comes back while the host still finishes with its
    /// first connection was refused, or cut the end off a whole object.
    #[test]
    fn t349_who_comes_back_at_the_last_byte_neither_fails_nor_spoils_it() {
        let d = tempfile::tempdir().unwrap();
        let into = Repo::init(&d.path().join("into")).unwrap();
        let p = Repo::parcel(&d.path().join("p"), into.id(), &into).unwrap();
        // Four that look at once find the same leftovers.
        let halves = p.dir.join(HALVES);
        fs::create_dir_all(&halves).unwrap();
        for n in 0..500 {
            fs::write(halves.join(format!("{}-{n}", "a".repeat(64))), "x").unwrap();
        }
        std::thread::scope(|s| {
            let look = || drop(p.halves().unwrap());
            (0..4).for_each(|_| drop(s.spawn(look)));
        });
        assert_eq!(fs::read_dir(&halves).unwrap().count(), 0);
        for n in 0..60u8 {
            let mut all = BLOB_HEAD.to_vec();
            all.resize(1_200_000, n);
            let id = blob_id(&all[BLOB_HEAD.len()..]);
            let mut o = p.incoming(&id, all.len() as u64).unwrap();
            o.add(&all).unwrap();
            let over = std::sync::atomic::AtomicBool::new(false);
            std::thread::scope(|s| {
                s.spawn(|| {
                    // Every other one is given up instead.
                    o.wrong = n % 2 == 1;
                    match o.wrong {
                        true => drop(o),
                        false => o.finish().unwrap(),
                    }
                    over.store(true, std::sync::atomic::Ordering::SeqCst);
                });
                let look = || {
                    while !over.load(std::sync::atomic::Ordering::SeqCst) {
                        drop(p.halves().unwrap());
                    }
                };
                let more = [(); 3].map(|()| s.spawn(look));
                look();
                more.into_iter().for_each(|t| t.join().unwrap());
            });
            if n % 2 == 0 {
                assert!(p.object_piece(&id, 0, all.len()).unwrap().1 == all, "{n}");
            }
        }
    }

    /// Whatever a landing or push is stopped at, a commit or directory that is
    /// there has all that is in it: the next push stops looking at it.
    #[test]
    fn t375_what_is_there_after_a_stop_lacks_nothing_beneath_it() {
        let d = tempfile::tempdir().unwrap();
        let by = By {
            person: Some("ada".into()),
            ..By::default()
        };
        let from = Repo::init(&d.path().join("from")).unwrap();
        // One directory in two others, and another one deep down.
        for (n, f) in ["y/same/a", "x/same/a", "x/b/c/d/e", "x/z"]
            .iter()
            .enumerate()
        {
            let p = from.root().join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, if n < 2 { "same" } else { f }).unwrap();
            fs::write(from.root().join(".sc-visibility"), "public **\n").unwrap();
            let o = CommitOpts {
                message: f.to_string(),
                by: by.clone(),
                allow_exposure: true,
                skip_private: false,
            };
            from.commit(&o, None).unwrap();
        }
        let tip = from.head().unwrap().unwrap();
        let all = from
            .outgoing(std::slice::from_ref(&tip), &[])
            .unwrap()
            .objects;
        assert!(all.len() > 15);
        // What came, as every case finds it: made once and copied.
        let sent = d.path().join("sent");
        let none = Repo::init_bare(&d.path().join("none"), Some(from.id())).unwrap();
        let parcel = Repo::parcel(&sent, from.id(), &none).unwrap();
        for id in &all {
            let raw = fs::read(from.object_path(id)).unwrap();
            let mut o = parcel.incoming(id, raw.len() as u64).unwrap();
            o.add(&raw).unwrap();
            o.finish().unwrap();
        }
        let at = BTreeMap::from([("main".to_string(), tip.clone())]);
        parcel.seal_parcel("main", &at).unwrap();
        fn copy(from: &Path, to: &Path) {
            fs::create_dir_all(to).unwrap();
            for e in fs::read_dir(from).unwrap() {
                let e = e.unwrap();
                let to = to.join(e.file_name());
                match e.path().is_dir() {
                    true => copy(&e.path(), &to),
                    false => drop(fs::copy(e.path(), to).unwrap()),
                }
            }
        }
        let case = |net: bool, n: usize, stop: &String| {
            let dir = d.path().join(format!("{net}-{n}"));
            let to = Repo::init_bare(&dir.join("to"), Some(from.id())).unwrap();
            copy(&sent, &dir.join("parcel"));
            let parcel = Repo::parcel(&dir.join("parcel"), from.id(), &to).unwrap();
            // One told to stop leaves nothing there either.
            let told = std::sync::Arc::new(true.into());
            let e = parcel.land_parcel(to.root(), "main", &by, told, None);
            let RepoError::Io(e) = e.unwrap_err() else {
                panic!("something else")
            };
            assert_eq!(e.kind(), io::ErrorKind::Interrupted);
            assert!(all.iter().all(|i| !to.object_path(i).is_file()));
            let go = || match net {
                true => parcel.land_parcel(to.root(), "main", &by, Default::default(), None),
                false => from.push(to.root(), "main", &by, None, None),
            };
            fs::create_dir_all(to.object_path(stop).join("x")).unwrap();
            go().unwrap_err();
            assert!(to.branches().unwrap().is_empty());
            let seen = Repo::open(to.root()).unwrap();
            for id in all.iter().filter(|i| to.object_path(i).is_file()) {
                let beneath = match (seen.read_commit(id), seen.read_tree_node(id)) {
                    (Ok(c), _) => c.parents.into_iter().chain([c.tree]).collect::<Vec<_>>(),
                    (_, Ok(t)) => t.files.into_values().chain(t.dirs.into_values()).collect(),
                    _ => continue,
                };
                for b in beneath {
                    assert!(
                        to.object_path(&b).is_file(),
                        "{net}: {id} without {b}, stopped at {stop}"
                    );
                }
            }
            fs::remove_dir_all(to.object_path(stop)).unwrap();
            assert_eq!(go().unwrap().outcome, "created");
            assert_eq!(Repo::open(to.root()).unwrap().fsck().unwrap(), [""; 0]);
            let (n, bytes) = parcel.brought_into(&to).unwrap();
            if net {
                let size = |i: &String| fs::metadata(to.object_path(i)).unwrap().len();
                assert_eq!((n, bytes), (all.len() as u64, all.iter().map(size).sum()));
            }
        };
        // A few at once: each has a repository of its own.
        let cases: Vec<(bool, usize)> = (0..2 * all.len()).map(|k| (k % 2 == 1, k / 2)).collect();
        std::thread::scope(|s| {
            for part in cases.chunks(cases.len().div_ceil(4)) {
                s.spawn(|| part.iter().for_each(|(net, n)| case(*net, *n, &all[*n])));
            }
        });
    }
}
