//! A copy of everything the host has, on another disk: repositories, database
//! and certificate authority. The host is the only home of what is in it, so
//! this is what is left when its disk is not.
//!
//! The place looks like this. A file gets its name only when it is whole and
//! on the disk, and a moment's file is written last, so whatever stops a
//! backup, every moment that is there can be put back.
//! ```text
//! sc-host-backup.json     whose backup this is
//! moments/<time>-<hash>.json   what there was then: every file, by its hash
//! files/<hash>            the contents of those files, each once
//! repositories/<n>/<id>   the objects of a repository, which never change
//! ```

use crate::backup::{self, Keep};
use crate::clock::{now_ms, stamp};
use crate::dir::{self, DataDir, RESTORING, Use, free_space, sync_dir};
use crate::error::DbError;
use crate::{places, setup};
use sc::crypto::hex;
use sc::repo::{DIR, Repo, RepoError, ids_in};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

type Result<T> = std::result::Result<T, DbError>;

const MARKER: &str = "sc-host-backup.json";
const MOMENTS: &str = "moments";
const FILES: &str = "files";
const OBJECTS: &str = "repositories";
const TMP: &str = ".tmp-";
/// In the data directory: which host this is, and its last whole backup.
const OWN: &str = "backup.json";
/// What `setup` made. A host may have none of it.
const SET_UP: [&str; 5] = [
    "host.json",
    "tls/ca.key",
    "tls/ca.pem",
    "tls/host.key",
    "tls/host.pem",
];
/// In the marker of a data directory that is being filled.
pub(crate) const FILLING: &str = "a whole backup is being put back";
/// The largest file with a moment, or with a repository's list, that is read.
const MAX_LIST: u64 = 1 << 30;
/// Copies at once. They wait for the disk most of the time.
const HANDS: usize = 8;
/// Left free where a backup is written.
const SPARE: u64 = 64 << 20;

/// A file by its contents.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Kept {
    blake3: String,
    bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Database {
    /// The name it had in `backups/`, which says when it was made.
    name: String,
    file: Kept,
    note: Kept,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Repository {
    /// When this was copied; earlier than the rest if it could not be since.
    at: i64,
    /// What is in `.sc` besides the objects.
    files: BTreeMap<String, Kept>,
    /// How many objects it had.
    objects: u64,
    /// Their ids, sorted, 32 bytes each.
    list: Kept,
}

/// Everything there was at one moment. The database is the oldest part of
/// it: what it says was pushed is in the repositories.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Moment {
    format: u32,
    host: String,
    at: i64,
    database: Database,
    files: BTreeMap<String, Kept>,
    repositories: BTreeMap<i64, Repository>,
    problems: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Marker {
    format: u32,
    host: String,
}

/// What a host remembers of its own backups.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Own {
    /// A random name for this host, so that two never share a place.
    pub host: String,
    /// When the last whole backup without a problem was made, in ms.
    #[serde(default)]
    pub at: Option<i64>,
    /// Where.
    #[serde(default)]
    pub to: Option<PathBuf>,
}

/// What a backup did.
#[derive(Debug, Serialize)]
pub struct Made {
    /// The moment it kept.
    pub moment: String,
    /// Repositories in it.
    pub repositories: usize,
    /// Objects that were not there yet.
    pub new_objects: usize,
    /// Bytes written.
    pub bytes: u64,
    /// What could not be copied. The rest was.
    pub problems: Vec<String>,
    /// The place is on the disk that holds the data.
    pub same_disk: bool,
}

/// What a restore or its rehearsal found.
#[derive(Debug, Serialize)]
pub struct Back {
    /// The moment.
    pub moment: String,
    /// When it was, in ms.
    pub at: i64,
    /// Repositories in it.
    pub repositories: usize,
    /// Tokens that work.
    pub tokens: u64,
    /// What is damaged or missing.
    pub problems: Vec<String>,
}

fn unsafe_(what: String) -> DbError {
    DbError::Unsafe(what)
}

fn of_io(e: io::Error) -> DbError {
    match e.kind() {
        io::ErrorKind::InvalidData => DbError::Broken(e.to_string()),
        io::ErrorKind::StorageFull => DbError::Full,
        _ => e.into(),
    }
}

fn of_repo(e: RepoError) -> DbError {
    match e {
        RepoError::Io(e) => of_io(e),
        RepoError::Locked(p) => DbError::InUse(format!("{} is locked", p.display())),
        e => DbError::Broken(e.to_string()),
    }
}

/// Work on many files, some at a time, in order.
fn each<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let work = || {
        let mut out = Vec::new();
        while let i = next.fetch_add(1, Relaxed)
            && let Some(t) = items.get(i)
        {
            out.push((i, f(t)));
        }
        out
    };
    let mut done: Vec<(usize, R)> = std::thread::scope(|s| {
        let hands: Vec<_> = (0..HANDS.min(items.len())).map(|_| s.spawn(work)).collect();
        hands
            .into_iter()
            .flat_map(|h| h.join().expect("a copying thread panicked"))
            .collect()
    });
    done.sort_unstable_by_key(|d| d.0);
    done.into_iter().map(|d| d.1).collect()
}

fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Where contents with this hash lie in `dir`. Some file systems get slow
/// with very many names in one directory.
fn by_hash(dir: &Path, hash: &str) -> PathBuf {
    dir.join(&hash[..2]).join(&hash[2..])
}

fn random(n: usize) -> io::Result<String> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|_| io::Error::other("random failed"))?;
    Ok(hex(&b))
}

/// What is read does not work, which says nothing about where it is copied to.
fn unreadable(p: &Path, why: impl std::fmt::Display) -> io::Error {
    let why = format!("{} cannot be read: {why}", p.display());
    io::Error::new(io::ErrorKind::InvalidData, why)
}

fn open_plain(p: &Path) -> io::Result<File> {
    let kind = fs::symlink_metadata(p).map_err(|e| unreadable(p, e))?;
    if !kind.file_type().is_file() {
        return Err(unreadable(p, "it is no plain file"));
    }
    File::open(p).map_err(|e| unreadable(p, e))
}

/// Copies all of `from`, or only reads it. Says what it was.
fn pour(p: &Path, from: &mut File, mut to: Option<&mut File>) -> io::Result<Kept> {
    let (mut h, mut bytes) = (blake3::Hasher::new(), 0);
    let mut buf = vec![0u8; 256 << 10];
    loop {
        let n = from.read(&mut buf).map_err(|e| unreadable(p, e))?;
        if n == 0 {
            let blake3 = h.finalize().to_hex().to_string();
            return Ok(Kept { blake3, bytes });
        }
        h.update(&buf[..n]);
        bytes += n as u64;
        if let Some(t) = to.as_mut() {
            t.write_all(&buf[..n])?;
        }
    }
}

/// A copy that has not got its name yet. Dropped, it is gone.
struct Unnamed {
    tmp: PathBuf,
    file: Option<File>,
    to: PathBuf,
}

impl Unnamed {
    /// In the directory where it will be, which is made if need be.
    fn new(to: PathBuf) -> io::Result<Unnamed> {
        let dir = to.parent().unwrap_or(Path::new("."));
        dir::private_dir(dir)?;
        let tmp = dir.join(format!("{TMP}{}", random(8)?));
        let file = Some(dir::new_private_file(&tmp)?);
        Ok(Unnamed { tmp, file, to })
    }

    /// Flushed first, so that a file with its name is whole. The directory is
    /// flushed by the caller, once for many.
    fn name(mut self) -> io::Result<()> {
        if let Some(f) = self.file.take() {
            f.sync_all()?;
        }
        fs::rename(&self.tmp, &self.to)
    }
}

impl Drop for Unnamed {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.tmp);
    }
}

/// Copies `from`, which must have this hash.
fn copy(from: &Path, hash: &str, to: PathBuf) -> Result<u64> {
    let copied = || {
        let mut source = open_plain(from)?;
        let mut new = Unnamed::new(to)?;
        let was = pour(from, &mut source, new.file.as_mut())?;
        if was.blake3 != hash {
            return Err(unreadable(from, "it is not what it was"));
        }
        new.name()?;
        Ok(was.bytes)
    };
    copied().map_err(of_io)
}

/// Makes names in these directories last, and the directories themselves.
fn settle(top: &Path, dirs: impl IntoIterator<Item = PathBuf>) -> Result<()> {
    let mut all: BTreeSet<PathBuf> = BTreeSet::new();
    for d in dirs {
        for up in d.ancestors().take_while(|a| a.starts_with(top)) {
            if !all.insert(up.to_path_buf()) {
                break;
            }
        }
    }
    for d in all {
        match sync_dir(&d) {
            // Some network drives have no such call.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) => {}
            other => other?,
        }
    }
    Ok(())
}

fn parent(p: &Path) -> PathBuf {
    p.parent().unwrap_or(p).to_path_buf()
}

fn json<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec_pretty(v).map_err(|e| io::Error::other(e).into())
}

fn read_small(p: &Path) -> Result<Option<Vec<u8>>> {
    if dir::plain_file(p)?.is_none() {
        return Ok(None);
    }
    let mut raw = Vec::new();
    File::open(p)?.take(MAX_LIST + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_LIST {
        return Err(DbError::Broken(format!("{} is too large", p.display())));
    }
    Ok(Some(raw))
}

/// What this host knows of its backups; `None` before the first.
pub fn own(d: &DataDir) -> Result<Option<Own>> {
    let p = d.root().join(OWN);
    let Some(raw) = read_small(&p)? else {
        return Ok(None);
    };
    serde_json::from_slice::<Own>(&raw)
        .ok()
        .filter(|o| o.host.len() == 32 && o.host.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(Some)
        .ok_or_else(|| {
            unsafe_(format!(
                "{} does not read: delete it, and give the next backup a new place",
                p.display()
            ))
        })
}

/// The place of a host's backups, held by this program alone.
struct Place {
    root: PathBuf,
    _alone: sc::lockfile::Held,
}

/// When a moment was, if `name` is one: `<time>-<16 of its hash>.json`.
fn moment_at(name: &str) -> Option<&str> {
    let (at, hash) = name.strip_suffix(".json")?.split_once('-')?;
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let ok = name.is_ascii()
        && at.len() == 16
        && digits(&at[..8])
        && &at[8..9] == "T"
        && digits(&at[9..15])
        && at.ends_with('Z')
        && hash.len() == 16
        && hash.bytes().all(|b| b.is_ascii_hexdigit());
    ok.then_some(at)
}

impl Place {
    /// The place `at`, for host `own`. A new one is made only where nothing
    /// is, and not where this host's last backup should be: then a disk is
    /// missing, and the backup would go to what lies under it.
    fn for_backup(d: &DataDir, at: &Path, own: &Own, anew: bool) -> Result<Place> {
        let there = at.is_dir();
        let gone = || {
            unsafe_(format!(
                "the backup that was in {} is not there: is its disk attached? To begin a new one there, add --anew",
                at.display()
            ))
        };
        let was_here = own.to.as_deref() == Some(at) && !anew;
        if !there && was_here {
            return Err(gone());
        }
        let root = dir::elsewhere(at, true)?;
        if root.starts_with(d.root()) || d.root().starts_with(&root) {
            return Err(unsafe_(format!(
                "{} and the data directory are inside one another: a backup belongs on another disk",
                root.display()
            )));
        }
        let marker = root.join(MARKER);
        if dir::plain_file(&marker)?.is_none() {
            if was_here {
                return Err(gone());
            }
            let foreign = fs::read_dir(&root)?.find_map(|e| {
                let n = e.ok()?.file_name();
                (n != "lost+found" && n != backup::LOCK).then_some(n)
            });
            if let Some(n) = foreign {
                return Err(unsafe_(format!(
                    "{} has other things in it ({}): name an empty directory",
                    root.display(),
                    n.to_string_lossy()
                )));
            }
        }
        let p = Place {
            _alone: backup::only_one(&root)?,
            root,
        };
        if dir::plain_file(&marker)?.is_none() {
            let m = Marker {
                format: 1,
                host: own.host.clone(),
            };
            let mut new = Unnamed::new(marker)?;
            if let Some(f) = &mut new.file {
                f.write_all(&json(&m)?)?;
            }
            new.name()?;
            settle(&p.root, [p.root.clone()])?;
        } else if p.host()? != own.host {
            return Err(unsafe_(format!(
                "{} has the backup of another host: name another directory",
                p.root.display()
            )));
        }
        Ok(p)
    }

    /// The place `at`, to read from.
    fn to_read(at: &Path) -> Result<Place> {
        let root = dir::elsewhere(at, false)?;
        if dir::plain_file(&root.join(MARKER))?.is_none() {
            return Err(unsafe_(format!(
                "{} is no backup of a host ({MARKER} is not in it)",
                root.display()
            )));
        }
        let p = Place {
            _alone: backup::only_one(&root)?,
            root,
        };
        p.host()?;
        Ok(p)
    }

    fn host(&self) -> Result<String> {
        let p = self.root.join(MARKER);
        let raw = read_small(&p)?.unwrap_or_default();
        let m: Marker = serde_json::from_slice(&raw)
            .map_err(|_| unsafe_(format!("{} does not read", p.display())))?;
        if m.format != 1 {
            return Err(unsafe_(format!(
                "{} was made by a newer sc-host",
                self.root.display()
            )));
        }
        Ok(m.host)
    }

    fn files(&self) -> PathBuf {
        self.root.join(FILES)
    }

    fn objects(&self, repository: i64) -> PathBuf {
        self.root.join(OBJECTS).join(repository.to_string())
    }

    /// Names of all moments, newest first.
    fn moments(&self) -> Result<Vec<String>> {
        let mut all = Vec::new();
        match fs::read_dir(self.root.join(MOMENTS)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            Ok(l) => {
                for e in l {
                    let name = e?.file_name().to_string_lossy().into_owned();
                    if moment_at(&name).is_some() {
                        all.push(name);
                    }
                }
            }
        }
        all.sort_unstable_by(|a, b| b.cmp(a));
        Ok(all)
    }

    fn moment(&self, name: &str) -> Result<Moment> {
        let p = self.root.join(MOMENTS).join(name);
        let raw = read_small(&p)?
            .ok_or_else(|| unsafe_(format!("there is no {name} in {}", self.root.display())))?;
        let bad = |why: &str| DbError::Broken(format!("{}: {why}", p.display()));
        let hash = blake3::hash(&raw).to_hex();
        let host = self.host()?;
        if !name.ends_with(&format!("-{}.json", &hash[..16])) {
            return Err(bad("it is not what was written"));
        }
        let m: Moment = serde_json::from_slice(&raw).map_err(|_| bad("it does not read"))?;
        if m.format != 1 {
            return Err(unsafe_(format!(
                "{} was made by a newer sc-host",
                p.display()
            )));
        }
        if m.host != host {
            return Err(bad("it is of another host"));
        }
        // Names become paths: none may lead elsewhere.
        let plain = |p: &str| {
            p.split('/')
                .all(|part| !matches!(part, "" | "." | "..") && !part.contains(['\\', ':', '\0']))
        };
        let named = m.files.keys().all(|f| SET_UP.contains(&f.as_str()))
            && m.repositories.iter().all(|(n, r)| {
                *n > 0
                    && r.files
                        .keys()
                        .all(|f| plain(f) && !f.starts_with("objects/"))
            })
            && backup::is_ours(&m.database.name);
        if !named || !m.kept().all(|k| is_hash(&k.blake3)) {
            return Err(bad("it names what no backup has"));
        }
        Ok(m)
    }

    /// Keeps `from` as it is now. With `None` it was there already.
    fn keep(&self, from: &Path) -> io::Result<(Kept, Option<Unnamed>)> {
        let mut f = open_plain(from)?;
        let k = pour(from, &mut f, None)?;
        if by_hash(&self.files(), &k.blake3).is_file() {
            return Ok((k, None));
        }
        f.rewind()?;
        let mut new = Unnamed::new(self.files().join(format!("{TMP}x")))?;
        let k = pour(from, &mut f, new.file.as_mut())?;
        new.to = by_hash(&self.files(), &k.blake3);
        Ok((k, Some(new)))
    }

    fn keep_bytes(&self, data: &[u8]) -> Result<(Kept, Option<Unnamed>)> {
        let blake3 = blake3::hash(data).to_hex().to_string();
        let to = by_hash(&self.files(), &blake3);
        let new = if to.is_file() {
            None
        } else {
            let mut new = Unnamed::new(to)?;
            if let Some(f) = &mut new.file {
                f.write_all(data)?;
            }
            Some(new)
        };
        let bytes = data.len() as u64;
        Ok((Kept { blake3, bytes }, new))
    }

    /// Names what was kept.
    fn name(&self, new: Vec<Unnamed>) -> Result<()> {
        let dirs: Vec<PathBuf> = new.iter().map(|u| parent(&u.to)).collect();
        let new: Vec<std::sync::Mutex<Option<Unnamed>>> = new
            .into_iter()
            .map(|u| std::sync::Mutex::new(Some(u)))
            .collect();
        for done in each(&new, |u| {
            let u = u.lock().ok().and_then(|mut u| u.take());
            u.map_or(Ok(()), |u| {
                dir::private_dir(&parent(&u.to))?;
                u.name()
            })
        }) {
            done?;
        }
        settle(&self.root, dirs)
    }

    /// Copies what repository `n` has and this place does not.
    fn take(&self, n: i64, at: &Path, made: &mut Made) -> Result<Repository> {
        let when = now_ms();
        let repo = Repo::open(at).map_err(of_repo)?;
        let mut files = BTreeMap::new();
        let mut new = Vec::new();
        repo.at_one_moment(|all| {
            for (name, path) in all {
                let (k, u) = self.keep(path)?;
                files.insert(name.clone(), k);
                new.extend(u);
            }
            Ok(())
        })
        .map_err(of_repo)?;
        step("read", at);
        // The objects after what names them: see `Repo::object_ids`.
        let ids = repo.object_ids().map_err(of_repo)?;
        let to = self.objects(n);
        dir::private_dir(&to)?;
        let have: HashSet<String> = ids_in(&to).map_err(of_repo)?.into_iter().collect();
        let missing: Vec<&String> = ids.iter().filter(|i| !have.contains(*i)).collect();
        let source = |id: &str| repo.object_file(id).map_err(of_repo);
        let bytes: u64 = missing
            .iter()
            .filter_map(|id| fs::metadata(source(id).ok()?).ok())
            .map(|m| m.len())
            .sum();
        if free_space(&self.root)? < bytes.saturating_add(SPARE) {
            return Err(DbError::Full);
        }
        let mut lost = HashSet::new();
        for (id, done) in missing.iter().zip(each(&missing, |id| {
            copy(&source(id)?, id, by_hash(&to, id))
        })) {
            match done {
                Ok(n) => {
                    made.bytes += n;
                    made.new_objects += 1;
                }
                // The disk that is written to, or this one, does not work.
                Err(e @ (DbError::Full | DbError::Io(_))) => return Err(e),
                Err(_) => {
                    made.problems.push(format!(
                        "repository {n}: object {id} is damaged here and was not copied"
                    ));
                    lost.insert(id.as_str());
                }
            }
        }
        settle(
            &self.root,
            missing.iter().map(|id| parent(&by_hash(&to, id))),
        )?;
        let mut list = Vec::with_capacity(ids.len() * 32);
        for id in ids.iter().filter(|i| !lost.contains(i.as_str())) {
            list.extend(sc::crypto::unhex(id).unwrap_or_default());
        }
        let (list, u) = self.keep_bytes(&list)?;
        new.extend(u);
        for u in &new {
            made.bytes += fs::metadata(&u.tmp).map_or(0, |m| m.len());
        }
        self.name(new)?;
        Ok(Repository {
            at: when,
            files,
            objects: (ids.len() - lost.len()) as u64,
            list,
        })
    }

    /// Removes the moments `keep` does not name, then the files that no
    /// moment has any more, and what a killed backup left.
    fn thin_out(&self, keep: Keep) -> Result<Vec<String>> {
        let all = self.moments()?;
        let named: Vec<(&str, &str)> = all
            .iter()
            .filter_map(|n| Some((n.as_str(), moment_at(n)?)))
            .collect();
        let stay = backup::staying(&named, keep);
        for (name, _) in named.iter().filter(|(n, _)| !stay.contains(n)) {
            fs::remove_file(self.root.join(MOMENTS).join(name))?;
        }
        settle(&self.root, [self.root.join(MOMENTS)])?;
        step("thinned", &self.root);
        let mut used: HashSet<String> = HashSet::new();
        let mut problems = Vec::new();
        for name in &stay {
            match self.moment(name) {
                Ok(m) => used.extend(m.kept().map(|k| k.blake3.clone())),
                Err(e) => problems.push(format!("an earlier backup is damaged, delete it: {e}")),
            }
        }
        // One that does not read may name anything: then nothing goes.
        self.sweep(&self.files(), |hash| {
            problems.is_empty() && !used.contains(hash)
        })?;
        for r in fs::read_dir(self.root.join(OBJECTS)).into_iter().flatten() {
            self.sweep(&r?.path(), |_| false)?;
        }
        Ok(problems)
    }

    /// Removes unfinished files from `dir` and those `gone` says.
    fn sweep(&self, dir: &Path, gone: impl Fn(&str) -> bool) -> Result<()> {
        for shard in fs::read_dir(dir)? {
            let shard = shard?;
            let first = shard.file_name().to_string_lossy().into_owned();
            if first.starts_with(TMP) {
                fs::remove_file(shard.path())?;
            } else if first.len() == 2 && shard.file_type()?.is_dir() {
                for f in fs::read_dir(shard.path())? {
                    let f = f?;
                    let name = f.file_name().to_string_lossy().into_owned();
                    let hash = format!("{first}{name}");
                    if name.starts_with(TMP) || (is_hash(&hash) && gone(&hash)) {
                        fs::remove_file(f.path())?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Puts a kept file at `to`.
    fn give(&self, k: &Kept, to: PathBuf) -> Result<()> {
        copy(&by_hash(&self.files(), &k.blake3), &k.blake3, to).map(|_| ())
    }

    /// The ids of the objects a repository had.
    fn ids(&self, r: &Repository) -> Result<Vec<String>> {
        let p = by_hash(&self.files(), &r.list.blake3);
        let raw = read_small(&p)?.unwrap_or_default();
        if blake3::hash(&raw).to_hex().as_str() != r.list.blake3 || raw.len() % 32 != 0 {
            return Err(DbError::Broken(format!(
                "{} is not what it was",
                p.display()
            )));
        }
        Ok(raw.chunks(32).map(hex).collect())
    }
}

impl Moment {
    fn kept(&self) -> impl Iterator<Item = &Kept> {
        let of = self
            .repositories
            .values()
            .flat_map(|r| r.files.values().chain([&r.list]));
        self.files
            .values()
            .chain([&self.database.file, &self.database.note])
            .chain(of)
    }
}

/// Whether both are on one disk, where that can be told.
fn same_disk(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        matches!((fs::metadata(a), fs::metadata(b)), (Ok(a), Ok(b)) if a.dev() == b.dev())
    }
    #[cfg(not(unix))]
    {
        // The first part is the drive.
        a.components().next() == b.components().next()
    }
}

/// Copies everything in `d` to `at`, also while the host runs. What is there
/// from earlier is not copied again. `anew`: begin there although this host's
/// last backup should be there and is not.
pub fn backup(d: &DataDir, at: &Path, keep: Keep, anew: bool) -> Result<Made> {
    let mut own = match own(d)? {
        Some(o) => o,
        None => {
            // Saved before a place knows it.
            let o = Own {
                host: random(16)?,
                ..Own::default()
            };
            setup::put(&d.root().join(OWN), &json(&o)?)?;
            o
        }
    };
    let place = Place::for_backup(d, at, &own, anew)?;
    let mut made = Made {
        moment: String::new(),
        repositories: 0,
        new_objects: 0,
        bytes: 0,
        problems: Vec::new(),
        same_disk: same_disk(d.root(), &place.root),
    };
    let now = now_ms();
    let last = place.moments()?.iter().find_map(|n| place.moment(n).ok());
    // Names go by the second, and the clock may have been set back: the
    // newest one always has the latest name.
    let when = last.as_ref().map_or(now, |l| now.max(l.at + 1000));
    // The database first. A push that ends meanwhile is then in a repository
    // and not in the database, never the other way round.
    let db = backup::backup(d, Keep::default())?;
    let mut new = Vec::new();
    let mut take = |p: &Path| -> Result<Kept> {
        let (k, u) = place.keep(p)?;
        if u.is_some() {
            made.bytes += k.bytes;
        }
        new.extend(u);
        Ok(k)
    };
    if free_space(&place.root)? < fs::metadata(&db)?.len().saturating_add(SPARE) {
        return Err(DbError::Full);
    }
    let database = Database {
        name: db
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        file: take(&db)?,
        note: take(&backup::note_of(&db))?,
    };
    let mut files = BTreeMap::new();
    for f in SET_UP {
        let p = d.root().join(f);
        if dir::plain_file(&p)?.is_some() {
            files.insert(f.to_string(), take(&p)?);
        }
    }
    place.name(new)?;
    step("database", &place.root);
    let all = places::all(d)?;
    let mut here: BTreeSet<i64> = BTreeSet::new();
    for e in fs::read_dir(&all)? {
        here.extend(e?.file_name().to_str().and_then(|n| n.parse::<i64>().ok()));
    }
    let before = last.map(|m| m.repositories).unwrap_or_default();
    let mut repositories = BTreeMap::new();
    for n in here
        .iter()
        .chain(before.keys())
        .copied()
        .collect::<BTreeSet<_>>()
    {
        let taken = if here.contains(&n) {
            place.take(n, &all.join(n.to_string()), &mut made)
        } else {
            Err(DbError::Broken("it is gone".into()))
        };
        match taken {
            Ok(r) => {
                repositories.insert(n, r);
            }
            Err(DbError::Broken(why)) => {
                // One bad repository must not end the backups of the others,
                // nor push its last good copy out.
                let old = before.get(&n);
                made.problems.push(format!(
                    "repository {n} could not be copied: {why}{}",
                    old.map_or(String::new(), |o| format!(
                        " (its copy from {} stays)",
                        stamp(o.at)
                    ))
                ));
                repositories.extend(old.map(|o| (n, o.clone())));
            }
            Err(e) => return Err(e),
        }
        step("repository", &place.root);
    }
    made.repositories = repositories.len();
    let m = Moment {
        format: 1,
        host: own.host.clone(),
        at: when,
        database,
        files,
        repositories,
        problems: made.problems.clone(),
    };
    let raw = json(&m)?;
    let hash = blake3::hash(&raw).to_hex();
    made.moment = format!("{}-{}.json", stamp(when), &hash[..16]);
    let mut new = Unnamed::new(place.root.join(MOMENTS).join(&made.moment))?;
    if let Some(f) = &mut new.file {
        f.write_all(&raw)?;
    }
    step("before the moment", &place.root);
    new.name()?;
    settle(&place.root, [place.root.join(MOMENTS)])?;
    step("moment", &place.root);
    if made.problems.is_empty() {
        own.at = Some(now);
    }
    own.to = Some(at.to_path_buf());
    setup::put(&d.root().join(OWN), &json(&own)?)?;
    // Only after the new one is there.
    made.problems.extend(place.thin_out(keep)?);
    Ok(made)
}

/// A place at which the tests stop a backup or restore.
#[cfg(not(test))]
fn step(_name: &str, _at: &Path) {}
#[cfg(test)]
use tests::step;

/// The moments in the backup `at`, newest first.
pub fn moments(at: &Path) -> Result<Vec<String>> {
    Place::to_read(at)?.moments()
}

fn choose(place: &Place, which: Option<&str>) -> Result<(String, Moment)> {
    let all = place.moments()?;
    let name = match which {
        None => all.first(),
        Some(w) => all
            .iter()
            .find(|n| n.as_str() == w || moment_at(n) == Some(w)),
    }
    .ok_or_else(|| match which {
        None => unsafe_(format!("{} has no finished backup", place.root.display())),
        Some(w) => unsafe_(format!(
            "there is no backup {w:?}; the ones there are: {}",
            all.join(", ")
        )),
    })?;
    Ok((name.clone(), place.moment(name)?))
}

/// What is wrong with a repository put together from `.sc` in `at` and the
/// objects in `objects`, which must have all of `ids`.
fn look(at: &Path, objects: Option<&Path>, ids: &[String]) -> Result<Vec<String>> {
    let repo = Repo::open(at).map_err(of_repo)?;
    let mut have: HashSet<String> = repo.object_ids().map_err(of_repo)?.into_iter().collect();
    let repo = match objects {
        Some(o) => {
            have.extend(ids_in(o).map_err(of_repo)?);
            repo.with_objects_of(o)
        }
        None => repo,
    };
    let mut bad = repo.fsck().map_err(of_repo)?;
    bad.extend(repo.audit().map_err(of_repo)?.problems);
    bad.extend(
        ids.iter()
            .filter(|i| !have.contains(*i))
            .map(|i| format!("object {i} is missing")),
    );
    Ok(bad)
}

/// Reads all of a backup and puts it together for a trial, without keeping a
/// second copy of the objects.
pub fn check(from: &Path, which: Option<&str>) -> Result<Back> {
    let place = Place::to_read(from)?;
    let (name, m) = choose(&place, which)?;
    let mut problems = m.problems.clone();
    let scratch = Scratch(place.root.join(format!(".rehearsal-{}", random(8)?)));
    dir::private_dir(&scratch.0)?;
    let trial = |k: &Kept, name: &str| place.give(k, scratch.0.join(name));
    let mut tried = |r: Result<()>| {
        if let Err(e) = r {
            problems.push(e.to_string());
        }
    };
    let db = scratch.0.join(&m.database.name);
    tried(
        trial(&m.database.file, &m.database.name)
            .and_then(|()| trial(&m.database.note, &format!("{}.json", m.database.name)))
            .and_then(|()| backup::check(&db).map(|_| ())),
    );
    for (f, k) in &m.files {
        tried(trial(k, &f.replace('/', "-")));
    }
    for (n, r) in &m.repositories {
        let at = scratch.0.join(n.to_string());
        let found =
            put_together(&place, r, &at).and_then(|ids| look(&at, Some(&place.objects(*n)), &ids));
        match found {
            Ok(bad) => problems.extend(bad.iter().map(|b| format!("repository {n}: {b}"))),
            Err(e) => problems.push(format!("repository {n}: {e}")),
        }
        let _ = fs::remove_dir_all(&at);
    }
    Ok(Back {
        moment: name,
        at: m.at,
        repositories: m.repositories.len(),
        tokens: 0,
        problems,
    })
}

/// A directory of its own that goes away again.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes everything of a repository but its objects to `at`; returns the ids
/// of those.
fn put_together(place: &Place, r: &Repository, at: &Path) -> Result<Vec<String>> {
    let sc = at.join(DIR);
    for d in ["objects", "local"] {
        dir::private_dir(&sc.join(d))?;
    }
    let files: Vec<(&String, &Kept)> = r.files.iter().collect();
    for done in each(&files, |(name, k)| place.give(k, sc.join(name))) {
        done?;
    }
    settle(at, r.files.keys().map(|f| parent(&sc.join(f))))?;
    place.ids(r)
}

/// Fills the empty data directory `data` with a backup. Stopped, it is run
/// again; until it is done no host starts there. `keep_tokens` as for
/// [`backup::restore`]: only the machine that is gone knew which rights were
/// taken away since.
pub fn restore(data: &Path, from: &Path, which: Option<&str>, keep_tokens: bool) -> Result<Back> {
    let place = Place::to_read(from)?;
    let (name, m) = choose(&place, which)?;
    let d = DataDir::open(data, Use::Alone)?;
    let marker = d.root().join(RESTORING);
    let begun = read_small(&marker)?.is_some_and(|t| t.starts_with(FILLING.as_bytes()));
    if !begun {
        let there = fs::read_dir(d.root())?.find_map(|e| {
            let n = e.ok()?.file_name().to_string_lossy().into_owned();
            (!["lost+found", "host.lock", "use.lock"].contains(&n.as_str())).then_some(n)
        });
        if let Some(n) = there {
            return Err(unsafe_(format!(
                "{} is not empty ({n}): a whole backup goes into an empty data directory, before `sc-host setup`. For the database alone: `sc-host db restore`",
                d.root().display()
            )));
        }
        let mut f = dir::new_private_file(&marker)?;
        f.write_all(format!("{FILLING}. If it stopped, run it again.\n").as_bytes())?;
        f.sync_all()?;
        sync_dir(d.root())?;
    }
    step("begun", d.root());
    let mut lists = Vec::new();
    let mut bytes: u64 = m.kept().map(|k| k.bytes).sum();
    for (n, r) in &m.repositories {
        let ids = place.ids(r)?;
        let from = place.objects(*n);
        let sizes = each(&ids, |i| {
            fs::metadata(by_hash(&from, i)).map_or(0, |m| m.len())
        });
        bytes += sizes.iter().sum::<u64>();
        lists.push((*n, r, ids));
    }
    if free_space(d.root())? < bytes.saturating_add(SPARE) {
        return Err(DbError::Full);
    }
    let mut problems = m.problems.clone();
    for (f, k) in &m.files {
        place.give(k, d.root().join(f))?;
        settle(d.root(), [parent(&d.root().join(f))])?;
    }
    let all = places::all(&d)?;
    for (n, r, ids) in lists {
        let at = all.join(n.to_string());
        put_together(&place, r, &at)?;
        let (from, to) = (place.objects(n), at.join(DIR).join("objects"));
        let copied = each(&ids, |i| {
            let to = by_hash(&to, i);
            if to.is_file() {
                return Ok(0); // from a restore that stopped; it had its name
            }
            copy(&by_hash(&from, i), i, to)
        });
        for e in copied.into_iter().filter_map(std::result::Result::err) {
            match e {
                // `look` names what is not there.
                DbError::Broken(_) => {}
                e => return Err(e),
            }
        }
        settle(&all, ids.iter().map(|i| parent(&by_hash(&to, i))))?;
        let bad = look(&at, None, &ids)?;
        problems.extend(bad.iter().map(|b| format!("repository {n}: {b}")));
        step("repository", &at);
    }
    // The same host goes on, and with the same place.
    let own = Own {
        host: m.host.clone(),
        ..Own::default()
    };
    setup::put(&d.root().join(OWN), &json(&own)?)?;
    let db = d.sub(backup::BACKUPS)?.join(&m.database.name);
    place.give(&m.database.file, db.clone())?;
    place.give(&m.database.note, backup::note_of(&db))?;
    settle(d.root(), [parent(&db)])?;
    // Last, for without a database no host has anything.
    let tokens = backup::first_database(&d, &db, keep_tokens)?;
    Ok(Back {
        moment: name,
        at: m.at,
        repositories: m.repositories.len(),
        tokens,
        problems,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts;
    use crate::db::{Db, Settings};
    use crate::dir::tests::data as patient;
    use sc::repo::{By, CommitOpts};
    use std::cell::RefCell;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::time::Duration;

    type Hook = Box<dyn FnMut(&str)>;
    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(super) fn step(name: &str, _at: &Path) {
        HOOK.with_borrow_mut(|h| {
            if let Some(h) = h {
                h(name);
            }
        });
    }

    /// Does `f` and stops it at its step number `n`; the name of that step, or
    /// `None` if it came to its end before.
    fn stopped_at<T>(n: usize, f: impl FnOnce() -> Result<T>) -> Option<String> {
        let mut left = n;
        HOOK.set(Some(Box::new(move |name| {
            if left == 0 {
                std::panic::resume_unwind(Box::new(name.to_string()));
            }
            left -= 1;
        })));
        let out = catch_unwind(AssertUnwindSafe(|| f().map(|_| ())));
        HOOK.set(None);
        match out {
            Ok(done) => {
                done.unwrap();
                None
            }
            Err(at) => Some(*at.downcast::<String>().unwrap()),
        }
    }

    const LAST: Keep = Keep {
        last: 1,
        days: 0,
        weeks: 0,
    };

    struct World {
        _t: tempfile::TempDir,
        root: PathBuf,
        data: PathBuf,
        to: PathBuf,
    }

    fn by() -> By {
        By {
            person: Some("ada".into()),
            ..By::default()
        }
    }

    impl World {
        /// A host that was set up, with two repositories of one commit each.
        fn new() -> World {
            let t = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(t.path()).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let w = World {
                _t: t,
                data: root.join("data"),
                to: root.join("disk"),
                root,
            };
            let d = patient(&w.data, Use::Host);
            let about = setup::About {
                name: "studio".into(),
                at: vec!["host.example".into()],
            };
            setup::set_up(&d, &about, now_ms()).unwrap();
            let db = Db::open(&d, Settings::default()).unwrap();
            db.write("people", Duration::from_secs(30), |tx| {
                accounts::add_account(tx, "ada", None, true, 1 << 30)?;
                accounts::add_repository(tx, "game", 1 << 30)?;
                accounts::add_repository(tx, "tools", 1 << 30)?;
                accounts::make_token(tx, &accounts::Token::random()?, "ada", "", None, &[])
            })
            .unwrap();
            db.close().unwrap();
            for n in [1, 2] {
                places::open(&d, n).unwrap();
                Repo::init(&w.desk(n)).unwrap();
            }
            drop(d);
            w.push(1, "one");
            w.push(2, "one");
            w
        }

        fn desk(&self, n: i64) -> PathBuf {
            let p = self.root.join(format!("desk-{n}"));
            fs::create_dir_all(&p).unwrap();
            p
        }

        fn hosted(&self, n: i64) -> PathBuf {
            self.data.join("repositories").join(n.to_string())
        }

        fn push(&self, n: i64, text: &str) {
            let desk = Repo::open(&self.desk(n)).unwrap();
            fs::write(desk.root().join(".sc-visibility"), "public **\n").unwrap();
            fs::write(desk.root().join("a.txt"), format!("{text} in {n}")).unwrap();
            let o = CommitOpts {
                message: text.into(),
                by: by(),
                allow_exposure: true,
                skip_private: false,
            };
            desk.commit(&o, None).unwrap();
            desk.push(&self.hosted(n), "main", &by(), None, None)
                .unwrap();
        }

        fn backup(&self, keep: Keep) -> Result<Made> {
            backup(&patient(&self.data, Use::Beside), &self.to, keep, false)
        }

        fn restore(&self, name: &str) -> (PathBuf, Result<Back>) {
            let data = self.root.join(name);
            let r = restore(&data, &self.to, None, true);
            (data, r)
        }

        /// Where the host has an object that is in its backup too.
        fn copied_object(&self, n: i64) -> PathBuf {
            let id = ids_in(&self.to.join(format!("repositories/{n}")))
                .unwrap()
                .remove(0);
            Repo::open(&self.hosted(n))
                .unwrap()
                .object_file(&id)
                .unwrap()
        }
    }

    /// Every file under `dir` by its path, with its hash.
    fn tree(dir: &Path) -> BTreeMap<String, String> {
        fn into(top: &Path, dir: &Path, all: &mut BTreeMap<String, String>) {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    into(top, &p, all);
                } else {
                    let name = p.strip_prefix(top).unwrap().to_string_lossy();
                    let hash = blake3::hash(&fs::read(&p).unwrap()).to_hex().to_string();
                    all.insert(name.replace('\\', "/"), hash);
                }
            }
        }
        let mut all = BTreeMap::new();
        into(dir, dir, &mut all);
        all
    }

    /// What a restore must bring back, bit for bit.
    fn lasting(data: &Path) -> BTreeMap<String, String> {
        tree(data)
            .into_iter()
            .filter(|(p, _)| {
                (p.starts_with("repositories/") && !p.ends_with("/lock") && !p.ends_with("/.lock"))
                    || p.starts_with("tls/")
                    || p == "host.json"
            })
            .collect()
    }

    fn accounts_in(data: &Path) -> i64 {
        let c = rusqlite::Connection::open(data.join("host.db")).unwrap();
        c.query_row(
            "SELECT count(*) FROM accounts WHERE name = 'ada'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    }

    /// The place has nothing in it but what its moments name.
    fn is_tidy(w: &World, what: &str) {
        let p = Place::to_read(&w.to).unwrap();
        let mut used = HashSet::new();
        for n in p.moments().unwrap() {
            used.extend(p.moment(&n).unwrap().kept().map(|k| k.blake3.clone()));
        }
        for name in tree(&w.to).keys() {
            assert!(!name.contains(".tmp-"), "{what}: {name}");
            if let Some(f) = name.strip_prefix("files/") {
                assert!(used.contains(&f.replace('/', "")), "{what}: {name}");
            }
        }
    }

    #[test]
    fn t259_everything_comes_back_on_another_machine_and_goes_on_there() {
        let w = World::new();
        let made = w.backup(Keep::default()).unwrap();
        assert!(made.problems.is_empty(), "{:?}", made.problems);
        assert!(made.repositories == 2 && made.new_objects > 4 && made.same_disk);
        assert_eq!(check(&w.to, None).unwrap().problems, [""; 0]);

        let (new, back) = w.restore("new");
        assert_eq!(back.unwrap().problems, [""; 0]);
        assert_eq!(lasting(&new), lasting(&w.data));
        assert_eq!(accounts_in(&new), 1);
        // The same host goes on, and backs itself up to the same place.
        let d = patient(&new, Use::Host);
        Db::open(&d, Settings::default()).unwrap().close().unwrap();
        let again = backup(&d, &w.to, Keep::default(), false).unwrap();
        assert_eq!((again.new_objects, again.problems.len()), (0, 0));
    }

    #[test]
    fn t259_a_backup_copies_only_what_is_new_and_drops_what_is_old() {
        let w = World::new();
        let first = w.backup(LAST).unwrap();
        w.push(1, "two");
        let second = w.backup(LAST).unwrap();
        // One file, one folder, one commit.
        assert_eq!(second.new_objects, 3);
        let p = Place::to_read(&w.to).unwrap();
        assert_eq!(p.moments().unwrap(), [second.moment]);
        assert_ne!(first.moment, p.moments().unwrap()[0]);
        drop(p);
        is_tidy(&w, "thinned out");
        assert_eq!(check(&w.to, None).unwrap().problems, [""; 0]);
        // An older one is as it was then.
        let before = lasting(&w.data);
        let kept = w.backup(Keep::default()).unwrap().moment;
        w.push(2, "three");
        w.backup(Keep::default()).unwrap();
        let old = w.root.join("old");
        restore(&old, &w.to, Some(&kept), true).unwrap();
        assert_eq!(lasting(&old), before);
        let e = restore(&w.root.join("x"), &w.to, Some("yesterday"), true);
        assert!(e.unwrap_err().to_string().contains(&kept));
    }

    #[test]
    fn t259_what_is_pushed_meanwhile_is_there_whole_or_not_at_all() {
        let w = std::rc::Rc::new(World::new());
        let (w2, mut n) = (w.clone(), 0);
        HOOK.set(Some(Box::new(move |name| {
            if name == "database" || name == "read" {
                n += 1;
                w2.push(1, &format!("push {n}"));
            }
        })));
        let made = w.backup(LAST);
        HOOK.set(None);
        assert_eq!(made.unwrap().problems, [""; 0]);
        let (new, back) = w.restore("new");
        assert_eq!(back.unwrap().problems, [""; 0]);
        // What came after the database is there; what came after the branches
        // were read is not.
        let r = Repo::open(&new.join("repositories/1")).unwrap();
        let tip = r.read_commit(&r.head().unwrap().unwrap()).unwrap();
        assert_eq!(tip.message, "push 1");
    }

    #[test]
    fn t259_a_backup_stopped_at_any_step_harms_no_other() {
        let mut stopped = BTreeSet::new();
        for n in 0.. {
            let w = World::new();
            if n % 2 == 1 {
                w.backup(LAST).unwrap();
                w.push(1, "two");
            }
            let there = Place::to_read(&w.to).is_ok_and(|p| !p.moments().unwrap().is_empty());
            let Some(at) = stopped_at(n / 2, || w.backup(LAST)) else {
                break;
            };
            if there {
                assert_eq!(check(&w.to, None).unwrap().problems, [""; 0], "{at}");
            }
            // What a kill leaves, which has no time to tidy up.
            if let Ok(some) = fs::read_dir(w.to.join(FILES)) {
                let shard = some.flatten().next().map(|e| e.path());
                for dir in shard.into_iter().chain([w.to.join(FILES)]) {
                    fs::write(dir.join(".tmp-0123"), "half").unwrap();
                }
            }
            w.backup(LAST).unwrap();
            is_tidy(&w, &at);
            let (new, back) = w.restore("new");
            assert_eq!(back.unwrap().problems, [""; 0], "{at}");
            assert_eq!(lasting(&new), lasting(&w.data), "{at}");
            stopped.insert(at);
        }
        for s in [
            "read",
            "database",
            "repository",
            "before the moment",
            "moment",
            "thinned",
        ] {
            assert!(stopped.contains(s), "never at {s}: {stopped:?}");
        }
    }

    #[test]
    fn t259_a_restore_stopped_at_any_step_is_run_again() {
        let w = World::new();
        w.backup(LAST).unwrap();
        let mut stopped = BTreeSet::new();
        for n in 0.. {
            let new = w.root.join(format!("new-{n}"));
            let Some(at) = stopped_at(n, || restore(&new, &w.to, None, true)) else {
                break;
            };
            let e = DataDir::open(&new, Use::Host).unwrap_err().to_string();
            assert!(e.contains("sc-host restore"), "{at}: {e}");
            // The other restore does not take its mark away.
            let b = fs::read_dir(w.data.join("backups")).unwrap();
            let b = b.flatten().map(|e| e.path());
            let b = b.into_iter().find(|p| p.extension() == Some("db".as_ref()));
            let d = patient(&new, Use::Alone);
            let e = crate::backup::restore(&d, &b.unwrap(), true).unwrap_err();
            assert!(e.to_string().contains("sc-host restore"), "{at}: {e}");
            drop(d);
            restore(&new, &w.to, None, true).unwrap();
            assert_eq!(lasting(&new), lasting(&w.data), "{at}");
            assert_eq!(accounts_in(&new), 1);
            patient(&new, Use::Host);
            stopped.insert(at);
        }
        assert_eq!(
            stopped,
            BTreeSet::from(["begun", "repository"].map(String::from))
        );

        // Stopped at the very end, and run again without the old rights: they
        // are not taken from what the first try left.
        let (new, back) = w.restore("rights");
        assert_eq!(back.unwrap().tokens, 1);
        fs::write(new.join(RESTORING), format!("{FILLING}.\n")).unwrap();
        let back = restore(&new, &w.to, None, false).unwrap();
        assert_eq!(back.tokens, 0);
    }

    /// Whatever is changed in the place or taken from it is noticed, by the
    /// rehearsal and by the restore.
    #[test]
    fn t260_no_damage_in_a_backup_goes_unnoticed() {
        let w = World::new();
        // One that no branch needs any more.
        let id = blake3::hash(b"loose").to_hex().to_string();
        let loose = by_hash(&w.hosted(1).join(".sc/objects"), &id);
        fs::create_dir_all(parent(&loose)).unwrap();
        fs::write(loose, "loose").unwrap();
        w.backup(LAST).unwrap();
        let files: Vec<String> = tree(&w.to)
            .into_keys()
            .filter(|f| f != "backup.lock")
            .collect();
        assert!(files.len() > 25, "{files:?}");
        for (i, f) in files.iter().enumerate() {
            let p = w.to.join(f);
            let was = fs::read(&p).unwrap();
            for gone in [false, true] {
                if gone {
                    fs::remove_file(&p).unwrap();
                } else {
                    let mut bad = was.clone();
                    let mid = bad.len() / 2;
                    bad[mid] ^= 1;
                    fs::write(&p, bad).unwrap();
                }
                let said = check(&w.to, None).map(|b| b.problems);
                assert!(!said.as_ref().is_ok_and(Vec::is_empty), "{f}, {gone}");
                let (_, back) = w.restore(&format!("new-{i}-{gone}"));
                assert!(!back.is_ok_and(|b| b.problems.is_empty()), "{f}, {gone}");
            }
            fs::write(&p, was).unwrap();
        }
        assert_eq!(check(&w.to, None).unwrap().problems, [""; 0]);
    }

    #[test]
    fn t260_a_damaged_repository_is_named_and_does_not_end_the_backups() {
        let w = World::new();
        w.backup(LAST).unwrap();
        w.push(1, "two");
        w.push(2, "two");
        // An object that was copied before is good there.
        let bad = w.copied_object(1);
        fs::write(&bad, "x").unwrap();
        // A new one is not.
        let have: HashSet<String> = ids_in(&w.to.join("repositories/2"))
            .unwrap()
            .into_iter()
            .collect();
        let r = Repo::open(&w.hosted(2)).unwrap();
        let new = r
            .object_ids()
            .unwrap()
            .into_iter()
            .find(|i| !have.contains(i))
            .unwrap();
        fs::write(r.object_file(&new).unwrap(), "x").unwrap();
        let made = w.backup(LAST).unwrap();
        assert_eq!(made.problems.len(), 1, "{:?}", made.problems);
        assert!(made.problems[0].contains(&new) && made.problems[0].contains("repository 2"));
        let p = Place::to_read(&w.to).unwrap();
        let m = p.moment(&made.moment).unwrap();
        assert!(!p.ids(&m.repositories[&2]).unwrap().contains(&new));
        drop(p);
        let first = own(&patient(&w.data, Use::Beside))
            .unwrap()
            .unwrap()
            .at
            .unwrap();
        assert!(first < now_ms() && made.new_objects == 5);
        // The restore says so too, and brings the rest.
        let (dir, back) = w.restore("new");
        let said = back.unwrap().problems;
        assert!(said.iter().any(|p| p.contains(&new)), "{said:?}");
        let one = Repo::open(&dir.join("repositories/1")).unwrap();
        assert!(one.fsck().unwrap().is_empty());

        // All of it unusable, or gone: its last copy stays, however often.
        fs::write(w.hosted(1).join(".sc/config.json"), "{").unwrap();
        fs::remove_dir_all(w.hosted(2)).unwrap();
        for _ in 0..3 {
            let made = w.backup(LAST).unwrap();
            assert!(made.problems.len() == 2 && made.repositories == 2);
            assert!(
                made.problems.iter().all(|p| p.contains("stays")),
                "{:?}",
                made.problems
            );
        }
        let last = own(&patient(&w.data, Use::Beside))
            .unwrap()
            .unwrap()
            .at
            .unwrap();
        assert_eq!(first, last, "none of these counts as a good one");
        let (dir, _) = w.restore("newer");
        let one = Repo::open(&dir.join("repositories/1")).unwrap();
        assert!(one.fsck().unwrap().is_empty() && one.head().unwrap().is_some());
    }

    #[test]
    fn t260_a_damaged_earlier_moment_removes_no_file() {
        let w = World::new();
        let first = w.backup(Keep::default()).unwrap().moment;
        w.push(1, "two");
        let p = w.to.join(MOMENTS).join(&first);
        let was = fs::read(&p).unwrap();
        fs::write(&p, "{}").unwrap();
        let made = w.backup(Keep::default()).unwrap();
        assert!(made.problems.len() == 1 && made.problems[0].contains(&first));
        fs::write(&p, was).unwrap();
        assert_eq!(check(&w.to, Some(&first)).unwrap().problems, [""; 0]);
        // It goes on with the newest that reads.
        fs::write(w.to.join(MOMENTS).join(&made.moment), "{}").unwrap();
        fs::remove_dir_all(w.hosted(2)).unwrap();
        assert_eq!(w.backup(Keep::default()).unwrap().repositories, 2);
    }

    #[test]
    fn t261_a_backup_goes_only_where_it_belongs() {
        let w = World::new();
        let d = patient(&w.data, Use::Beside);
        let no = |at: &Path, why: &str| {
            let e = backup(&d, at, LAST, false).unwrap_err().to_string();
            assert!(e.contains(why), "{e}");
        };
        no(&w.data.join("backups"), "inside one another");
        no(&w.root, "inside one another");
        no(Path::new("disk"), "from the root");
        let taken = w.root.join("photos");
        fs::create_dir(&taken).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |m| fs::set_permissions(&taken, fs::Permissions::from_mode(m)).unwrap();
            mode(0o755);
            no(&taken, "other users can open");
            mode(0o700);
        }
        fs::write(taken.join("me.jpg"), "me").unwrap();
        no(&taken, "me.jpg");
        assert_eq!(tree(&taken).len(), 1);
        Repo::init(&w.root.join("repo")).unwrap();
        no(&w.root.join("repo/backup"), "inside the repository");

        // The place of another host, however alike.
        backup(&d, &w.to, LAST, false).unwrap();
        let other = World::new();
        let od = patient(&other.data, Use::Beside);
        let e = backup(&od, &w.to, LAST, false).unwrap_err().to_string();
        assert!(e.contains("another host"), "{e}");

        // The disk is not attached: nothing is written under it.
        let away = w.root.join("away");
        fs::rename(&w.to, &away).unwrap();
        no(&w.to, "is its disk attached");
        assert!(!w.to.exists());
        dir::private_dir(&w.to).unwrap();
        no(&w.to, "is its disk attached");
        assert_eq!(tree(&w.to).len(), 0);
        backup(&d, &w.to, LAST, true).unwrap();
        assert_eq!(check(&w.to, None).unwrap().problems, [""; 0]);
    }

    #[test]
    fn t261_a_restore_never_writes_over_a_host_or_beside_its_directory() {
        let w = World::new();
        w.backup(LAST).unwrap();
        let before = tree(&w.data);
        let e = restore(&w.data, &w.to, None, true).unwrap_err().to_string();
        assert!(e.contains("not empty"), "{e}");
        assert_eq!(tree(&w.data), before);

        // A moment that someone else wrote.
        let p = Place::to_read(&w.to).unwrap();
        let name = p.moments().unwrap().remove(0);
        let good = p.moment(&name).unwrap();
        let k = good.database.note.clone();
        let write = |m: &Moment| {
            let raw = json(m).unwrap();
            let name = format!(
                "29990101T000000Z-{}.json",
                &blake3::hash(&raw).to_hex()[..16]
            );
            fs::write(w.to.join(MOMENTS).join(&name), raw).unwrap();
            let e = p.moment(&name).err().map(|e| e.to_string());
            fs::remove_file(w.to.join(MOMENTS).join(&name)).unwrap();
            e
        };
        assert_eq!(write(&good), None);
        for bad in [
            "../../x",
            "/etc/x",
            "a//b",
            "a/./b",
            "c:x",
            "a\\b",
            "",
            "objects/aa",
        ] {
            let mut m = good.clone();
            let r = m.repositories.get_mut(&1).unwrap();
            r.files.insert(bad.into(), k.clone());
            assert!(write(&m).unwrap().contains("no backup has"), "{bad}");
            let mut m = good.clone();
            m.files.insert(bad.into(), k.clone());
            assert!(write(&m).is_some(), "{bad}");
            let mut m = good.clone();
            m.database.name = bad.into();
            assert!(write(&m).is_some(), "{bad}");
        }
        for hash in ["", "../../../etc/passwd", "ä"] {
            let mut m = good.clone();
            m.database.file.blake3 = hash.into();
            assert!(write(&m).is_some(), "{hash}");
        }
        let mut m = good.clone();
        let r = m.repositories.remove(&1).unwrap();
        m.repositories.insert(-1, r);
        assert!(write(&m).is_some());
    }

    #[test]
    fn t259_a_backup_or_restore_without_room_says_so_and_changes_nothing() {
        use crate::dir::tests::FREE;
        let w = World::new();
        w.backup(LAST).unwrap();
        w.push(1, "two");
        FREE.set(Some(1 << 20));
        let e = w.backup(LAST).unwrap_err();
        let (new, back) = w.restore("new");
        FREE.set(None);
        assert!(matches!(e, DbError::Full), "{e}");
        assert!(matches!(back, Err(DbError::Full)));
        assert_eq!(check(&w.to, None).unwrap().problems, [""; 0]);
        // With room, the same call goes on.
        restore(&new, &w.to, None, true).unwrap();
        w.backup(LAST).unwrap();
    }
}
