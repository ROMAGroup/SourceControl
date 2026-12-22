//! Files of any size, in memory that does not grow with them. Design:
//! docs/design.md ("Large files").
//!
//! - **Commit** reads a changed file twice. The first pass ([`judge_files`])
//!   works out its hashes and scans it; the second ([`Recheck`]) reads it
//!   into the store and fails unless the bytes are exactly those of the
//!   first. So what was scanned is what is stored. Small files skip the
//!   second pass: their bytes are kept.
//! - **Checkout** ([`Repo::place`]) writes every file to a stage next to the
//!   working tree, checking each against its id, and only then renames them
//!   into place. A damaged object, a full disk or a crash leaves the working
//!   files as they were.

use super::*;
use crate::integrity::{Side, SideKey};
use crate::scan::{self, ScanResult, Scanner};
use std::borrow::Cow;
use std::fs::File;

/// Largest file kept in memory from the first pass to the second. Small in
/// this file's own tests, so they need no large files; `tests/large_files.rs`
/// runs with the real one.
const KEEP_FILE: u64 = if cfg!(test) { 64 << 10 } else { 8 << 20 };
/// Most bytes kept that way for one commit (128 MiB). More buys nothing: a file read
/// a second time comes from the OS file cache.
const KEEP_TOTAL: u64 = 16 * KEEP_FILE;
/// Bytes read at a time from a file that is streamed.
const PIECE: usize = 1 << 20;
/// What a stage directory's name in `local/` starts with.
const STAGE: &str = "stage-";

/// Says, from inside a read error, that a file changed under a commit.
#[derive(Debug, thiserror::Error)]
#[error("{0} changed while it was being read")]
struct Moved(String);

fn moved(rel: &str) -> io::Error {
    io::Error::other(Moved(rel.to_string()))
}

/// A read or vault error as a [`RepoError`], with [`Moved`] taken out.
pub(super) fn or_changed(e: impl Into<RepoError>) -> RepoError {
    let e = e.into();
    let io = match &e {
        RepoError::Io(io) | RepoError::Vault(VaultError::Io(io)) => io,
        _ => return e,
    };
    match io.get_ref().and_then(|x| x.downcast_ref::<Moved>()) {
        Some(m) => RepoError::Changed(m.0.clone()),
        None => e,
    }
}

/// A file the commit changes, as its first pass read it.
pub(super) struct ChangedFile {
    pub rel: String,
    abs: PathBuf,
    pub class: Class,
    pub len: u64,
    /// The id of a public blob with these contents.
    blob: String,
    /// The BLAKE3 hash of the contents.
    pub plain: String,
    /// The contents hold a NUL byte.
    nul: bool,
    /// Lines `sc merge` writes around a conflict are in it.
    pub markers: bool,
    /// The secret scan, for a public file.
    pub scan: Option<ScanResult>,
    /// The contents, when they were kept.
    data: Option<FileBytes>,
}

impl ChangedFile {
    /// The key its entry gets in the new snapshot.
    pub fn key(&self) -> &str {
        match self.class {
            Class::Public => &self.blob,
            _ => &self.plain,
        }
    }

    /// The whole public blob object, when the contents were kept.
    pub fn kept_object(&self) -> Option<&[u8]> {
        self.data.as_ref().map(FileBytes::object)
    }

    /// Reads the file again, checked against the first pass.
    fn again(&self) -> io::Result<Recheck> {
        Ok(Recheck {
            file: File::open(&self.abs).map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => moved(&self.rel),
                _ => e,
            })?,
            hash: blake3::Hasher::new(),
            left: self.len,
            want: self.plain.clone(),
            rel: self.rel.clone(),
        })
    }

    /// The contents, for a judge that needs them whole.
    pub fn contents(&self) -> Result<Cow<'_, [u8]>> {
        if let Some(d) = &self.data {
            return Ok(Cow::Borrowed(d.as_slice()));
        }
        let mut out = Vec::new();
        self.again()
            .and_then(|mut r| r.read_to_end(&mut out))
            .map_err(or_changed)?;
        Ok(Cow::Owned(out))
    }

    /// Writes the contents to `out`.
    pub fn copy_to(&self, out: &mut impl Write) -> Result<()> {
        match &self.data {
            Some(d) => out.write_all(d)?,
            None => {
                copy(&mut self.again().map_err(or_changed)?, out, self.len).map_err(or_changed)?;
            }
        }
        Ok(())
    }

    /// The contents for the vault.
    pub fn source(&self) -> vault::Source<'_> {
        match &self.data {
            Some(d) => vault::Source::Bytes(d.as_slice()),
            None => vault::Source::Open(Box::new(|| Ok(Box::new(self.again()?)))),
        }
    }

    /// This file as the new side of a change. A failed read is left in
    /// `failed`, so the commit is refused rather than judged without it.
    pub fn side<'a>(&'a self, failed: &'a std::cell::RefCell<Option<RepoError>>) -> Side<'a> {
        Side {
            len: self.len,
            key: SideKey::Hashes {
                blob: Some(&self.blob),
                plain: Some(&self.plain),
                hash: Box::new(|| Some(self.plain.clone())),
            },
            nul: self.nul,
            read: Box::new(move || match self.contents() {
                Ok(d) => Some(d),
                Err(e) => {
                    failed.borrow_mut().get_or_insert(e);
                    None
                }
            }),
        }
    }
}

/// A working file that differs from the current commit, as the new side of a
/// change that is only looked at, not stored.
pub(super) fn working_side<'a>(
    e: &'a WorkEntry,
    failed: &'a std::cell::RefCell<Option<RepoError>>,
) -> Side<'a> {
    let public = e.class == Class::Public;
    Side {
        len: e.size,
        key: SideKey::Hashes {
            blob: public.then_some(e.key.as_str()),
            plain: (!public).then_some(e.key.as_str()),
            hash: Box::new(|| hash_file(&e.abs, false).ok()),
        },
        nul: false,
        read: Box::new(move || match fs::read(&e.abs) {
            Ok(d) => Some(Cow::Owned(d)),
            Err(x) => {
                failed.borrow_mut().get_or_insert(x.into());
                None
            }
        }),
    }
}

/// The second read of a working file. Its end is an error unless every byte
/// was what the first pass read.
struct Recheck {
    file: File,
    hash: blake3::Hasher,
    left: u64,
    want: String,
    rel: String,
}

impl Read for Recheck {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        if n == 0 && !buf.is_empty() {
            let same = self.left == 0 && self.hash.finalize().to_hex().as_str() == self.want;
            return if same { Ok(0) } else { Err(moved(&self.rel)) };
        }
        self.hash.update(&buf[..n]);
        // Longer than it was: stop here, however much more there is.
        self.left = self
            .left
            .checked_sub(n as u64)
            .ok_or_else(|| moved(&self.rel))?;
        Ok(n)
    }
}

/// A buffer to read `len` bytes with, at most `most` at a time. Never larger
/// than the file needs: clearing a megabyte for each of 200,000 small files
/// takes longer than reading them.
fn buffer(len: u64, most: usize) -> Vec<u8> {
    vec![0u8; usize::try_from(len).map_or(most, |n| n.clamp(4096, most - 1) + 1)]
}

/// Copies everything `r` yields, about `len` bytes, to `w`.
fn copy(r: &mut impl Read, w: &mut impl Write, len: u64) -> io::Result<()> {
    let mut buf = buffer(len, PIECE);
    loop {
        match r.read(&mut buf)? {
            0 => return Ok(()),
            n => w.write_all(&buf[..n])?,
        }
    }
}

/// Finds a line `sc merge` writes around a conflict with a branch
/// (`<<<<<<< ours` or `>>>>>>> <branch>`). The `=======` line alone is too
/// common to count.
struct Markers {
    close: Vec<u8>,
    /// The current line, up to one byte more than a marker line has.
    line: Vec<u8>,
    found: bool,
}

const OPEN: &[u8] = b"<<<<<<< ours";

impl Markers {
    fn new(branch: &str) -> Markers {
        Markers {
            close: format!(">>>>>>> {branch}").into_bytes(),
            line: Vec::new(),
            found: false,
        }
    }

    fn feed(&mut self, data: &[u8]) {
        for (i, part) in data.split(|b| *b == b'\n').enumerate() {
            if i > 0 {
                self.end_line();
            }
            // A marker line, its `\r`, and a byte that shows it is longer.
            let room = (OPEN.len().max(self.close.len()) + 2).saturating_sub(self.line.len());
            self.line.extend_from_slice(&part[..part.len().min(room)]);
        }
    }

    fn end_line(&mut self) {
        let line = self.line.strip_suffix(b"\r").unwrap_or(&self.line);
        self.found |= line == OPEN || line == self.close;
        self.line.clear();
    }

    fn finish(mut self) -> bool {
        self.end_line();
        self.found
    }
}

/// The first pass over the files a commit changes, several at a time.
/// `conflicted` names files a merge of `branch` left conflicts in.
pub(super) fn judge_files(
    changed: &[&WorkEntry],
    conflicted: &HashSet<&str>,
    branch: &str,
) -> Result<Vec<ChangedFile>> {
    // Which files to keep is settled before any is read, from their sizes.
    let mut kept = 0;
    let mut large = 0;
    let plan: Vec<(&WorkEntry, bool)> = changed
        .iter()
        .map(|e| {
            let keep = e.size <= KEEP_FILE && kept + e.size <= KEEP_TOTAL;
            kept += if keep { e.size } else { 0 };
            large += usize::from(e.size > scan::MAX_SCAN as u64);
            (*e, keep)
        })
        .collect();
    // A few large files leave cores idle: they scan with more than one.
    let threads = scan::cores() / large.clamp(1, scan::cores());
    try_par_map(&plan, 2, |(e, keep)| {
        let markers = conflicted
            .contains(e.rel.as_str())
            .then(|| Markers::new(branch));
        judge_file(e, *keep, markers, threads).map_err(or_changed)
    })
}

fn judge_file(
    e: &WorkEntry,
    keep: bool,
    mut markers: Option<Markers>,
    threads: usize,
) -> io::Result<ChangedFile> {
    let file = File::open(&e.abs).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => moved(&e.rel),
        _ => err,
    })?;
    let public = e.class == Class::Public;
    if keep && let Some(data) = FileBytes::read_up_to(&file, KEEP_FILE)? {
        if let Some(m) = &mut markers {
            m.feed(&data);
        }
        return Ok(ChangedFile {
            rel: e.rel.clone(),
            abs: e.abs.clone(),
            class: e.class,
            len: data.len() as u64,
            blob: crypto::hex(&crypto::public_id(data.object())),
            plain: content_hash(&data),
            nul: data.contains(&0),
            markers: markers.is_some_and(Markers::finish),
            scan: public.then(|| scan::scan_bytes(&data)),
            data: Some(data),
        });
    }
    // Too large to keep (or it grew since it was listed).
    let mut file = file;
    io::Seek::rewind(&mut file)?;
    let mut blob = blake3::Hasher::new();
    blob.update(BLOB_HEAD);
    let mut plain = blake3::Hasher::new();
    let mut scanner = public.then(|| Scanner::new(threads));
    let (mut len, mut nul) = (0u64, false);
    // With cores to spare, larger pieces, hashed and scanned side by side.
    let mut buf = buffer(e.size, if threads > 1 { 16 * PIECE } else { PIECE });
    loop {
        let mut n = 0;
        while n < buf.len() {
            match file.read(&mut buf[n..])? {
                0 => break,
                more => n += more,
            }
        }
        if n == 0 {
            break;
        }
        let part = &buf[..n];
        len += n as u64;
        if len > MAX_FILE {
            return Err(moved(&e.rel));
        }
        nul = nul || part.contains(&0);
        let mut scan = || {
            if let Some(s) = &mut scanner {
                s.feed(part);
            }
        };
        if threads > 1 && n > PIECE {
            std::thread::scope(|s| {
                s.spawn(|| blob.update(part));
                s.spawn(|| plain.update(part));
                scan();
            });
        } else {
            blob.update(part);
            plain.update(part);
            scan();
        }
        if let Some(m) = &mut markers {
            m.feed(part);
        }
    }
    Ok(ChangedFile {
        rel: e.rel.clone(),
        abs: e.abs.clone(),
        class: e.class,
        len,
        blob: crypto::hex(blob.finalize().as_bytes()),
        plain: crypto::hex(plain.finalize().as_bytes()),
        nul,
        markers: markers.is_some_and(Markers::finish),
        scan: scanner.map(Scanner::finish),
        data: None,
    })
}

/// A directory for files on their way into the working tree. It is in
/// `.sc/local`, on the same disk, and only its owner can read it: private
/// files pass through it as plaintext, as they are in the working tree.
/// Dropping it removes it. Only a command that holds the repository lock
/// makes one, so any found on taking the lock was left by a crash
/// ([`sweep_stages`]).
///
/// It has one numbered directory for each directory files go to, holding them
/// under their own names: where that directory does not exist yet, the
/// numbered one becomes it, with one rename for all of its files.
struct Stage {
    dir: PathBuf,
    /// Permissions a new working file gets here.
    #[cfg(unix)]
    normal: fs::Permissions,
}

/// Makes directories only their owner can open.
pub(super) fn private_dir() -> fs::DirBuilder {
    #[allow(unused_mut)]
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b
}

impl Stage {
    fn new(local: &Path, dirs: usize) -> Result<Stage> {
        fs::create_dir_all(local)?;
        let dir = local.join(format!("{STAGE}{}", random_hex(8)?));
        private_dir().create(&dir)?;
        #[cfg(unix)]
        let mut stage = Stage {
            normal: fs::metadata(&dir)?.permissions(),
            dir,
        };
        #[cfg(not(unix))]
        let stage = Stage { dir };
        for n in 0..dirs {
            fs::create_dir(stage.of_dir(n))?;
        }
        #[cfg(unix)]
        {
            let probe = stage.dir.join("mode");
            File::create(&probe)?;
            stage.normal = fs::metadata(&probe)?.permissions();
        }
        Ok(stage)
    }

    fn of_dir(&self, n: usize) -> PathBuf {
        self.dir.join(n.to_string())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = vault::retry_io(|| fs::remove_dir_all(&self.dir));
    }
}

/// Removes stages a crashed command left. The caller holds the lock.
pub(super) fn sweep_stages(local: &Path) {
    for e in fs::read_dir(local).into_iter().flatten().flatten() {
        // `file_type` does not follow links: a planted one is left alone.
        if e.file_name().to_string_lossy().starts_with(STAGE)
            && e.file_type().is_ok_and(|t| t.is_dir())
        {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

/// A working file [`Repo::place`] is to write.
pub(super) struct Target<'a> {
    path: &'a str,
    abs: PathBuf,
    entry: &'a Entry,
    /// What was there when the caller decided it may be replaced.
    was: Was,
}

/// What a path holds: nothing, or something of this kind, size and time.
type Was = Option<(fs::FileType, u64, Option<SystemTime>)>;

fn what_is_at(abs: &Path) -> Was {
    let m = fs::symlink_metadata(abs).ok()?;
    Some((m.file_type(), m.len(), m.modified().ok()))
}

impl<'a> Target<'a> {
    pub fn new(root: &Path, path: &'a str, entry: &'a Entry) -> Target<'a> {
        let abs = root.join(path);
        Target {
            path,
            was: what_is_at(&abs),
            abs,
            entry,
        }
    }
}

/// Renames `from`, on another disk than `to` copying it instead: beside
/// `to` first, so `to` is replaced in one step either way.
fn install(from: &Path, to: &Path, shared: bool) -> io::Result<()> {
    if let Ok(m) = fs::symlink_metadata(to) {
        if m.file_type().is_symlink() {
            fs::remove_file(to)?;
        } else {
            writable(to, m.permissions())?;
        }
    }
    if !(shared && other_group(from, to)) {
        match vault::retry_io(|| fs::rename(from, to)) {
            Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {}
            done => return done,
        }
    }
    copy_into_place(from, to)
}

fn copy_into_place(from: &Path, to: &Path) -> io::Result<()> {
    let name = to
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = to.with_file_name(format!(".{name}.sc-tmp-{}", std::process::id()));
    let r = (|| {
        let mut from = File::open(from)?;
        let len = from.metadata()?.len();
        copy(&mut from, &mut File::create(&tmp)?, len)?;
        vault::retry_io(|| fs::rename(&tmp, to))
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

/// Windows refuses to replace a read-only file. Elsewhere only the
/// directory's permissions count.
#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn writable(file: &Path, mut now: fs::Permissions) -> io::Result<()> {
    if now.readonly() {
        now.set_readonly(false);
        fs::set_permissions(file, now)?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn writable(_file: &Path, _now: fs::Permissions) -> io::Result<()> {
    Ok(())
}

/// Whether a directory gives new files its own group (setgid: a folder
/// people share).
#[cfg(unix)]
fn gives_group(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(dir).is_ok_and(|d| d.mode() & 0o2000 != 0)
}

/// Whether `from` has another group than the directory `to` is in: a rename
/// would keep the wrong one.
#[cfg(unix)]
fn other_group(from: &Path, to: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let gid = |p: &Path| fs::metadata(p).ok().map(|m| m.gid());
    to.parent().and_then(gid) != gid(from)
}

#[cfg(not(unix))]
fn gives_group(_dir: &Path) -> bool {
    false
}

#[cfg(not(unix))]
fn other_group(_from: &Path, _to: &Path) -> bool {
    false
}

/// Checks a private file's hash as the vault hands it over.
struct HashTo<W> {
    out: W,
    hash: blake3::Hasher,
}

impl<W: Write> Write for HashTo<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.out.write(b)?;
        self.hash.update(&b[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Fails at the end of a private file read from another vault unless it is
/// what its name says.
struct HashFrom<R> {
    from: R,
    hash: blake3::Hasher,
    want: String,
}

impl<R: Read> Read for HashFrom<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.from.read(buf)?;
        self.hash.update(&buf[..n]);
        if n == 0 && !buf.is_empty() && self.hash.finalize().to_hex().as_str() != self.want {
            return Err(io::Error::other(VaultError::Corrupt(
                "a private file does not match its hash".into(),
            )));
        }
        Ok(n)
    }
}

/// Notes whether a NUL byte passed.
struct FindNul(bool);

impl Write for FindNul {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0 |= b.contains(&0);
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Repo {
    /// Reads an object piece by piece, handing its stored bytes, header
    /// included, to `sink`. An error if it is damaged, not a `kind` or over
    /// `cap`: the caller must not use what it got until this returns.
    pub(super) fn stream_object(
        &self,
        kind: &str,
        id: &str,
        cap: u64,
        mut sink: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let path = self.open_object_path(id)?;
        let mut src = vault::retry_io(|| File::open(&path)).map_err(|e| missing(id, e))?;
        let too_large = || RepoError::Corrupt(format!("{} is larger than allowed", path.display()));
        let len = src.metadata()?.len();
        if len > cap {
            return Err(too_large());
        }
        let prefix = format!("sc-{kind}\n");
        let mut h = blake3::Hasher::new();
        let mut head = Vec::with_capacity(prefix.len());
        let mut total = 0u64;
        // One read for a small object.
        let mut buf = buffer(len, 256 << 10);
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > cap {
                return Err(too_large());
            }
            let chunk = &buf[..n];
            if head.len() < prefix.len() {
                let take = (prefix.len() - head.len()).min(n);
                head.extend_from_slice(&chunk[..take]);
            }
            h.update(chunk);
            sink(chunk)?;
        }
        if crypto::hex(h.finalize().as_bytes()) != id {
            return Err(RepoError::Corrupt(format!(
                "object {id} does not match its id"
            )));
        }
        if head != prefix.as_bytes() {
            return Err(RepoError::Corrupt(format!("object {id} is not a {kind}")));
        }
        Ok(())
    }

    /// [`Repo::stream_object`] for a public file's contents, no header.
    pub(super) fn stream_blob(
        &self,
        id: &str,
        mut sink: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut skip = BLOB_HEAD.len();
        self.stream_object("blob", id, MAX_BLOB, |b| {
            let cut = skip.min(b.len());
            skip -= cut;
            sink(&b[cut..])
        })
    }

    /// Writes a file's contents to `out`, checked. On an error `out` may
    /// hold some of them.
    pub(super) fn write_entry(
        &self,
        e: &Entry,
        v: Option<&Vault>,
        out: &mut impl Write,
    ) -> Result<()> {
        if e.class == Class::Public {
            return self.stream_blob(&e.key, |b| Ok(out.write_all(b)?));
        }
        let v = v.ok_or(RepoError::NeedVault(1))?;
        let mut to = HashTo {
            out,
            hash: blake3::Hasher::new(),
        };
        v.get(&blob_name(&self.id, &e.key), &mut to)?;
        if to.hash.finalize().to_hex().as_str() != e.key {
            return Err(RepoError::Corrupt(
                "private blob does not match its hash".into(),
            ));
        }
        Ok(())
    }

    /// Size of a stored file, as its store has it.
    fn entry_len(&self, e: &Entry, v: Option<&Vault>) -> Result<u64> {
        if e.class == Class::Public {
            let path = self.open_object_path(&e.key)?;
            let len = fs::metadata(path).map_err(|x| missing(&e.key, x))?.len();
            return Ok(len.saturating_sub(BLOB_HEAD.len() as u64));
        }
        let v = v.ok_or(RepoError::NeedVault(1))?;
        Ok(v.len_of(&blob_name(&self.id, &e.key))?)
    }

    /// Whether a merge treats a large stored file as binary: it holds a NUL
    /// byte, or is too large to merge as text. Found without holding it.
    /// `false` for a small one, which the caller reads anyway.
    pub(super) fn large_binary(&self, e: &Entry, v: Option<&Vault>) -> Result<bool> {
        let len = self.entry_len(e, v)?;
        if len <= KEEP_FILE {
            return Ok(false);
        }
        if len > MAX_OBJECT {
            return Ok(true);
        }
        let mut nul = FindNul(false);
        self.write_entry(e, v, &mut nul)?;
        Ok(nul.0)
    }

    /// A stored file as one side of a change. `None`, as if it were not
    /// there, when this side cannot see it (private, no vault).
    pub(super) fn side<'a>(&'a self, e: &'a Entry, v: Option<&'a Vault>) -> Option<Side<'a>> {
        let public = e.class == Class::Public;
        let hash = move || {
            let mut h = blake3::Hasher::new();
            self.stream_blob(&e.key, |b| {
                h.update(b);
                Ok(())
            })
            .ok()?;
            Some(crypto::hex(h.finalize().as_bytes()))
        };
        Some(Side {
            len: self.entry_len(e, v).ok()?,
            key: SideKey::Hashes {
                blob: public.then_some(e.key.as_str()),
                plain: (!public).then_some(e.key.as_str()),
                hash: Box::new(hash),
            },
            nul: false,
            read: Box::new(move || self.read_entry(e, v).ok().map(Cow::Owned)),
        })
    }

    /// A stored file's contents for an audit's "before": none when it is
    /// larger than any file an audit reads the lines of, so every line of
    /// the new file counts as added.
    pub(super) fn read_for_audit(&self, e: &Entry, v: Option<&Vault>) -> Option<Vec<u8>> {
        let len = self.entry_len(e, v).ok()?;
        if len > integrity::MAX_READ as u64 {
            return None;
        }
        self.read_entry(e, v).ok()
    }

    /// The private file with hash `h`, read from `from` when its turn comes.
    pub(super) fn private_source<'a>(&self, from: &'a Vault, h: &str) -> vault::Source<'a> {
        let (name, want) = (blob_name(&self.id, h), h.to_string());
        vault::Source::Open(Box::new(move || {
            Ok(Box::new(HashFrom {
                from: from.open_entry(&name).map_err(io::Error::other)?,
                hash: blake3::Hasher::new(),
                want: want.clone(),
            }))
        }))
    }

    /// Stores public files that were not kept in memory: the second pass.
    /// Each is on disk, flushed and whole, before this returns.
    pub(super) fn store_large(&self, files: &[ChangedFile]) -> Result<()> {
        let mut once = HashSet::new();
        let large: Vec<&ChangedFile> = files
            .iter()
            .filter(|f| f.class == Class::Public && f.data.is_none())
            .filter(|f| once.insert(f.blob.as_str()) && !self.object_path(&f.blob).is_file())
            .collect();
        let shards: BTreeSet<PathBuf> = large
            .iter()
            .map(|f| self.dir.join("objects").join(&f.blob[..2]))
            .collect();
        for d in &shards {
            fs::create_dir_all(d)?;
        }
        let stored = try_par_map(&large, 2, |f| {
            self.put_object_file(&f.blob, |out| {
                out.write_all(BLOB_HEAD)?;
                f.copy_to(out)
            })
        });
        sync_dirs(&shards.into_iter().collect::<Vec<_>>())?;
        stored?;
        Ok(())
    }

    /// Writes stored files into the working tree. All of them are written
    /// to a stage and checked before the first working file changes. The
    /// caller holds the lock.
    pub(super) fn place(&self, targets: &[Target], v: Option<&Vault>) -> Result<()> {
        if targets.is_empty() {
            return Ok(());
        }
        // The files by the directory they go to, parents before children.
        let mut by_dir: BTreeMap<&Path, Vec<&Target>> = BTreeMap::new();
        for t in targets {
            by_dir
                .entry(t.abs.parent().expect("under the root"))
                .or_default()
                .push(t);
        }
        // A directory where a file goes, or the other way round, would stop
        // the renames below part way.
        let file_in_the_way = by_dir.keys().find_map(|dir| {
            let there = dir.ancestors().find(|a| fs::symlink_metadata(a).is_ok())?;
            (!there.is_dir()).then_some(there)
        });
        let dir_in_the_way = targets
            .iter()
            .find(|t| t.was.is_some_and(|(kind, ..)| kind.is_dir()))
            .map(|t| t.abs.as_path());
        if let Some(p) = file_in_the_way.or(dir_in_the_way) {
            return Err(RepoError::Usage(format!(
                "refused: {} is a file on one side and a folder on the other, which is not supported yet. No file was touched",
                p.display()
            )));
        }
        let stage = Stage::new(&self.dir.join("local"), by_dir.len())?;
        let staged = |n: usize, t: &Target| {
            let name = t.abs.file_name().expect("a stored path has a name");
            stage.of_dir(n).join(name)
        };
        let numbered: Vec<(usize, &Target)> = by_dir
            .values()
            .enumerate()
            .flat_map(|(n, ts)| ts.iter().map(move |t| (n, *t)))
            .collect();
        try_par_map(&numbered, 2, |(n, t)| {
            let path = staged(*n, t);
            let mut open = OpenOptions::new();
            open.write(true).create_new(true);
            let private = t.entry.class != Class::Public;
            #[cfg(unix)]
            if private {
                std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
            }
            let mut out = open.open(&path)?;
            self.write_entry(t.entry, v, &mut out)?;
            #[cfg(unix)]
            if private {
                out.set_permissions(stage.normal.clone())?;
            }
            let _ = private;
            Ok(())
        })?;
        #[cfg(test)]
        tests::staged();
        // Staging can take minutes: what the caller saw may have changed.
        try_par_map(targets, 64, |t| {
            if what_is_at(&t.abs) == t.was {
                return Ok(());
            }
            Err(RepoError::Usage(format!(
                "refused: {} changed while this command was preparing to replace it. No file was touched; look at it, then run the command again",
                t.path
            )))
        })?;
        // Working files can be rebuilt from the repository, so they are
        // replaced in one step each but not flushed one by one.
        let mut one_by_one: Vec<(usize, &Target, bool)> = Vec::new();
        for (n, (dir, ts)) in by_dir.iter().enumerate() {
            let above = dir.parent().unwrap_or(dir);
            if fs::symlink_metadata(dir).is_err() {
                fs::create_dir_all(above)?;
                if !gives_group(above) && fs::rename(stage.of_dir(n), dir).is_ok() {
                    continue;
                }
                fs::create_dir_all(dir)?;
            }
            let shared = gives_group(dir);
            one_by_one.extend(ts.iter().map(|t| (n, *t, shared)));
        }
        try_par_map(&one_by_one, 8, |(n, t, shared)| {
            Ok(install(&staged(*n, t), &t.abs, *shared)?)
        })?;
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::crypto::Key;
    use std::cell::RefCell;

    type Hook = RefCell<Option<Box<dyn FnOnce()>>>;

    thread_local! {
        /// Runs once between a commit's two passes, and once between a
        /// checkout's staging and its first rename: the moments another
        /// program could change a file, which no test could hit from outside.
        static JUDGED: Hook = const { RefCell::new(None) };
        static STAGED: Hook = const { RefCell::new(None) };
    }

    fn run(h: &'static std::thread::LocalKey<Hook>) {
        if let Some(f) = h.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    pub fn judged() {
        run(&JUDGED);
    }

    pub fn staged() {
        run(&STAGED);
    }

    struct Env {
        _d: tempfile::TempDir,
        root: PathBuf,
        repo: Repo,
        vault: Vault,
    }

    fn env() -> Env {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("w");
        let repo = Repo::init(&root).unwrap();
        fs::write(
            root.join(policy::POLICY_FILE),
            "public **\nprivate secret/**\n",
        )
        .unwrap();
        let vault = Vault::init(&d.path().join("v"), &Key::generate().unwrap()).unwrap();
        fs::create_dir_all(root.join("secret")).unwrap();
        Env {
            _d: d,
            root,
            repo,
            vault,
        }
    }

    impl Env {
        fn commit(&self) -> Result<String> {
            let opts = CommitOpts {
                message: "m".into(),
                ..Default::default()
            };
            Ok(self.repo.commit(&opts, Some(&self.vault))?.id)
        }

        fn stages(&self) -> usize {
            fs::read_dir(self.root.join(".sc/local"))
                .unwrap()
                .filter(|e| {
                    let name = e.as_ref().unwrap().file_name();
                    name.to_string_lossy().starts_with(STAGE)
                })
                .count()
        }
    }

    /// Text over [`KEEP_FILE`], so it is read twice.
    fn large(line: &str) -> Vec<u8> {
        line.repeat(KEEP_FILE as usize / line.len() + 9)
            .into_bytes()
    }

    fn stored(r: &Repo) -> HashSet<String> {
        let mut out = HashSet::new();
        for shard in fs::read_dir(r.dir.join("objects")).unwrap().flatten() {
            for o in fs::read_dir(shard.path()).unwrap().flatten() {
                out.insert(o.file_name().to_string_lossy().into_owned());
            }
        }
        out
    }

    /// Whatever happens to a large file between the two passes, the commit
    /// is refused, the branch stays, and nothing is stored under the file's
    /// name or left half written. Public and private.
    #[test]
    fn a_file_changed_between_the_passes_is_refused() {
        type Edit = fn(&Path);
        let edits: [(&str, Edit); 5] = [
            ("same size", |p| {
                let mut d = fs::read(p).unwrap();
                *d.last_mut().unwrap() ^= 1;
                fs::write(p, d).unwrap();
            }),
            ("grown", |p| {
                let mut f = OpenOptions::new().append(true).open(p).unwrap();
                f.write_all(b"more").unwrap();
            }),
            ("shrunk", |p| {
                let f = OpenOptions::new().write(true).open(p).unwrap();
                f.set_len(KEEP_FILE + 1).unwrap();
            }),
            ("emptied", |p| fs::write(p, b"").unwrap()),
            ("gone", |p| fs::remove_file(p).unwrap()),
        ];
        for file in ["big.txt", "secret/big.txt"] {
            for (what, edit) in edits {
                let e = env();
                fs::write(e.root.join("small.txt"), "1").unwrap();
                let tip = e.commit().unwrap();
                let (objects, entries) = (stored(&e.repo), e.vault.list().unwrap().len());
                let p = e.root.join(file);
                fs::write(&p, large("one line of it\n")).unwrap();
                JUDGED.with(|h| *h.borrow_mut() = Some(Box::new(move || edit(&p))));
                let err = e.commit().unwrap_err();
                assert!(
                    matches!(&err, RepoError::Changed(p) if p == file),
                    "{file} {what}: {err}"
                );
                assert_eq!(err.exit_code(), 1);
                assert_eq!(e.repo.head().unwrap().unwrap(), tip, "{file} {what}");
                assert_eq!(stored(&e.repo), objects, "{file} {what}");
                assert_eq!(e.vault.list().unwrap().len(), entries, "{file} {what}");
                assert!(e.repo.audit().unwrap().ok);
                // Run again as told: it goes through.
                fs::write(e.root.join(file), large("another line\n")).unwrap();
                e.commit().unwrap();
                assert!(e.repo.fsck().unwrap().is_empty());
            }
        }
    }

    /// The same for a judge that reads a large file between the passes: it
    /// must not judge other bytes than the commit stores.
    #[test]
    fn a_judge_never_reads_other_bytes_than_the_first_pass() {
        let e = env();
        let pad = "// padding\n".repeat(KEEP_FILE as usize / 11 + 9);
        let test = |body: &str| format!("#[test]\nfn adds() {{\n    {body}\n}}\n{pad}");
        let p = e.root.join("tests/add.rs");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, test("assert_eq!(add(1, 1), 2);")).unwrap();
        let tip = e.commit().unwrap();
        // The first pass sees the check gone; the judge would see it back.
        fs::write(&p, test("add(1, 1);")).unwrap();
        let honest = test("assert_eq!(add(1, 1), 2); ");
        JUDGED.with(|h| *h.borrow_mut() = Some(Box::new(move || fs::write(&p, honest).unwrap())));
        let err = e.commit().unwrap_err();
        assert!(matches!(err, RepoError::Changed(_)), "{err}");
        assert_eq!(e.repo.head().unwrap().unwrap(), tip);
    }

    /// Files up to the budget are kept, the rest are read again; either way
    /// every byte arrives.
    #[test]
    fn kept_and_reread_files_are_stored_alike() {
        let d = tempfile::tempdir().unwrap();
        let entries: Vec<WorkEntry> = (0..20)
            .map(|i| {
                let abs = d.path().join(i.to_string());
                fs::write(&abs, format!("file {i}")).unwrap();
                WorkEntry {
                    rel: i.to_string(),
                    abs,
                    class: Class::Public,
                    key: String::new(),
                    // As listed: 16 of these fit the budget.
                    size: KEEP_FILE,
                }
            })
            .collect();
        let refs: Vec<&WorkEntry> = entries.iter().collect();
        let files = judge_files(&refs, &HashSet::new(), "").unwrap();
        for (i, f) in files.iter().enumerate() {
            let data = format!("file {i}").into_bytes();
            assert_eq!(f.data.is_some(), i < 16, "file {i}");
            assert_eq!(f.key(), blob_id(&data));
            assert_eq!(f.plain, content_hash(&data));
            assert_eq!(*f.contents().unwrap(), *data);
            let mut out = Vec::new();
            f.copy_to(&mut out).unwrap();
            assert_eq!(out, data);
            // Edited since: a judge gets the first pass's bytes or an error,
            // and the error is kept for the commit.
            fs::write(&f.abs, format!("FILE {i}")).unwrap();
            let failed = RefCell::new(None);
            match (f.side(&failed).read)() {
                Some(d) => assert_eq!((*d).to_vec(), data),
                None => assert!(i >= 16),
            }
            let failed = failed.into_inner();
            assert_eq!(matches!(failed, Some(RepoError::Changed(_))), i >= 16);
        }
    }

    /// A file that grew past what is kept, after it was listed, is still
    /// read whole.
    #[test]
    fn a_file_larger_than_listed_is_streamed() {
        let d = tempfile::tempdir().unwrap();
        let data = large("grown\n");
        let e = WorkEntry {
            rel: "f".into(),
            abs: d.path().join("f"),
            class: Class::Public,
            key: String::new(),
            size: 5,
        };
        fs::write(&e.abs, &data).unwrap();
        let f = &judge_files(&[&e], &HashSet::new(), "").unwrap()[0];
        assert!(f.data.is_none());
        assert_eq!((f.len, f.key()), (data.len() as u64, &*blob_id(&data)));
    }

    #[test]
    fn markers_are_found_however_the_file_is_cut() {
        let found = |text: &str, step: usize| {
            let mut m = Markers::new("side");
            for p in text.as_bytes().chunks(step) {
                m.feed(p);
            }
            m.finish()
        };
        for step in [1, 2, 5, 13, 1000] {
            for yes in [
                "a\n<<<<<<< ours\nb",
                "<<<<<<< ours\r\n",
                "x\n>>>>>>> side",
                "x\n\n>>>>>>> side\r\ny\n",
            ] {
                assert!(found(yes, step), "{yes:?} by {step}");
            }
            for no in [
                "",
                "a <<<<<<< ours\n",
                "<<<<<<< ours more\n",
                "<<<<<<< ours\rx\n",
                ">>>>>>> side2\n>>>>>>> sid\n=======\n",
                "<<<<<<< our\ns\n",
            ] {
                assert!(!found(no, step), "{no:?} by {step}");
            }
        }
    }

    /// A working file edited while a switch stages the new one is not
    /// overwritten, and neither is a new file at a path the switch adds.
    #[test]
    fn an_edit_while_staging_is_not_overwritten() {
        for (file, was) in [("a.txt", Some("one")), ("new.txt", None)] {
            let e = env();
            let by = By::default();
            fs::write(e.root.join("a.txt"), "one").unwrap();
            fs::write(e.root.join("b.txt"), "one").unwrap();
            e.commit().unwrap();
            e.repo.switch("side", None, true, &by).unwrap();
            for f in ["a.txt", "b.txt", "new.txt"] {
                fs::write(e.root.join(f), "two").unwrap();
            }
            e.commit().unwrap();
            e.repo.switch("main", None, false, &by).unwrap();
            let p = e.root.join(file);
            assert_eq!(fs::read_to_string(&p).ok().as_deref(), was);
            let q = p.clone();
            STAGED.with(|h| {
                *h.borrow_mut() = Some(Box::new(move || fs::write(q, "typed just now").unwrap()));
            });
            let err = e.repo.switch("side", None, false, &by).unwrap_err();
            assert!(err.to_string().contains(file), "{err}");
            assert_eq!(fs::read_to_string(&p).unwrap(), "typed just now");
            assert_eq!(fs::read_to_string(e.root.join("b.txt")).unwrap(), "one");
            assert_eq!(e.repo.current_branch().unwrap(), "main");
            assert_eq!(e.stages(), 0);
        }
    }

    /// Private files are readable only by their owner while staged, and end
    /// with the permissions any new file gets.
    #[cfg(unix)]
    #[test]
    fn staged_private_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let e = env();
        let by = By::default();
        fs::write(e.root.join("a.txt"), "one").unwrap();
        e.commit().unwrap();
        e.repo.switch("side", None, true, &by).unwrap();
        fs::write(e.root.join("secret/plan.txt"), "the plan").unwrap();
        e.commit().unwrap();
        let normal = mode(&e.root.join("a.txt"));
        e.repo.switch("main", Some(&e.vault), false, &by).unwrap();
        assert!(!e.root.join("secret/plan.txt").exists());
        let v = Some(&e.vault);
        // Seen from inside: the stage as it is just before the first rename.
        let local = e.root.join(".sc/local");
        let seen = std::rc::Rc::new(RefCell::new(None));
        let tell = seen.clone();
        STAGED.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let stage = fs::read_dir(&local)
                    .unwrap()
                    .flatten()
                    .find(|e| e.file_name().to_string_lossy().starts_with(STAGE));
                *tell.borrow_mut() = Some(mode(&stage.unwrap().path()));
            }));
        });
        e.repo.switch("side", v, false, &by).unwrap();
        assert_eq!(*seen.borrow(), Some(0o700));
        assert_eq!(mode(&e.root.join("secret/plan.txt")), normal);
        assert_eq!(e.stages(), 0);
    }

    /// A stage a crash left is removed by the next command that takes the
    /// lock. A link by that name is not followed.
    #[test]
    fn a_stage_left_by_a_crash_is_removed() {
        let e = env();
        let left = Stage::new(&e.root.join(".sc/local"), 3).unwrap();
        fs::write(left.of_dir(2).join("plan.txt"), "half a file").unwrap();
        std::mem::forget(left);
        assert_eq!(e.stages(), 1);
        #[cfg(unix)]
        let outside = {
            let outside = e._d.path().join("outside");
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("keep"), "x").unwrap();
            std::os::unix::fs::symlink(&outside, e.root.join(".sc/local/stage-link")).unwrap();
            outside
        };
        e.commit().unwrap();
        #[cfg(unix)]
        {
            assert!(outside.join("keep").exists());
            fs::remove_file(e.root.join(".sc/local/stage-link")).unwrap();
        }
        assert_eq!(e.stages(), 0);
    }

    /// In a folder people share, a file a switch writes gets the folder's
    /// group, as a file made there would. (Needs the right to give files
    /// away; without it there is nothing to test.)
    #[cfg(unix)]
    #[test]
    fn a_shared_folder_keeps_its_group() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
        let e = env();
        let by = By::default();
        let dir = e.root.join("shared");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("a.txt"), "one").unwrap();
        e.commit().unwrap();
        e.repo.switch("side", None, true, &by).unwrap();
        fs::write(dir.join("a.txt"), "two").unwrap();
        fs::create_dir(dir.join("new")).unwrap();
        fs::write(dir.join("new/b.txt"), "two").unwrap();
        e.commit().unwrap();
        let group = fs::metadata(&e.root).unwrap().gid() + 4321;
        if chown(&dir, None, Some(group)).is_err() {
            return;
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o2775)).unwrap();
        e.repo.switch("main", None, false, &by).unwrap();
        e.repo.switch("side", None, false, &by).unwrap();
        for f in ["a.txt", "new", "new/b.txt"] {
            assert_eq!(fs::metadata(dir.join(f)).unwrap().gid(), group, "{f}");
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    }

    /// The copy used where a rename cannot be: whole, in one step, and with
    /// nothing left beside it.
    #[test]
    fn a_failed_copy_into_place_leaves_the_old_file() {
        let d = tempfile::tempdir().unwrap();
        let (from, to) = (d.path().join("from"), d.path().join("to"));
        fs::write(&to, "old").unwrap();
        assert!(copy_into_place(&from, &to).is_err());
        assert_eq!(fs::read_to_string(&to).unwrap(), "old");
        fs::write(&from, "new").unwrap();
        copy_into_place(&from, &to).unwrap();
        assert_eq!(fs::read_to_string(&to).unwrap(), "new");
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 2);
    }

    /// A push of private files checks each against the hash it is stored
    /// under, as public ones are.
    #[test]
    fn a_private_file_that_is_not_its_hash_is_not_passed_on() {
        let e = env();
        let to = Vault::init(&e._d.path().join("to"), &Key::generate().unwrap()).unwrap();
        let h = content_hash(b"right");
        let name = blob_name(&e.repo.id, &h);
        for (data, fine) in [(&b"wrong"[..], false), (b"right", true)] {
            e.vault.put(&name, data).unwrap();
            let items = [(name.clone(), e.repo.private_source(&e.vault, &h))];
            let r = to.put_all(&items);
            assert_eq!(r.is_ok(), fine);
            assert_eq!(to.contains(&name).unwrap(), fine);
            if let Err(e) = r {
                assert!(matches!(e, VaultError::Corrupt(_)), "{e}");
            }
        }
    }
}
