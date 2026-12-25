//! Files of any size, in memory that does not grow with them. Design:
//! docs/design.md ("Large files").
//!
//! - **Commit** reads a changed file twice. The first pass ([`judge_files`])
//!   works out its hashes and scans it; the second ([`Recheck`]) reads it
//!   into the store and fails unless the bytes are exactly those of the
//!   first. So what was scanned is what is stored. Small files skip the
//!   second pass: their bytes are kept.
//! - **Checkout** ([`Repo::place`]) writes every file under a hidden name
//!   beside its place, checking each against its id, then checks that no
//!   file it is to replace or remove was edited meanwhile, and only then
//!   renames. A damaged object, a full disk, an edit or a crash before that
//!   leaves the working files as they were.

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
/// What the name of the mark in `local/` of a checkout that is staging
/// starts with. Then comes the id its staged files' names have.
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
    pub blob: String,
    /// The BLAKE3 hash of the contents.
    pub plain: String,
    /// The contents hold a NUL byte.
    nul: bool,
    /// Lines `sc merge` writes around a conflict are in it.
    pub markers: bool,
    /// The secret scan, for a public file.
    pub scan: Option<ScanResult>,
    /// The contents, when they were kept.
    pub(super) data: Option<FileBytes>,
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
            file: crate::within::read_below(&self.abs, &self.rel).map_err(|e| match e.kind() {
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
        read: Box::new(move || match read_plain(e) {
            Ok(d) => Some(Cow::Owned(d)),
            Err(x) => {
                failed.borrow_mut().get_or_insert(x.into());
                None
            }
        }),
    }
}

fn read_plain(e: &WorkEntry) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    crate::within::read_below(&e.abs, &e.rel)?.read_to_end(&mut out)?;
    Ok(out)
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

/// The marks of a merge of `branch` are in the file at `path`. No file, no
/// marks.
pub(super) fn has_markers(path: &Path, branch: &str) -> io::Result<bool> {
    let mut file = match policy::open_plain(path) {
        Ok(f) => f,
        Err(_) => return Ok(false),
    };
    let mut m = Markers::new(branch);
    let mut buf = vec![0; PIECE];
    loop {
        match file.read(&mut buf)? {
            0 => return Ok(m.finish()),
            n => m.feed(&buf[..n]),
        }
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
    let file = crate::within::read_below(&e.abs, &e.rel).map_err(|err| match err.kind() {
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

/// Makes directories only their owner can open.
pub(super) fn private_dir() -> fs::DirBuilder {
    #[allow(unused_mut)]
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b
}

/// Files on their way into the working tree. Each is made in the folder it
/// is for, under a hidden name ([`policy::STAGED`]), so it gets the
/// permissions, access list and group any new file gets there, and is never
/// readable by more people than the file it becomes. A folder that does not
/// exist yet is made whole under such a name.
///
/// Nothing in `sc` lists files with such names. Dropping the stage removes
/// what was not placed. After a crash, the empty file `local/stage-<id>`,
/// made first, tells the next command that takes the repository lock which
/// names to look for ([`sweep_stages`]); no running command shares the lock.
struct Stage {
    mark: PathBuf,
    id: String,
    /// The working folder, held: what is written goes in from there.
    top: Folder,
    root: PathBuf,
    /// What was made and is not placed yet.
    made: Vec<PathBuf>,
}

impl Stage {
    fn new(repo: &Repo) -> Result<Stage> {
        let id = random_hex(8)?;
        let mark = format!("{STAGE}{id}");
        repo.inner()?.make("local")?.create_new(&mark, false)?;
        Ok(Stage {
            mark: repo.dir.join("local").join(mark),
            id,
            top: repo.top()?,
            root: repo.root.clone(),
            made: Vec::new(),
        })
    }

    /// The folder that `path`, in the working folder, is in, and its name.
    fn of<'a>(&self, path: &'a Path) -> io::Result<(Folder, &'a str)> {
        self.top.of(self.below(path))
    }

    fn below<'a>(&self, path: &'a Path) -> &'a Path {
        path.strip_prefix(&self.root).unwrap_or(path)
    }

    /// A new hidden name in the folder `dir`, for a file or a folder.
    fn name_in(&mut self, dir: &Path) -> PathBuf {
        let n = self.made.len();
        let path = dir.join(format!("{}{}-{n}", policy::STAGED, self.id));
        self.made.push(path.clone());
        path
    }
}

/// Removes a staged file or folder. `false`: it is still there.
fn unstage(path: &Path) -> bool {
    let gone = vault::retry_io(|| match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) => Err(e),
    });
    gone.is_ok() || fs::symlink_metadata(path).is_err()
}

impl Drop for Stage {
    fn drop(&mut self) {
        let left = self.made.iter().filter(|p| !unstage(p)).count();
        // What could not be removed is left to the next command.
        if left == 0 {
            let _ = vault::retry_io(|| fs::remove_file(&self.mark));
        }
    }
}

/// Removes what a crashed command left staged. The caller holds the lock.
/// The whole tree is searched, but only after a crash.
pub(super) fn sweep_stages(root: &Path, local: &Path) {
    let marks: Vec<(PathBuf, String)> = fs::read_dir(local)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let id = name.strip_prefix(STAGE)?;
            let id = format!("{}{id}-", policy::STAGED);
            policy::is_staged(&format!("{id}0")).then_some((e.path(), id))
        })
        .collect();
    if marks.is_empty() {
        return;
    }
    let mut left = 0;
    let mut dirs = vec![root.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in fs::read_dir(d).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if policy::is_staged(&name) {
                if marks.iter().any(|(_, id)| name.starts_with(id)) {
                    left += usize::from(!unstage(&e.path()));
                }
            } else if !policy::SKIP_ANYWHERE.contains(&name.as_str())
                // Does not follow links.
                && e.file_type().is_ok_and(|t| t.is_dir())
            {
                dirs.push(e.path());
            }
        }
    }
    if left == 0 {
        for (mark, _) in marks {
            let _ = fs::remove_file(mark);
        }
    }
}

/// What a working file is to become.
#[derive(Clone, Copy)]
pub(super) enum To<'a> {
    /// The stored file.
    Stored(&'a Entry),
    /// These contents, which are nowhere else: flushed to disk.
    Text(&'a [u8]),
    /// Removed.
    Gone,
}

/// What the caller found at a path when it decided it may be replaced or
/// removed.
pub(super) enum Was<'a> {
    Nothing,
    /// A plain file with these contents, and how it looked then, where a
    /// later edit cannot look the same.
    Holds(&'a Entry, Option<Stamp>),
    /// Something whose contents were not read: a link, a folder, a file the
    /// policy never stores.
    Other(fs::FileType, Stamp),
}

impl Was<'_> {
    /// What is at `abs` now.
    pub fn now(abs: &Path) -> io::Result<Was<'static>> {
        Ok(match look(abs)? {
            Some(m) => Was::Other(m.file_type(), Stamp::of(&m)),
            None => Was::Nothing,
        })
    }

    /// Whether `abs` still is this. Only a file whose looks changed, or
    /// that was changed just before it was listed, is read.
    fn still_at(&self, abs: &Path) -> io::Result<bool> {
        let now = look(abs)?;
        Ok(match (self, now) {
            (Was::Nothing, None) => true,
            (Was::Holds(e, seen), Some(m)) if m.is_file() => {
                *seen == Some(Stamp::of(&m))
                    || match hash_file(abs, e.class == Class::Public) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
                        key => key? == e.key,
                    }
            }
            (Was::Other(kind, seen), Some(m)) => (*kind, *seen) == (m.file_type(), Stamp::of(&m)),
            _ => false,
        })
    }
}

/// What is at `path`, not following a link. `None`: nothing.
fn look(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// A working file [`Repo::place`] is to write or remove.
pub(super) struct Target<'a> {
    path: &'a str,
    pub abs: PathBuf,
    to: To<'a>,
    was: Was<'a>,
}

impl<'a> Target<'a> {
    pub fn new(root: &Path, path: &'a str, to: To<'a>, was: Was<'a>) -> Target<'a> {
        let abs = root.join(path);
        Target { path, abs, to, was }
    }

    pub fn path(&self) -> &str {
        self.path
    }

    fn dir(&self) -> &Path {
        self.abs.parent().expect("a stored path is under the root")
    }
}

impl Stage {
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let ((from, name), (to, new)) = (self.of(from)?, self.of(to)?);
        from.rename(name, &to, new)
    }

    /// Moves a staged file to its place, over what is there.
    fn install(&self, from: &Path, to: &Path) -> io::Result<()> {
        // The folder it goes to stays held while the way is cleared.
        let (_dir, _) = self.of(to)?;
        #[cfg(windows)]
        match fs::symlink_metadata(to) {
            Ok(m) if m.file_type().is_symlink() => fs::remove_file(to)?,
            Ok(m) => writable(to, m.permissions())?,
            Err(_) => {}
        }
        self.rename(from, to)
    }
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

/// Checks a private file's hash as the vault hands it over.
pub(super) struct HashTo<W> {
    pub(super) out: W,
    pub(super) hash: blake3::Hasher,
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
pub(super) struct HashFrom<R> {
    pub(super) from: R,
    pub(super) hash: blake3::Hasher,
    pub(super) want: String,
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
        let v = v.ok_or(RepoError::OnlyInVault)?;
        let mut to = HashTo {
            out,
            hash: blake3::Hasher::new(),
        };
        v.get(&blob_name(&self.id, &e.key), &mut to)
            .map_err(|e| self.not_in_vault(e))?;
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
        let v = v.ok_or(RepoError::OnlyInVault)?;
        v.len_of(&blob_name(&self.id, &e.key))
            .map_err(|e| self.not_in_vault(e))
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

    /// Refuses if a folder on the way to a target is a link: it could lead
    /// a write or a removal out of the tree.
    fn refuse_linked_dirs(&self, targets: &[Target]) -> Result<()> {
        let dirs: HashSet<&Path> = targets.iter().map(Target::dir).collect();
        let mut safe: HashSet<&Path> = HashSet::from([self.root.as_path()]);
        for dir in dirs {
            for d in dir.ancestors() {
                if !safe.insert(d) {
                    break;
                }
                if look(d)?.is_some_and(|m| m.is_symlink()) {
                    return Err(RepoError::Usage(format!(
                        "refused: {} is a symlink",
                        d.display()
                    )));
                }
            }
        }
        Ok(())
    }

    /// Writes files into the working tree and removes files from it. All
    /// new ones are staged and checked first, and every file to replace or
    /// remove is checked to be what the caller found: until then, any error
    /// leaves the tree as it was. The caller holds the lock.
    pub(super) fn place(&self, targets: &[Target], v: Option<&Vault>) -> Result<()> {
        if targets.is_empty() {
            return Ok(());
        }
        #[cfg(test)]
        tests::listed();
        self.refuse_linked_dirs(targets)?;
        // The folders files go to that are not there yet, each under the
        // topmost of them, which is renamed into place whole.
        let mut dirs: BTreeMap<&Path, Option<&Path>> = BTreeMap::new();
        let mut in_the_way = targets
            .iter()
            .find(|t| matches!(t.was, Was::Other(kind, _) if kind.is_dir()))
            .map(|t| t.abs.as_path());
        for t in targets.iter().filter(|t| !matches!(t.to, To::Gone)) {
            if dirs.contains_key(t.dir()) {
                continue;
            }
            let mut new = None;
            for d in t.dir().ancestors() {
                match look(d)? {
                    None => new = Some(d),
                    Some(m) if m.is_dir() => break,
                    // A file where a folder goes would stop the renames
                    // below part way.
                    Some(_) => {
                        in_the_way = in_the_way.or(Some(d));
                        break;
                    }
                }
            }
            dirs.insert(t.dir(), new);
        }
        if let Some(p) = in_the_way {
            return Err(RepoError::Usage(format!(
                "refused: {} is a file on one side and a folder on the other, which is not supported yet. No file was touched",
                p.display()
            )));
        }
        let mut stage = Stage::new(self)?;
        // Staged and final path of each new folder.
        let mut new_dirs: BTreeMap<&Path, PathBuf> = BTreeMap::new();
        for new in dirs.values().flatten() {
            if !new_dirs.contains_key(new) {
                let above = new.parent().expect("under the root");
                new_dirs.insert(new, stage.name_in(above));
            }
        }
        for (dir, new) in &dirs {
            if let Some(new) = new {
                let rest = dir.strip_prefix(new).expect("an ancestor");
                stage.top.make(stage.below(&new_dirs[new].join(rest)))?;
            }
        }
        // Each file to write, where it is staged and whether that is in a
        // new folder.
        let writes: Vec<(&Target, PathBuf, bool)> = targets
            .iter()
            .filter(|t| !matches!(t.to, To::Gone))
            .map(|t| match dirs[t.dir()] {
                Some(new) => {
                    let rest = t.abs.strip_prefix(new).expect("an ancestor");
                    (t, new_dirs[new].join(rest), true)
                }
                None => (t, stage.name_in(t.dir()), false),
            })
            .collect();
        try_par_map(&writes, 2, |(t, staged, _)| {
            let (dir, name) = stage.of(staged)?;
            let mut out = dir.create_new(name, false)?;
            match t.to {
                To::Stored(e) => self.write_entry(e, v, &mut out)?,
                To::Text(text) => {
                    out.write_all(text)?;
                    out.sync_all()?;
                }
                To::Gone => {}
            }
            Ok(())
        })?;
        #[cfg(test)]
        tests::staged();
        // Staging can take minutes: what the caller found may have changed.
        self.refuse_linked_dirs(targets)?;
        try_par_map(targets, 64, |t| {
            if t.was.still_at(&t.abs)? {
                return Ok(());
            }
            Err(RepoError::Usage(format!(
                "refused: {} changed while this command was preparing to replace or remove it. No file was touched; look at it, then run the command again",
                t.path
            )))
        })?;
        // Working files can be rebuilt from the repository, so they are
        // replaced in one step each but not flushed one by one.
        let mut whole: HashSet<&Path> = HashSet::new();
        for (new, staged) in &new_dirs {
            // If someone made that folder meanwhile, or this fails, its files
            // go in one by one.
            if look(new)?.is_none() && stage.rename(staged, new).is_ok() {
                whole.insert(new);
            }
        }
        try_par_map(&writes, 8, |(t, staged, in_new)| {
            if *in_new {
                if whole.contains(dirs[t.dir()].expect("a new folder")) {
                    return Ok(());
                }
                stage.top.make(stage.below(t.dir()))?;
            }
            Ok(stage.install(staged, &t.abs)?)
        })?;
        if whole.len() == new_dirs.len() {
            // Nothing is left to remove.
            stage.made.clear();
        }
        try_par_map(targets, 64, |t| {
            if !matches!(t.to, To::Gone) {
                return Ok(());
            }
            match stage
                .of(&t.abs)
                .and_then(|(dir, name)| dir.remove_file(name))
            {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                done => Ok(done?),
            }
        })?;
        let flush: BTreeSet<PathBuf> = targets
            .iter()
            .filter(|t| matches!(t.to, To::Text(_)))
            .map(|t| t.dir().to_path_buf())
            .collect();
        sync_dirs(&flush.into_iter().collect::<Vec<_>>())?;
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
        /// Runs once between listing the files of a commit and reading them,
        /// once between the two passes of a commit or an import, once after a checkout
        /// was decided on and before it stages, and once between its staging
        /// and its first rename: the moments another program could change a
        /// file, which no test could hit from outside.
        static KEYED: Hook = const { RefCell::new(None) };
        static JUDGED: Hook = const { RefCell::new(None) };
        static LISTED: Hook = const { RefCell::new(None) };
        static STAGED: Hook = const { RefCell::new(None) };
    }

    fn run(h: &'static std::thread::LocalKey<Hook>) {
        if let Some(f) = h.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    pub fn keyed() {
        run(&KEYED);
    }

    pub fn judged() {
        run(&JUDGED);
    }

    /// `f` runs the next time that [`judged`] is reached.
    pub fn when_judged(f: impl FnOnce() + 'static) {
        JUDGED.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub fn listed() {
        run(&LISTED);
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

        /// Marks of stages, and staged files and folders.
        fn stages(&self) -> usize {
            let marks = fs::read_dir(self.root.join(".sc/local"))
                .unwrap()
                .filter(|e| {
                    let name = e.as_ref().unwrap().file_name();
                    name.to_string_lossy().starts_with(STAGE)
                })
                .count();
            marks + staged_in(&self.root).len()
        }

        fn put(&self, p: &str, data: impl AsRef<[u8]>) -> PathBuf {
            let f = self.root.join(p);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(&f, data).unwrap();
            f
        }

        fn switch(&self, to: &str) -> Result<()> {
            let new = !self.repo.branches().unwrap().contains_key(to);
            self.repo.switch(to, Some(&self.vault), new, &By::default())
        }

        fn status(&self) -> Vec<String> {
            let changes = self.repo.status().unwrap();
            changes.into_iter().map(|c| c.path).collect()
        }
    }

    /// Every staged file and folder under `root`.
    fn staged_in(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for e in fs::read_dir(root).unwrap().flatten() {
            if policy::is_staged(&e.file_name().to_string_lossy()) {
                out.push(e.path());
            } else if e.file_type().unwrap().is_dir() {
                out.extend(staged_in(&e.path()));
            }
        }
        out
    }

    fn at(hook: &'static std::thread::LocalKey<Hook>, f: impl FnOnce() + 'static) {
        hook.with(|h| *h.borrow_mut() = Some(Box::new(f)));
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
                let mut f = fs::OpenOptions::new().append(true).open(p).unwrap();
                f.write_all(b"more").unwrap();
            }),
            ("shrunk", |p| {
                let f = fs::OpenOptions::new().write(true).open(p).unwrap();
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

    /// The rules in a commit are the ones its files were judged by: the first
    /// time they are stored, when they changed, and when a half-saved file
    /// was empty for a moment (nothing public, so nothing to ask about).
    #[test]
    fn rules_swapped_before_they_are_read_again_are_not_committed() {
        let closed = "public **\nprivate secret/**\nprivate more/**\n";
        for (first, judged) in [(true, closed), (false, closed), (false, "")] {
            let e = env();
            let p = e.put("secret/plan.txt", "the plan");
            let tip = (!first).then(|| e.commit().unwrap());
            let rules = e.put(policy::POLICY_FILE, judged);
            let to = rules.clone();
            KEYED.with(|h| {
                *h.borrow_mut() = Some(Box::new(move || fs::write(&to, "public **\n").unwrap()));
            });
            let err = e.commit().unwrap_err();
            assert!(
                matches!(&err, RepoError::Changed(p) if p == policy::POLICY_FILE),
                "{judged:?}: {err}"
            );
            assert_eq!(e.repo.head().unwrap(), tip);
            // Put back and run again, as told: it goes through.
            fs::write(&rules, closed).unwrap();
            assert!(p.exists());
            e.commit().unwrap();
        }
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
                    seen: None,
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
            seen: None,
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

    /// The same for every file a command removes or writes a merged text
    /// over, whichever command, and whether the edit comes after the command
    /// listed the tree or after it staged: it refuses and nothing changed.
    #[test]
    fn an_edit_while_staging_is_never_lost() {
        let lines = |a: &str, z: &str| format!("{a}\n1\n2\n3\n4\n5\n6\n7\n8\n{z}\n");
        // What to do on `main`, and the file edited meanwhile.
        type Run = fn(&Env) -> Result<()>;
        let v = |e: &Env, b: &str| {
            let r = e.repo.merge(b, &By::default(), Some(&e.vault));
            r.map(|_| ())
        };
        let switch: Run = |e| e.switch("side");
        let merge: Run = |e| {
            let r = e.repo.merge("side", &By::default(), Some(&e.vault));
            r.map(|_| ())
        };
        let abort: Run = |e| e.repo.merge_abort(Some(&e.vault));
        for (what, run, file) in [
            ("removed", switch, "main-only/notes.txt"),
            ("removed private", switch, "secret/main.txt"),
            ("replaced", switch, "t.txt"),
            ("merged text", merge, "t.txt"),
            ("removed by them", merge, "old.txt"),
            ("brought in", abort, "new.txt"),
            ("put back", abort, "clash.txt"),
        ] {
            for hook in [&LISTED, &STAGED] {
                let e = env();
                e.put("t.txt", lines("a", "z"));
                e.put("old.txt", "old");
                e.put("clash.txt", "base\n");
                e.commit().unwrap();
                e.switch("side").unwrap();
                e.put("t.txt", lines("a", "side"));
                e.put("new.txt", "from side");
                fs::remove_file(e.root.join("old.txt")).unwrap();
                e.commit().unwrap();
                e.switch("main").unwrap();
                e.put("t.txt", lines("main", "z"));
                e.put("main-only/notes.txt", "v1");
                e.put("secret/main.txt", "v1");
                e.commit().unwrap();
                if what == "brought in" || what == "put back" {
                    e.switch("side").unwrap();
                    e.put("clash.txt", "side\n");
                    e.commit().unwrap();
                    e.switch("main").unwrap();
                    e.put("clash.txt", "main\n");
                    e.commit().unwrap();
                    v(&e, "side").unwrap();
                }
                let tip = e.repo.head().unwrap();
                let files = [
                    "t.txt",
                    "old.txt",
                    "clash.txt",
                    "new.txt",
                    "secret/main.txt",
                ];
                let read = || files.map(|f| fs::read(e.root.join(f)).ok());
                let was = read();
                let p = e.root.join(file);
                let q = p.clone();
                at(hook, move || fs::write(q, "typed just now").unwrap());
                let err = run(&e).unwrap_err().to_string();
                assert!(err.contains(file) && err.contains("changed while"), "{err}");
                assert_eq!(fs::read_to_string(&p).unwrap(), "typed just now", "{what}");
                for ((f, was), now) in files.iter().zip(was).zip(read()) {
                    assert!(*f == file || was == now, "{what}: {f} changed");
                }
                assert_eq!(e.repo.head().unwrap(), tip);
                assert_eq!(e.repo.current_branch().unwrap(), "main");
                assert_eq!(e.stages(), 0);
                // Told to look and run it again: put back, it goes through.
                if what != "brought in" && what != "put back" {
                    let c = e.repo.head().unwrap().unwrap();
                    let good = e.repo.read_file(&c, file, Some(&e.vault)).unwrap();
                    fs::write(&p, good).unwrap();
                }
                run(&e).unwrap();
            }
        }
    }

    /// An edit in the clock tick the file was listed in, to the same size,
    /// leaves no trace in what the file system says of the file. The file is
    /// read then, and also when only its times changed.
    #[test]
    fn an_edit_its_times_do_not_show_is_seen() {
        let e = env();
        let p = e.put("a.txt", "one");
        let entry = |data: &str| Entry {
            class: Class::Public,
            key: blob_id(data.as_bytes()),
        };
        let (one, two) = (entry("one"), entry("two"));
        let now = Stamp::of(&fs::metadata(&p).unwrap());
        assert!(Was::Holds(&one, None).still_at(&p).unwrap());
        assert!(!Was::Holds(&two, None).still_at(&p).unwrap());
        // Known by its looks: not read. Else read, and touching it is fine.
        assert!(Was::Holds(&two, Some(now)).still_at(&p).unwrap());
        for other in [
            Stamp(now.0 + 1, now.1, now.2, now.3),
            Stamp(now.0, now.1 + 1, now.2, now.3),
            Stamp(now.0, now.1, now.2 + 1, now.3),
            Stamp(now.0, now.1, now.2, now.3 + 1),
        ] {
            assert!(Was::Holds(&one, Some(other)).still_at(&p).unwrap());
            assert!(!Was::Holds(&two, Some(other)).still_at(&p).unwrap());
        }
        // Looks are trusted only from more than a tick before the listing.
        const S: u128 = 1_000_000_000;
        for (stamp, now, trusted) in [
            (Stamp(1, 9 * S + 5, 9 * S + 7, 1), 9 * S + 7 + S / 20, false),
            (Stamp(1, 9 * S + 5, 9 * S + 7, 1), 9 * S + 8 + S / 20, true),
            (Stamp(1, 7 * S + 5, 9 * S + 7, 1), 9 * S + 8, false),
            (Stamp(1, 9 * S + 7, 7 * S + 5, 1), 9 * S + 8, false),
            // Whole seconds: the clock may tick every two.
            (Stamp(1, 9 * S, 0, 0), 11 * S, false),
            (Stamp(1, 9 * S, 0, 0), 11 * S + 1, true),
            (Stamp(1, 0, 0, 0), 11 * S, false),
        ] {
            assert_eq!(stamp.settled(now), trusted, "{stamp:?} at {now}");
        }
        assert!(Was::Nothing.still_at(&e.root.join("no")).unwrap());
        assert!(Was::Nothing.still_at(&p.join("under-a-file")).unwrap());
        assert!(!Was::Nothing.still_at(&p).unwrap());
        assert!(!Was::Holds(&one, None).still_at(&e.root).unwrap());
        let was = Was::now(&p).unwrap();
        assert!(was.still_at(&p).unwrap());
        fs::write(&p, "longer").unwrap();
        assert!(!was.still_at(&p).unwrap());
        assert!(!Was::now(&e.root).unwrap().still_at(&p).unwrap());
        // Where the system tells files apart by size and time only.
        let looks = Stamp::of(&fs::metadata(&p).unwrap());
        let folder = fs::metadata(&e.root).unwrap().file_type();
        assert!(!Was::Other(folder, looks).still_at(&p).unwrap());

        // And so a listing trusts a file only some time after its last edit.
        let pol = Policy::load(&e.root).unwrap();
        let seen = || {
            let work = e.repo.working_entries(&pol).unwrap();
            seen_in(&work, "a.txt")
        };
        fs::write(&p, "just now").unwrap();
        assert_eq!(seen(), None);
        std::thread::sleep(std::time::Duration::from_millis(120));
        assert_eq!(seen(), Some(Stamp::of(&fs::metadata(&p).unwrap())));
    }

    #[test]
    fn staged_names_are_told_exactly() {
        let id = "0123456789abcdef";
        for (name, staged) in [
            (format!(".sc-stage~0-{id}-0"), true),
            (format!(".sc-stage~0-{id}-12345"), true),
            (format!(".sc-stage~0-{id}-"), false),
            (format!(".sc-stage~0-{id}-1a"), false),
            (format!(".sc-stage~0-{id}"), false),
            (format!(".sc-stage~0-{id}0-1"), false),
            (format!(".sc-stage~0-{}-1", &id[1..]), false),
            (format!(".sc-stage~0-{}g-1", &id[1..]), false),
            (format!("x.sc-stage~0-{id}-1"), false),
        ] {
            assert_eq!(policy::is_staged(&name), staged, "{name}");
        }
    }

    /// Staged files have the permissions of the files they become, so a
    /// private one is never readable by more people. They are where new
    /// files in that folder are made.
    #[cfg(unix)]
    #[test]
    fn staged_files_are_as_readable_as_the_final_ones() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let e = env();
        e.put("a.txt", "one");
        e.put("secret/plan.txt", "one");
        e.commit().unwrap();
        e.switch("side").unwrap();
        e.put("secret/plan.txt", "the plan");
        e.put("secret/new/deep/b.txt", "the plan");
        e.commit().unwrap();
        let (normal, dir) = (mode(&e.root.join("a.txt")), mode(&e.root));
        e.switch("main").unwrap();
        assert!(!e.root.join("secret/new").exists());
        let root = e.root.clone();
        let seen = std::rc::Rc::new(RefCell::new(Vec::new()));
        let tell = seen.clone();
        at(&STAGED, move || {
            for p in staged_in(&root) {
                let file = if p.is_dir() {
                    p.join("deep/b.txt")
                } else {
                    p.clone()
                };
                assert_eq!(p.parent().unwrap(), root.join("secret"));
                assert_eq!(fs::read_to_string(&file).unwrap(), "the plan");
                tell.borrow_mut().push((p.is_dir(), mode(&p), mode(&file)));
            }
        });
        e.switch("side").unwrap();
        seen.borrow_mut().sort_unstable();
        assert_eq!(
            *seen.borrow(),
            [(false, normal, normal), (true, dir, normal)]
        );
        for (f, want) in [
            ("secret/plan.txt", normal),
            ("secret/new", dir),
            ("secret/new/deep", dir),
            ("secret/new/deep/b.txt", normal),
        ] {
            assert_eq!(mode(&e.root.join(f)), want, "{f}");
        }
        assert_eq!(e.stages(), 0);
    }

    /// A folder whose access list gives new files other permissions gives
    /// them to the files a switch writes too, in new folders as well.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_with_a_default_acl_keeps_it() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let e = env();
        e.put("secret/a.txt", "one");
        e.commit().unwrap();
        e.switch("side").unwrap();
        e.put("secret/a.txt", "two");
        e.put("secret/new/b.txt", "two");
        e.commit().unwrap();
        e.switch("main").unwrap();
        let dir = e.root.join("secret");
        // `setfacl -d -m u::rwx,g::---,o::--- secret`, without the tool.
        let py = "import os,struct,sys; os.setxattr(sys.argv[1], 'system.posix_acl_default', \
                  struct.pack('<I',2)+b''.join(struct.pack('<HHI',t,p,2**32-1) for t,p in ((1,7),(4,0),(32,0))))";
        let ok = std::process::Command::new("python3")
            .args(["-c", py])
            .arg(&dir)
            .status()
            .is_ok_and(|s| s.success());
        assert!(ok, "needs a filesystem with ACLs");
        let root = e.root.clone();
        at(&STAGED, move || {
            for p in staged_in(&root) {
                assert_eq!(mode(&p) & 0o077, 0, "{}", p.display());
            }
        });
        e.switch("side").unwrap();
        for f in ["a.txt", "new", "new/b.txt"] {
            assert_eq!(mode(&dir.join(f)) & 0o077, 0, "{f}");
        }
        e.switch("main").unwrap();
        assert_eq!(mode(&dir.join("a.txt")), 0o600);
    }

    /// What a crash left staged is seen by nothing in `sc`, and removed by
    /// the next command that takes the lock: only that, wherever it is, and
    /// never through a link.
    #[test]
    fn a_stage_left_by_a_crash_is_hidden_then_removed() {
        let e = env();
        e.put("src/deep/a.txt", "one");
        e.commit().unwrap();
        let mut left = Stage::new(&e.repo).unwrap();
        let secret = format!("k = {}{}", "AKIA", "QZ7WX2PLM4TR8VNB");
        fs::write(left.name_in(&e.root.join("src/deep")), &secret).unwrap();
        let folder = left.name_in(&e.root);
        fs::create_dir_all(folder.join("x/y")).unwrap();
        fs::write(folder.join("x/y/plan.txt"), &secret).unwrap();
        assert_eq!(left.made.len(), 2);
        std::mem::forget(left);
        assert_eq!(e.stages(), 3);
        // Another repository's, which may be running.
        let other = e
            .root
            .join("src")
            .join(format!("{}{}-0", policy::STAGED, "ab".repeat(8)));
        fs::write(&other, "x").unwrap();
        // A name that is only alike is the user's file, and refused as such.
        let alike = e.put("src/.sc-stage~0-mine", "x");
        assert!(e.repo.status().is_err());
        fs::remove_file(alike).unwrap();

        assert_eq!(e.status(), Vec::<String>::new());
        let pol = Policy::load(&e.root).unwrap();
        let seen = policy::check_tree(&e.root, &pol).unwrap();
        let seen: Vec<&str> = seen.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(seen, [policy::POLICY_FILE, "src/deep/a.txt"]);
        // It may be private: an agent is not told there is nothing private.
        assert!(e.repo.has_private_files().unwrap());
        assert!(matches!(e.commit(), Err(RepoError::NothingToCommit(_))));
        // No commit from elsewhere can hold a file that would be hidden.
        assert!(check_stored_path(&format!("src/{}{}-0", policy::STAGED, "ab".repeat(8))).is_err());

        // (That commit took the lock.)
        assert_eq!(staged_in(&e.root), std::slice::from_ref(&other));
        fs::remove_file(other).unwrap();
        assert_eq!(e.stages(), 0);
        assert!(!e.repo.has_private_files().unwrap());

        // What cannot be removed is left to the next command, so its mark is.
        #[cfg(target_os = "linux")]
        {
            let mut left = Stage::new(&e.repo).unwrap();
            left.made.push("/proc/version".into());
            drop(left);
            assert_eq!(e.stages(), 1);
        }
        #[cfg(unix)]
        {
            let mut left = Stage::new(&e.repo).unwrap();
            let outside = e._d.path().join("outside");
            fs::create_dir(&outside).unwrap();
            let kept = left.name_in(&outside);
            fs::write(&kept, "x").unwrap();
            fs::write(outside.join("keep"), "x").unwrap();
            std::os::unix::fs::symlink(&outside, e.root.join("src/link")).unwrap();
            std::os::unix::fs::symlink(&outside, left.name_in(&e.root)).unwrap();
            std::mem::forget(left);
            e.repo.create_branch("other", None, &By::default()).unwrap();
            assert_eq!(e.stages(), 0);
            assert!(kept.exists() && outside.join("keep").exists());
        }
    }

    /// Someone makes the folder a switch is about to add, with a file of
    /// their own in it: theirs stays and ours go in beside it. A file there
    /// instead of the folder stops the switch.
    #[test]
    fn a_new_folder_made_meanwhile_is_not_replaced() {
        for file in [false, true] {
            let e = env();
            e.put("a.txt", "one");
            e.commit().unwrap();
            e.switch("side").unwrap();
            e.put("new/b.txt", "two");
            e.put("new/c/d.txt", "two");
            e.commit().unwrap();
            e.switch("main").unwrap();
            let dir = e.root.join("new");
            let d = dir.clone();
            at(&STAGED, move || {
                if file {
                    fs::write(d, "mine").unwrap();
                } else {
                    fs::create_dir(&d).unwrap();
                    fs::write(d.join("mine.txt"), "mine").unwrap();
                }
            });
            let r = e.switch("side");
            assert_eq!(r.is_err(), file, "{r:?}");
            if file {
                assert_eq!(fs::read_to_string(&dir).unwrap(), "mine");
                assert_eq!(e.repo.current_branch().unwrap(), "main");
            } else {
                assert_eq!(e.status(), ["new/mine.txt"]);
                assert_eq!(fs::read_to_string(dir.join("c/d.txt")).unwrap(), "two");
            }
            assert_eq!(e.stages(), 0);
        }
    }

    /// An empty folder someone made meanwhile keeps its permissions.
    #[cfg(unix)]
    #[test]
    fn an_empty_folder_made_meanwhile_is_kept() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let e = env();
        e.put("a.txt", "one");
        e.commit().unwrap();
        e.switch("side").unwrap();
        e.put("new/b.txt", "two");
        e.commit().unwrap();
        e.switch("main").unwrap();
        let dir = e.root.join("new");
        let d = dir.clone();
        at(&STAGED, move || {
            fs::DirBuilder::new().mode(0o700).create(d).unwrap()
        });
        e.switch("side").unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(e.status(), Vec::<String>::new());
        assert_eq!(e.stages(), 0);
    }

    /// A merge writes over no file of the user's that is not tracked, unless
    /// it is the same. (Here one the policy never stores: any other would
    /// show in `sc status` and stop the merge.) The folder of a merged text
    /// is flushed before the merge is recorded: it is stored nowhere yet.
    #[test]
    fn a_merge_does_not_go_over_an_untracked_file() {
        let lines = |a: &str, z: &str| format!("{a}\n1\n2\n3\n4\n5\n6\n7\n8\n{z}\n");
        for (mine, fine) in [
            ("mine".to_string(), false),
            (lines("moved main", "z"), true),
        ] {
            let e = env();
            e.put("a.txt", lines("moved", "z"));
            e.put("t.txt", lines("a", "z"));
            e.commit().unwrap();
            e.switch("side").unwrap();
            fs::create_dir(e.root.join("b")).unwrap();
            fs::rename(e.root.join("a.txt"), e.root.join("b/a.txt")).unwrap();
            e.put("t.txt", lines("a", "side"));
            e.commit().unwrap();
            e.switch("main").unwrap();
            e.put("a.txt", lines("moved main", "z"));
            e.put("t.txt", lines("main", "z"));
            let policy = "public **\nprivate secret/**\nnever b/**\n";
            e.put(policy::POLICY_FILE, policy);
            e.commit().unwrap();
            let p = e.put("b/a.txt", &mine);
            assert_eq!(e.status(), Vec::<String>::new());
            let tip = e.repo.head().unwrap();
            #[cfg(unix)]
            stream_tests::flushed();
            let r = e.repo.merge("side", &By::default(), Some(&e.vault));
            if fine {
                r.unwrap();
                #[cfg(unix)]
                assert!(stream_tests::flushed().contains(&e.root));
            } else {
                let err = r.unwrap_err().to_string();
                assert!(err.contains("b/a.txt is not tracked"), "{err}");
                assert_eq!(e.repo.head().unwrap(), tip);
                let t = fs::read_to_string(e.root.join("t.txt")).unwrap();
                assert_eq!(t, lines("main", "z"));
            }
            assert_eq!(fs::read_to_string(p).unwrap(), mine);
        }
    }

    /// No switch, merge or abort writes or removes through a folder that was
    /// replaced by a link, before it began or while it staged.
    #[cfg(unix)]
    #[test]
    fn nothing_is_written_or_removed_through_a_link() {
        use std::os::unix::fs::symlink;
        // `d/a.txt` is on main only, `d/b.txt` on side only.
        let two = || {
            let e = env();
            e.put("0.txt", "one");
            e.put("d/a.txt", "one");
            e.commit().unwrap();
            e.switch("side").unwrap();
            fs::remove_file(e.root.join("d/a.txt")).unwrap();
            e.put("0.txt", "two");
            e.put("d/b.txt", "two");
            e.commit().unwrap();
            let out = e._d.path().join("outside");
            fs::create_dir(&out).unwrap();
            fs::write(out.join("a.txt"), "one").unwrap();
            (e, out)
        };
        let swap = |root: &Path, out: &Path| {
            let _ = fs::remove_dir_all(root.join("d"));
            symlink(out, root.join("d")).unwrap();
        };
        let names = |d: &Path| {
            let mut n: Vec<_> = fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            n.sort();
            n
        };
        let refused = |e: &Env, out: &Path, r: Result<()>| {
            let err = r.unwrap_err().to_string();
            STAGED.with(|h| h.borrow_mut().take());
            assert!(err.contains("is a symlink"), "{err}");
            assert_eq!(names(out), ["a.txt"]);
            assert_eq!(e.stages(), 0);
        };
        // Meanwhile: neither the new file nor the removal of the old one.
        for hook in [&LISTED, &STAGED] {
            let (e, out) = two();
            e.switch("main").unwrap();
            let (root, o) = (e.root.clone(), out.clone());
            at(hook, move || swap(&root, &o));
            let r = e.switch("side");
            refused(&e, &out, r);
            assert_eq!(fs::read_to_string(e.root.join("0.txt")).unwrap(), "one");
        }
        // From here on it must be refused before anything is staged.
        let never = || at(&STAGED, || panic!("staged through a link"));
        // Before: a branch without the folder, and a link by its name.
        let (e, out) = two();
        e.switch("main").unwrap();
        fs::remove_dir_all(e.root.join("d")).unwrap();
        e.commit().unwrap();
        symlink(&out, e.root.join("d")).unwrap();
        assert_eq!(e.status(), Vec::<String>::new());
        never();
        let r = e.switch("side");
        refused(&e, &out, r);
        // Abort.
        let (e, out) = two();
        e.switch("main").unwrap();
        e.put("0.txt", "main");
        e.commit().unwrap();
        e.repo
            .merge("side", &By::default(), Some(&e.vault))
            .unwrap();
        fs::write(out.join("a.txt"), "outside").unwrap();
        swap(&e.root, &out);
        never();
        let r = e.repo.merge_abort(Some(&e.vault));
        // (`d/a.txt` is gone from the merge, so abort would put it back.)
        refused(&e, &out, r);
        assert_eq!(fs::read_to_string(out.join("a.txt")).unwrap(), "outside");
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

    /// ... and neither is one written into the tree, nor one whose vault
    /// entry is shorter or longer than it says.
    #[test]
    fn a_private_file_that_is_not_its_hash_is_not_checked_out() {
        let e = env();
        e.put("a.txt", "one");
        e.put("secret/p.txt", "one");
        e.commit().unwrap();
        e.switch("side").unwrap();
        e.put("a.txt", "two");
        e.put("secret/p.txt", "right");
        e.commit().unwrap();
        e.switch("main").unwrap();
        let name = blob_name(&e.repo.id, &content_hash(b"right"));
        e.vault.put(&name, &b"wrong"[..]).unwrap();
        let err = e.switch("side").unwrap_err();
        assert!(matches!(err, RepoError::Corrupt(_)), "{err}");
        assert_eq!(e.status(), Vec::<String>::new());
        assert_eq!(e.repo.current_branch().unwrap(), "main");
        assert_eq!(e.stages(), 0);
        e.vault.put(&name, &b"right"[..]).unwrap();
        e.switch("side").unwrap();
    }

    /// A binary file is not read by the integrity judge, so here it is the
    /// second pass itself, into the store and into the vault, that refuses.
    /// What it had sealed until then is gone from the vault.
    #[test]
    fn a_binary_changed_between_the_passes_is_refused() {
        fn count(d: &Path) -> usize {
            let e = fs::read_dir(d).unwrap().map(|e| e.unwrap().path());
            e.map(|p| if p.is_dir() { count(&p) } else { 1 }).sum()
        }
        for file in ["mesh.bin", "secret/mesh.bin"] {
            let e = env();
            e.put("small.txt", "1");
            e.put("secret/small.txt", "1");
            let tip = e.commit().unwrap();
            // Longer than the vault's chunks, each with bytes of its own.
            let mut data = vec![0u8; 9 << 20];
            data.truncate(if file.starts_with("secret") {
                5 << 20
            } else {
                KEEP_FILE as usize + 99
            });
            for (i, b) in data.iter_mut().enumerate().step_by(4096) {
                *b = (i >> 12) as u8;
            }
            let p = e.put(file, &data);
            e.put("secret/small.txt", "2");
            let vault = e._d.path().join("v");
            let (was, objects) = (count(&vault), stored(&e.repo));
            let entries = e.vault.list().unwrap().len();
            at(&JUDGED, move || {
                *data.last_mut().unwrap() ^= 1;
                fs::write(&p, data).unwrap();
            });
            let r = e.commit();
            assert!(
                matches!(&r, Err(RepoError::Changed(p)) if p == file),
                "{file}: {r:?}"
            );
            assert_eq!(e.repo.head().unwrap().unwrap(), tip);
            assert_eq!(count(&vault), was, "{file}");
            assert_eq!(e.vault.list().unwrap().len(), entries, "{file}");
            assert_eq!(stored(&e.repo), objects);
            e.commit().unwrap();
            assert!(e.vault.verify().unwrap().is_empty());
        }
    }

    /// A pipe in a file's place between the passes, or before the first, is
    /// a file that changed. Opening it would wait for ever for a writer,
    /// with the lock held.
    #[cfg(unix)]
    #[test]
    fn a_pipe_in_a_files_place_is_refused_at_once() {
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for file in ["mesh.bin", "secret/mesh.bin"] {
                let e = env();
                e.put("small.txt", "1");
                e.commit().unwrap();
                let p = e.put(file, vec![0u8; KEEP_FILE as usize + 99]);
                let pipe = move |p: &Path| {
                    fs::remove_file(p).unwrap();
                    let made = std::process::Command::new("mkfifo").arg(p).status();
                    assert!(made.unwrap().success());
                };
                let q = p.clone();
                at(&JUDGED, move || pipe(&q));
                let r = e.commit();
                assert!(
                    matches!(&r, Err(RepoError::Changed(p)) if p == file),
                    "{r:?}"
                );
                // And in the first pass, and where a listed file is hashed.
                let entry = WorkEntry {
                    rel: file.into(),
                    abs: p.clone(),
                    class: Class::Public,
                    key: String::new(),
                    size: KEEP_FILE + 99,
                    seen: None,
                };
                let r = judge_files(&[&entry], &HashSet::new(), "").map(|_| ());
                assert!(
                    matches!(&r, Err(RepoError::Changed(p)) if p == file),
                    "{r:?}"
                );
                assert!(hash_file(&p, true).is_err());
                let failed = RefCell::new(None);
                assert!((working_side(&entry, &failed).read)().is_none());
                assert!(failed.into_inner().is_some());
                // A link to a file outside is no plain file either.
                fs::remove_file(&p).unwrap();
                std::os::unix::fs::symlink(e.root.join("small.txt"), &p).unwrap();
                let r = judge_files(&[&entry], &HashSet::new(), "").map(|_| ());
                assert!(
                    matches!(&r, Err(RepoError::Changed(p)) if p == file),
                    "{r:?}"
                );
                assert!(policy::open_plain(&e.root.join("small.txt")).is_ok());
            }
            done.send(()).unwrap();
        });
        let r = wait.recv_timeout(std::time::Duration::from_secs(60));
        assert!(
            r.is_ok(),
            "{r:?}: still waiting for the pipe, or failed above"
        );
    }

    /// `sc integrity` on the working tree fails when a changed file cannot
    /// be read, rather than judging without it.
    #[test]
    fn an_unreadable_working_file_is_not_judged_as_fine() {
        let e = env();
        let test = |body: &str| format!("#[test]\nfn adds() {{ {body} }}\n");
        let p = e.put("tests/add.rs", test("assert_eq!(add(1, 1), 2);"));
        e.commit().unwrap();
        fs::write(&p, test("add(1, 1);")).unwrap();
        assert!(!e.repo.integrity_working(None).unwrap().is_empty());
        at(&JUDGED, move || fs::remove_file(p).unwrap());
        assert!(e.repo.integrity_working(None).is_err());
    }

    /// Whether a large stored file is binary is known from any NUL in it,
    /// however far in, and from its size; without that a merge would hold
    /// all three versions to find out.
    #[test]
    fn a_large_binary_is_known_by_its_nul() {
        let e = env();
        let entry = |data: &[u8], class: Class| {
            let name = if class == Class::Public {
                "f"
            } else {
                "secret/f"
            };
            e.put(name, data);
            e.commit().unwrap();
            let c = e.repo.head().unwrap().unwrap();
            e.repo.snapshot(&c, Some(&e.vault)).unwrap()[name].clone()
        };
        let is = |x: &Entry| e.repo.large_binary(x, Some(&e.vault)).unwrap();
        for class in [Class::Public, Class::Private] {
            let text = large("a line\n");
            assert!(!is(&entry(&text, class)));
            let mut nul = text;
            *nul.last_mut().unwrap() = 0;
            assert!(is(&entry(&nul, class)));
            // Small: for the caller, who reads it anyway.
            assert!(!is(&entry(b"a\0b", class)));
            let huge = "a line\n".repeat(MAX_OBJECT as usize / 7 + 1);
            assert!(is(&entry(huge.as_bytes(), class)));
        }
    }

    /// An audit's "before" of a file no audit reads is not read either.
    #[test]
    fn an_audits_before_is_capped() {
        let e = env();
        for (len, read) in [
            (integrity::MAX_READ, true),
            (integrity::MAX_READ + 1, false),
        ] {
            let data = vec![b'a'; len];
            e.put("f.txt", &data);
            let c = e.commit().unwrap();
            let entry = &e.repo.snapshot(&c, None).unwrap()["f.txt"];
            assert_eq!(e.repo.read_for_audit(entry, None), read.then_some(data));
        }
    }

    /// The limits (small in these tests): a file past [`MAX_OBJECT`] is
    /// stored, cloned, checked and switched to, and only what needs it in
    /// memory refuses it. One past [`MAX_FILE`] is refused by a commit, and
    /// by a copy and `fsck` when it is in the store already.
    #[test]
    fn the_size_limits_hold_everywhere() {
        let e = env();
        e.put("a.txt", "one");
        e.commit().unwrap();
        e.switch("side").unwrap();
        let big = vec![7u8; MAX_OBJECT as usize + 1];
        let c = {
            e.put("big.txt", &big);
            e.commit().unwrap()
        };
        let r = e.repo.read_file(&c, "big.txt", None);
        assert!(matches!(r, Err(RepoError::TooLarge(..))), "{r:?}");
        let (by, v) = (By::default(), Some(&e.vault));
        let to = e._d.path().join("c");
        let (clone, _) = Repo::clone_from(&e.root, &to, &by, v, v).unwrap();
        assert!(clone.fsck().unwrap().is_empty());
        clone.switch("main", v, false, &by).unwrap();
        clone.switch("side", v, false, &by).unwrap();
        assert!(fs::read(to.join("big.txt")).unwrap() == big);

        let huge = vec![7u8; MAX_FILE as usize + 1];
        e.put("huge.txt", &huge);
        let err = e.commit().unwrap_err().to_string();
        assert!(err.contains("too large to store"), "{err}");
        let id = blob_id(&huge);
        let dir = e.root.join(".sc/objects").join(&id[..2]);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(&id[2..]), framed("blob", &huge)).unwrap();
        let bad = e.repo.fsck().unwrap();
        assert!(bad.len() == 1 && bad[0].contains(&id), "{bad:?}");
        let err = clone
            .copy_blobs_from(&e.repo, std::slice::from_ref(&id))
            .unwrap_err();
        assert!(err.to_string().contains("larger than allowed"), "{err}");
        assert!(!clone.has_object(&id));
        // A tree or a commit is read whole, so its limit is that of memory.
        let tree = framed("tree", &big);
        let id = crypto::hex(blake3::hash(&tree).as_bytes());
        let dir = e.root.join(".sc/objects").join(&id[..2]);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(&id[2..]), &tree).unwrap();
        fs::create_dir_all(to.join(".sc/objects").join(&id[..2])).unwrap();
        let err = clone.copy_object_from(&e.repo, "tree", &id).unwrap_err();
        assert!(err.to_string().contains("larger than allowed"), "{err}");
    }
}
