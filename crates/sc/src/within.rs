//! Writing below a folder without being led out of it.
//!
//! A path is looked up anew by every call that is given it. Whoever can write
//! in the folder, such as an agent whose sandbox ends at its edge, can swap a
//! folder on the way for a link between `sc`'s look at it and `sc`'s write,
//! which then lands wherever the link leads, with the person's rights.
//!
//! So everything `sc` writes, renames or removes in a working folder or in
//! its `.sc` goes through a [`Folder`]: opened one step at a time from the
//! top, refusing links, and held while it is used. On Unix each act names the
//! held folder, not its path. On Windows a folder that is held like this
//! cannot be renamed or removed, so its path keeps leading to it.
//!
//! The way to the top itself is the person's, links included.
//!
//! What is read of a working file to be stored or shown goes the same way
//! ([`read_below`]): a folder swapped for a link would have a file of the
//! person's from elsewhere committed, or shown to the agent.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

/// What is at a name. Links are not followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Folder,
    File,
    Link,
    Other,
}

/// A folder held open.
#[derive(Debug)]
pub(crate) struct Folder {
    /// As it was called when it was opened, for messages (and on Windows).
    path: PathBuf,
    #[cfg(unix)]
    held: std::os::fd::OwnedFd,
    /// It and the folders above it, up to the top.
    #[cfg(not(unix))]
    held: Vec<std::sync::Arc<File>>,
}

fn refused(path: &Path, what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("refused: {} {what}", crate::repo::for_git(path).display()),
    )
}

/// The parts of a path below a folder; nothing that leads up or elsewhere.
fn parts(rel: &Path) -> io::Result<Vec<&std::ffi::OsStr>> {
    rel.components()
        .filter(|c| *c != Component::CurDir)
        .map(|c| match c {
            Component::Normal(n) => Ok(n),
            _ => Err(refused(rel, "is not below this folder")),
        })
        .collect()
}

/// The last part of `rel` and the folder it is in.
fn split(rel: &Path) -> io::Result<(&Path, &str)> {
    let name = rel
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| refused(rel, "has no name"))?;
    Ok((rel.parent().unwrap_or(Path::new("")), name))
}

/// Opens the plain file at `abs`, which is `rel` below a folder, to read it.
/// Links on the way from that folder are refused; what is not (or no longer)
/// a plain file is `NotFound`, and never waited for.
pub(crate) fn read_below(abs: &Path, rel: &str) -> io::Result<File> {
    let depth = parts(Path::new(rel))?.len();
    let top = abs
        .ancestors()
        .nth(depth)
        .ok_or_else(|| refused(abs, "is not below a folder"))?;
    let gone = |_| {
        let what = format!("{} is no longer a plain file", abs.display());
        io::Error::new(io::ErrorKind::NotFound, what)
    };
    // As the system has the names: `rel` has stand-ins for what is not text.
    let below = abs.strip_prefix(top).map_err(io::Error::other)?;
    let (Some(up), Some(name)) = (below.parent(), below.file_name()) else {
        return Err(refused(abs, "has no name"));
    };
    let dir = match Folder::open(top)?.at(up) {
        // A link or a file where a folder was when it was listed.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::NotADirectory
            ) =>
        {
            return Err(gone(e));
        }
        r => r?,
    };
    dir.open_read(name)
}

/// Reads a rules file at the top of a working folder. One that is a link to
/// rules kept elsewhere counts, but only if they are rules: a complaint about
/// a line would show a line of whatever the link leads to.
/// `NotFound` only when nothing is there, since no rules is an answer.
pub(crate) fn read_rules(
    root: &Path,
    name: &str,
    are_rules: impl Fn(&str) -> bool,
) -> io::Result<Vec<u8>> {
    let at = root.join(name);
    let mut out = Vec::new();
    let link = match read_below(&at, name) {
        Ok(mut f) => return io::Read::read_to_end(&mut f, &mut out).map(|_| out),
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        Err(e) => match fs::symlink_metadata(&at) {
            Ok(m) => m.file_type().is_symlink(),
            Err(_) => return Err(e),
        },
    };
    let no = || refused(&at, "is no plain file, nor a link to one with such rules");
    if !link {
        return Err(no());
    }
    let to = fs::canonicalize(&at).map_err(|_| no())?;
    let f = crate::policy::open_plain(&to).map_err(|_| no())?;
    // Rules are short; what is longer is something else.
    io::Read::read_to_end(&mut io::Read::take(f, 1 << 20), &mut out).map_err(|_| no())?;
    match std::str::from_utf8(&out) {
        Ok(t) if out.len() < 1 << 20 && are_rules(t) => Ok(out),
        _ => Err(no()),
    }
}

impl Folder {
    /// The folder `rel` below this one. An error when it is not there, or
    /// when a link is on the way.
    pub fn at(&self, rel: impl AsRef<Path>) -> io::Result<Folder> {
        self.walk(rel.as_ref(), false)
    }

    /// As [`Folder::at`], making what is missing.
    pub fn make(&self, rel: impl AsRef<Path>) -> io::Result<Folder> {
        self.walk(rel.as_ref(), true)
    }

    fn walk(&self, rel: &Path, make: bool) -> io::Result<Folder> {
        let mut at = self.again()?;
        for part in parts(rel)? {
            let part = Path::new(part);
            at = match at.step(part) {
                Err(e) if make && e.kind() == io::ErrorKind::NotFound => {
                    match at.make_one(part) {
                        // Somebody else made it meanwhile.
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                        r => r?,
                    }
                    at.step(part)?
                }
                r => r?,
            };
        }
        Ok(at)
    }

    /// The folder that holds `rel`, and its name there.
    pub fn of<'a>(&self, rel: &'a (impl AsRef<Path> + ?Sized)) -> io::Result<(Folder, &'a str)> {
        let (dir, name) = split(rel.as_ref())?;
        Ok((self.at(dir)?, name))
    }

    /// Writes `data` to `rel`, making folders on the way, so that a crash
    /// leaves the old file or the new one. A link at `rel` is replaced.
    pub fn put(&self, rel: impl AsRef<Path>, data: &[u8]) -> io::Result<()> {
        self.put_as(rel, data, true, false)
    }

    /// As [`Folder::put`]: `flushed` to disk, or only for the owner to read.
    pub fn put_as(
        &self,
        rel: impl AsRef<Path>,
        data: &[u8],
        flushed: bool,
        owner_only: bool,
    ) -> io::Result<()> {
        let (dir, name) = split(rel.as_ref())?;
        let dir = self.make(dir)?;
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
        let tmp = format!(".tmp-{}", crate::crypto::hex(&rnd));
        let r = (|| {
            let mut f = dir.create_new(&tmp, owner_only)?;
            f.write_all(data)?;
            if flushed {
                f.sync_all()?;
            }
            drop(f);
            dir.rename(&tmp, &dir, name)?;
            if flushed { dir.sync() } else { Ok(()) }
        })();
        if r.is_err() {
            let _ = dir.remove_file(&tmp);
        }
        r
    }

    /// A new, empty file at `rel`, over whatever is there: a link is removed
    /// and not followed, also one in place of a folder on the way.
    pub fn anew(&self, rel: impl AsRef<Path>) -> io::Result<File> {
        self.take_out(&rel)?;
        let (dir, name) = split(rel.as_ref())?;
        self.make(dir)?.create_new(name, false)
    }

    /// Removes whatever is at `rel`, a folder with all in it too, and
    /// whatever is on the way there and is no folder. Never what a link
    /// leads to. Nothing there is no error.
    pub fn take_out(&self, rel: impl AsRef<Path>) -> io::Result<()> {
        let (dir, name) = split(rel.as_ref())?;
        let mut at = self.again()?;
        for part in parts(dir)? {
            match at.kind(part)? {
                None => return Ok(()),
                Some(Kind::Folder) => at = at.step(Path::new(part))?,
                Some(_) => return at.remove_one(split(Path::new(part))?.1),
            }
        }
        match at.kind(name)? {
            None => Ok(()),
            Some(Kind::Folder) => fs::remove_dir_all(at.path.join(name)),
            Some(_) => at.remove_one(name),
        }
    }

    /// A file or a link. Windows removes a link to a folder as a folder.
    fn remove_one(&self, name: &str) -> io::Result<()> {
        self.remove_file(name)
            .or_else(|e| self.remove_folder(name).map_err(|_| e))
    }

    /// Opens `rel` to add at its end, making it and folders on the way. Only
    /// a plain file: a link there could lead to the person's shell settings.
    pub fn append(&self, rel: impl AsRef<Path>) -> io::Result<File> {
        let (dir, name) = split(rel.as_ref())?;
        let dir = self.make(dir)?;
        dir.only_plain(name, dir.open_append(name)?)
    }

    /// Cuts the plain file `rel` to its first `len` bytes. Windows does not
    /// let a file that is open to add to it be cut.
    pub fn cut(&self, rel: impl AsRef<Path>, len: u64) -> io::Result<()> {
        let (dir, name) = split(rel.as_ref())?;
        let dir = self.at(dir)?;
        dir.only_plain(name, dir.open_to_cut(name)?)?.set_len(len)
    }

    fn only_plain(&self, name: &str, f: File) -> io::Result<File> {
        let m = f.metadata()?;
        if !m.is_file() {
            return Err(refused(&self.path.join(name), "is not a plain file"));
        }
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::nlink(&m) > 1 {
            return Err(refused(
                &self.path.join(name),
                "is a hard link: another name, maybe elsewhere, is the same file. Replace it by a copy of itself",
            ));
        }
        Ok(f)
    }

    /// Opens the plain file `rel` to read it. A link or a pipe there is an
    /// error, and never waited for.
    pub fn open_file(&self, rel: impl AsRef<Path>) -> io::Result<File> {
        let (dir, name) = split(rel.as_ref())?;
        let dir = self.at(dir)?;
        dir.open_read(name.as_ref()).map_err(|e| {
            let what = match dir.kind(name) {
                Ok(Some(Kind::Link)) => "is a symlink",
                Ok(Some(Kind::Folder | Kind::Other)) => "is not a plain file",
                _ => return e,
            };
            refused(&dir.path.join(name), what)
        })
    }

    /// Removes the empty folders `rel`, the one above it and so on, up to
    /// this one; stops at one that is not empty.
    pub fn prune(&self, rel: impl AsRef<Path>) {
        let mut rel = rel.as_ref();
        while rel.file_name().is_some() {
            let gone = self.of(rel).and_then(|(dir, name)| dir.remove_folder(name));
            if gone.is_err() {
                break;
            }
            rel = rel.parent().unwrap_or(Path::new(""));
        }
    }
}

#[cfg(unix)]
mod sys {
    use super::*;
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use std::os::fd::OwnedFd;

    /// Only to name things in it. Not to read it: a folder may forbid that.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const HOLD: OFlags = OFlags::PATH;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const HOLD: OFlags = OFlags::RDONLY;

    fn flags() -> OFlags {
        HOLD | OFlags::DIRECTORY | OFlags::CLOEXEC
    }

    impl Folder {
        /// Holds the folder `top`.
        pub fn open(top: &Path) -> io::Result<Folder> {
            Ok(Folder {
                held: rustix::fs::open(top, flags(), Mode::empty())?,
                path: top.to_path_buf(),
            })
        }

        pub(super) fn again(&self) -> io::Result<Folder> {
            Ok(Folder {
                held: self.held.try_clone()?,
                path: self.path.clone(),
            })
        }

        pub(super) fn step(&self, name: &Path) -> io::Result<Folder> {
            let path = self.path.join(name);
            match rustix::fs::openat(&self.held, name, flags() | OFlags::NOFOLLOW, Mode::empty()) {
                Ok(held) => Ok(Folder { path, held }),
                // What it says of a link differs between systems.
                Err(e) => match self.kind(name)? {
                    Some(Kind::Link) => Err(refused(&path, "is a symlink")),
                    _ => Err(e.into()),
                },
            }
        }

        pub(super) fn make_one(&self, name: &Path) -> io::Result<()> {
            Ok(rustix::fs::mkdirat(
                &self.held,
                name,
                Mode::from_raw_mode(0o777),
            )?)
        }

        /// What is at `name`, if anything.
        pub fn kind(&self, name: impl AsRef<Path>) -> io::Result<Option<Kind>> {
            let s = rustix::fs::statat(&self.held, name.as_ref(), AtFlags::SYMLINK_NOFOLLOW);
            match s {
                Ok(s) => Ok(Some(match FileType::from_raw_mode(s.st_mode) {
                    FileType::Directory => Kind::Folder,
                    FileType::RegularFile => Kind::File,
                    FileType::Symlink => Kind::Link,
                    _ => Kind::Other,
                })),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            }
        }

        /// A new file. An error when something has that name.
        pub fn create_new(&self, name: &str, owner_only: bool) -> io::Result<File> {
            let how = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
            self.file(name, how, if owner_only { 0o600 } else { 0o666 })
        }

        pub(super) fn open_to_cut(&self, name: &str) -> io::Result<File> {
            self.open_append(name)
        }

        pub(super) fn open_append(&self, name: &str) -> io::Result<File> {
            // Without NONBLOCK a pipe there would wait for a reader.
            let how = OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::APPEND
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC;
            self.file(name, how, 0o666)
                .map_err(|e| match self.kind(name) {
                    Ok(Some(Kind::Link)) => refused(&self.path.join(name), "is a symlink"),
                    _ => e,
                })
        }

        pub(super) fn open_read(&self, name: &std::ffi::OsStr) -> io::Result<File> {
            let how = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let gone = || {
                let what = format!(
                    "{} is no longer a plain file",
                    self.path.join(name).display()
                );
                io::Error::new(io::ErrorKind::NotFound, what)
            };
            match self.file(name, how, 0) {
                Ok(f) if f.metadata()?.is_file() => Ok(f),
                Ok(_) => Err(gone()),
                // A link or a socket does not open at all.
                Err(e) => match self.kind(name)? {
                    Some(Kind::File) => Err(e),
                    _ => Err(gone()),
                },
            }
        }

        fn file(&self, name: impl rustix::path::Arg, how: OFlags, mode: u32) -> io::Result<File> {
            #[allow(clippy::useless_conversion)] // 16 bits on macOS
            let mode = Mode::from_raw_mode(mode.try_into().expect("a small number"));
            let f: OwnedFd = rustix::fs::openat(&self.held, name, how, mode)?;
            Ok(f.into())
        }

        /// Gives `name` the name `new` in `to`, over what is there.
        pub fn rename(&self, name: &str, to: &Folder, new: &str) -> io::Result<()> {
            Ok(rustix::fs::renameat(&self.held, name, &to.held, new)?)
        }

        /// Removes a file or a link, never what it leads to.
        pub fn remove_file(&self, name: &str) -> io::Result<()> {
            Ok(rustix::fs::unlinkat(&self.held, name, AtFlags::empty())?)
        }

        /// Removes an empty folder.
        pub fn remove_folder(&self, name: &str) -> io::Result<()> {
            Ok(rustix::fs::unlinkat(&self.held, name, AtFlags::REMOVEDIR)?)
        }

        /// The permissions of the plain file `name`.
        #[allow(clippy::useless_conversion)] // 16 bits on macOS
        pub fn permissions(&self, name: &str) -> io::Result<Option<fs::Permissions>> {
            use std::os::unix::fs::PermissionsExt;
            match rustix::fs::statat(&self.held, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(s) if FileType::from_raw_mode(s.st_mode) == FileType::RegularFile => Ok(Some(
                    fs::Permissions::from_mode(u32::from(s.st_mode) & 0o7777),
                )),
                _ => Ok(None),
            }
        }

        /// Flushes the names in it to disk.
        pub fn sync(&self) -> io::Result<()> {
            let how = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            match rustix::fs::openat(&self.held, ".", how, Mode::empty()) {
                Ok(f) => File::from(f).sync_all(),
                // A folder that cannot be read is written all the same.
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
                Err(e) => Err(e.into()),
            }
        }
    }
}

#[cfg(not(unix))]
mod sys {
    use super::*;
    use crate::vault::retry_io;
    use std::fs::OpenOptions;
    use std::sync::Arc;

    /// Opens a folder so that nobody can rename or remove it meanwhile. For
    /// that it has to ask to read it; asking for less counts for nothing.
    #[cfg(windows)]
    fn hold(path: &Path) -> io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;
        const READ_AND_WRITE: u32 = 1 | 2; // FILE_SHARE_*, without DELETE
        const FOLDER: u32 = 0x0200_0000; // FILE_FLAG_BACKUP_SEMANTICS
        const LINK_ITSELF: u32 = 0x0020_0000; // FILE_FLAG_OPEN_REPARSE_POINT
        retry_io(|| {
            OpenOptions::new()
                .read(true)
                .share_mode(READ_AND_WRITE)
                .custom_flags(FOLDER | LINK_ITSELF)
                .open(path)
        })
    }

    #[cfg(not(windows))]
    fn hold(path: &Path) -> io::Result<File> {
        File::open(path)
    }

    impl Folder {
        /// Holds the folder `top`.
        pub fn open(top: &Path) -> io::Result<Folder> {
            // Where it leads: held as a link, it could lead elsewhere later.
            let path = fs::canonicalize(top)?;
            Ok(Folder {
                held: vec![Arc::new(hold(&path)?)],
                path,
            })
        }

        pub(super) fn again(&self) -> io::Result<Folder> {
            Ok(Folder {
                held: self.held.clone(),
                path: self.path.clone(),
            })
        }

        pub(super) fn step(&self, name: &Path) -> io::Result<Folder> {
            let path = self.path.join(name);
            let f = hold(&path)?;
            // Of what is held, not of what has the name by now.
            let t = f.metadata()?.file_type();
            if t.is_symlink() {
                return Err(refused(&path, "is a symlink"));
            }
            if !t.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("{} is not a folder", path.display()),
                ));
            }
            let mut held = self.held.clone();
            held.push(Arc::new(f));
            Ok(Folder { path, held })
        }

        pub(super) fn make_one(&self, name: &Path) -> io::Result<()> {
            fs::create_dir(self.path.join(name))
        }

        /// What is at `name`, if anything.
        pub fn kind(&self, name: impl AsRef<Path>) -> io::Result<Option<Kind>> {
            match fs::symlink_metadata(self.path.join(name)) {
                Ok(m) if m.is_symlink() => Ok(Some(Kind::Link)),
                Ok(m) if m.is_dir() => Ok(Some(Kind::Folder)),
                Ok(m) if m.is_file() => Ok(Some(Kind::File)),
                Ok(_) => Ok(Some(Kind::Other)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }

        /// A new file. An error when something has that name.
        pub fn create_new(&self, name: &str, _owner_only: bool) -> io::Result<File> {
            let at = self.path.join(name);
            retry_io(|| OpenOptions::new().write(true).create_new(true).open(&at))
        }

        pub(super) fn open_read(&self, name: &std::ffi::OsStr) -> io::Result<File> {
            let at = self.path.join(name);
            let mut how = OpenOptions::new();
            how.read(true);
            // The link itself, not what it leads to; a folder opens too.
            #[cfg(windows)]
            std::os::windows::fs::OpenOptionsExt::custom_flags(&mut how, 0x0220_0000);
            let f = retry_io(|| how.open(&at))?;
            if !f.metadata()?.is_file() {
                let what = format!("{} is no longer a plain file", at.display());
                return Err(io::Error::new(io::ErrorKind::NotFound, what));
            }
            Ok(f)
        }

        pub(super) fn open_to_cut(&self, name: &str) -> io::Result<File> {
            self.open_plain(name, OpenOptions::new().write(true))
        }

        pub(super) fn open_append(&self, name: &str) -> io::Result<File> {
            self.open_plain(name, OpenOptions::new().create(true).append(true))
        }

        fn open_plain(&self, name: &str, how: &mut OpenOptions) -> io::Result<File> {
            let at = self.path.join(name);
            #[cfg(windows)]
            std::os::windows::fs::OpenOptionsExt::custom_flags(how, 0x0020_0000);
            let f = retry_io(|| how.open(&at))?;
            if f.metadata()?.file_type().is_symlink() {
                return Err(refused(&at, "is a symlink"));
            }
            Ok(f)
        }

        /// Gives `name` the name `new` in `to`, over what is there.
        pub fn rename(&self, name: &str, to: &Folder, new: &str) -> io::Result<()> {
            let (from, to) = (self.path.join(name), to.path.join(new));
            retry_io(|| fs::rename(&from, &to))
        }

        /// Removes a file or a link, never what it leads to.
        pub fn remove_file(&self, name: &str) -> io::Result<()> {
            let at = self.path.join(name);
            retry_io(|| fs::remove_file(&at))
        }

        /// Removes an empty folder.
        pub fn remove_folder(&self, name: &str) -> io::Result<()> {
            // A link to a folder is removed by this call too, only itself.
            fs::remove_dir(self.path.join(name))
        }

        /// The permissions of the plain file `name`.
        pub fn permissions(&self, name: &str) -> io::Result<Option<fs::Permissions>> {
            Ok(fs::symlink_metadata(self.path.join(name))
                .ok()
                .filter(fs::Metadata::is_file)
                .map(|m| m.permissions()))
        }

        /// Flushes the names in it to disk. Windows does that by itself.
        pub fn sync(&self) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T214: what tests left where the original ones go back leads nowhere.
    #[test]
    fn t214_a_file_put_anew_follows_no_link() {
        let (_d, top, out) = top();
        fs::write(out.join("mine"), "mine").unwrap();
        let f = Folder::open(&top).unwrap();
        let put = |rel: &str| {
            f.anew(rel).unwrap().write_all(b"new").unwrap();
            assert_eq!(fs::read(top.join(rel)).unwrap(), b"new", "{rel}");
        };
        // In place of a folder on the way, of the file, and deeper.
        link(&out, &top.join("gone"));
        put("gone/mine");
        link(&out, &top.join("a/b/mine"));
        put("a/b/mine");
        fs::create_dir_all(top.join("a/c/mine/x")).unwrap();
        link(&out, &top.join("a/c/mine/x/y"));
        put("a/c/mine");
        fs::hard_link(out.join("mine"), top.join("hard")).unwrap();
        put("hard");
        // Something else than a folder on the way.
        put("hard/below");
        link(&out, &top.join("way"));
        f.take_out("way/mine").unwrap();
        assert!(fs::symlink_metadata(top.join("way")).is_err());
        f.take_out("way/mine").unwrap();
        assert_eq!(fs::read(out.join("mine")).unwrap(), b"mine");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
    }

    fn top() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let (top, out) = (d.path().join("top"), d.path().join("out"));
        fs::create_dir_all(top.join("a/b")).unwrap();
        fs::create_dir(&out).unwrap();
        (d, top, out)
    }

    fn link(to: &Path, at: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(to, at).unwrap();
        // A junction: Windows lets anybody make one, unlike a symlink.
        #[cfg(windows)]
        assert!(
            std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                // It takes a `/` for the start of an option.
                .args([at, to].map(|p| p.display().to_string().replace('/', "\\")))
                .output()
                .unwrap()
                .status
                .success()
        );
    }

    #[test]
    fn it_does_what_the_paths_did() {
        let (_d, top, _) = top();
        let f = Folder::open(&top).unwrap();
        f.put("n/e/w.txt", b"one").unwrap();
        f.put("n/e/w.txt", b"two").unwrap();
        assert_eq!(fs::read(top.join("n/e/w.txt")).unwrap(), b"two");
        f.append("n/log").unwrap().write_all(b"1").unwrap();
        f.append("n/log").unwrap().write_all(b"2").unwrap();
        assert_eq!(fs::read(top.join("n/log")).unwrap(), b"12");
        // Also while it is open to add to, as when a log is mended.
        let mut log = f.append("n/log").unwrap();
        f.cut("n/log", 1).unwrap();
        log.write_all(b"3").unwrap();
        drop(log);
        assert_eq!(fs::read(top.join("n/log")).unwrap(), b"13");
        let (dir, name) = f.of("n/e/w.txt").unwrap();
        assert_eq!(dir.kind(name).unwrap(), Some(Kind::File));
        assert_eq!(dir.kind("none").unwrap(), None);
        let read = |rel: &str| io::read_to_string(f.open_file(rel)?);
        assert_eq!(read("n/e/w.txt").unwrap(), "two");
        assert_eq!(read("n/none").unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(read("n/e").is_err(), "a folder is no file");
        assert!(dir.create_new(name, false).is_err());
        dir.rename(name, &f.at("a").unwrap(), "w").unwrap();
        assert_eq!(fs::read(top.join("a/w")).unwrap(), b"two");
        drop(dir);
        // Up to the first that is not empty.
        f.prune("n/e");
        assert!(!top.join("n/e").exists() && top.join("n/log").exists());
        f.at("a").unwrap().remove_file("w").unwrap();
        f.prune("a/b");
        assert!(!top.join("a").exists() && top.exists());
        assert_eq!(
            fs::read_dir(&top).unwrap().count(),
            1,
            "nothing is left over"
        );
        for bad in ["../x", "/x", "a/../../x", "", "."] {
            assert!(f.put(bad, b"x").is_err(), "{bad:?}");
        }
        assert_eq!(f.at("no").unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(f.at("n/log").is_err(), "a file is no folder");
    }

    #[test]
    fn a_link_on_the_way_is_refused() {
        let (_d, top, out) = top();
        link(&out, &top.join("l"));
        let f = Folder::open(&top).unwrap();
        for rel in ["l/x", "l/y/x"] {
            let e = f.put(rel, b"x").unwrap_err();
            assert!(e.to_string().contains("l is a symlink"), "{e}");
            assert!(f.append(rel).is_err() && f.cut(rel, 0).is_err());
        }
        fs::write(out.join("x"), b"theirs").unwrap();
        assert!(f.open_file("l/x").is_err());
        fs::remove_file(out.join("x")).unwrap();
        assert!(f.at("l").is_err());
        assert_eq!(f.kind("l").unwrap(), Some(Kind::Link));
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
        // On the way to the top they are the person's.
        link(&top, &out.join("home"));
        Folder::open(&out.join("home"))
            .unwrap()
            .put("x", b"x")
            .unwrap();
        assert!(top.join("x").exists());
    }

    /// What this is for: the folder is swapped after it was looked at. It
    /// cannot be on Windows, and elsewhere that changes nothing.
    #[test]
    fn a_folder_that_is_held_cannot_be_swapped_for_a_link() {
        let (d, top, out) = top();
        fs::write(top.join("a/old"), "old").unwrap();
        fs::write(out.join("old"), "theirs").unwrap();
        let a = Folder::open(&top).unwrap().at("a").unwrap();
        let away = d.path().join("away");
        let swapped = fs::rename(top.join("a"), &away).is_ok();
        assert_eq!(swapped, cfg!(not(windows)));
        if swapped {
            link(&out, &top.join("a"));
        }
        a.put("new", b"mine").unwrap();
        a.make("deep/er").unwrap();
        a.append("log").unwrap().write_all(b"x").unwrap();
        assert_eq!(
            io::read_to_string(a.open_file("old").unwrap()).unwrap(),
            "old"
        );
        a.rename("old", &a, "older").unwrap();
        a.remove_file("older").unwrap();
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
        assert_eq!(fs::read(out.join("old")).unwrap(), b"theirs");
        let real = if swapped { away } else { top.join("a") };
        assert!(real.join("new").exists() && real.join("deep/er").exists());
        assert!(!real.join("old").exists());
    }

    /// For reading: only a plain file in the folder itself is one.
    #[test]
    fn t223_what_a_link_leads_to_is_not_read() {
        let (_d, top, out) = top();
        fs::write(out.join("key"), "secret").unwrap();
        fs::write(top.join("a/f"), "mine").unwrap();
        let read = |rel: &str| {
            let mut s = String::new();
            let mut f = read_below(&top.join(rel), rel)?;
            io::Read::read_to_string(&mut f, &mut s).map(|_| s)
        };
        assert_eq!(read("a/f").unwrap(), "mine");
        link(&out, &top.join("l"));
        #[cfg(unix)]
        link(&out.join("key"), &top.join("k"));
        for no in ["l/key", "k", "a", "a/f/x", "none", "none/x"] {
            assert_eq!(
                read(no).unwrap_err().kind(),
                io::ErrorKind::NotFound,
                "{no}"
            );
        }
        assert_eq!(
            read_rules(&top, "none", |_| true).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        // Rules may be kept elsewhere. What is not rules is not shown.
        #[cfg(unix)]
        {
            assert_eq!(read_rules(&top, "k", |_| true).unwrap(), b"secret");
            let e = read_rules(&top, "k", |_| false).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
            assert!(!e.to_string().contains("secret"), "{e}");
            assert!(read_rules(&top, "l", |_| true).is_err());
            fs::write(out.join("key"), "#\n".repeat(1 << 19)).unwrap();
            assert!(read_rules(&top, "k", |_| true).is_err());
        }
    }

    /// A link instead of the file itself.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_name_is_replaced_never_followed() {
        let (_d, top, out) = top();
        fs::write(out.join("rc"), "mine").unwrap();
        let f = Folder::open(&top).unwrap();
        for name in ["log", "file"] {
            link(&out.join("rc"), &top.join(name));
        }
        let e = f.append("log").unwrap_err();
        assert!(e.to_string().contains("is a symlink"), "{e}");
        assert!(f.cut("log", 0).is_err());
        let e = f.open_file("log").unwrap_err();
        assert!(e.to_string().contains("is a symlink"), "{e}");
        assert!(f.create_new("log", false).is_err());
        assert!(f.permissions("log").unwrap().is_none());
        f.put("file", b"new").unwrap();
        f.remove_file("log").unwrap();
        assert_eq!(fs::read(out.join("rc")).unwrap(), b"mine");
        assert_eq!(fs::read(top.join("file")).unwrap(), b"new");
        // Another name of a file elsewhere is that file.
        fs::hard_link(out.join("rc"), top.join("hard")).unwrap();
        assert!(f.append("hard").is_err() && f.cut("hard", 0).is_err());
        f.put("hard", b"new").unwrap();
        assert_eq!(fs::read(out.join("rc")).unwrap(), b"mine");
        // Nor does something else there make it wait.
        let fifo = std::process::Command::new("mkfifo")
            .arg(top.join("p"))
            .status();
        assert!(fifo.unwrap().success());
        assert!(f.append("p").is_err());
        assert!(f.open_file("p").is_err());
        use std::os::unix::fs::PermissionsExt;
        f.put_as("secret", b"x", true, true).unwrap();
        let mode = fs::metadata(top.join("secret"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
