//! The data directory: the one place where the host keeps its database,
//! backups and repositories. Everything here is about refusing a directory
//! that is not safe to use before anything is written to it.

use crate::error::DbError;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

/// The database file.
pub const DB_FILE: &str = "host.db";
/// Present while a restore moves files; the host refuses to start then.
pub const RESTORING: &str = "restore.unfinished";
const HOST_LOCK: &str = "host.lock";
const USE_LOCK: &str = "use.lock";
/// Held by a program beside the host for as long as it changes the database.
pub(crate) const TURN_LOCK: &str = "turn.lock";

type Result<T> = std::result::Result<T, DbError>;

/// How the caller will use the directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// Run the host: only one at a time.
    Host,
    /// A command that works beside a running host.
    Beside,
    /// Replace the database: nobody else may have it open.
    Alone,
}

/// A checked data directory, locked for one [`Use`] until dropped.
#[derive(Debug)]
pub struct DataDir {
    root: PathBuf,
    how: Use,
    // The OS drops both when the process ends, however it ends.
    _locks: Vec<File>,
}

fn bad(msg: String) -> DbError {
    DbError::Unsafe(msg)
}

impl DataDir {
    /// Checks `path`, creating it (owner only) if it is missing, and takes
    /// the locks for `how`.
    pub fn open(path: &Path, how: Use) -> Result<DataDir> {
        if path.is_relative() {
            return Err(bad(format!(
                "the data directory must be an absolute path, not {}",
                path.display()
            )));
        }
        match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(bad(format!(
                    "{} is a link: name the real data directory",
                    path.display()
                )));
            }
            Ok(m) if !m.is_dir() => {
                return Err(bad(format!("{} is not a directory", path.display())));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => private_dir(path)?,
            Err(e) => return Err(e.into()),
        }
        let root = fs::canonicalize(path)?;
        refuse_repository(&root)?;
        refuse_network_drive(&root)?;
        check_owner(&root)?;
        // `use.lock` first: a restore takes it alone, everyone else shares it.
        let shared = lock_file(&root, USE_LOCK)?;
        let got = if how == Use::Alone {
            shared.try_lock()
        } else {
            shared.try_lock_shared()
        };
        taken(got, || match how {
            Use::Alone => "the database is open in another program: stop the host first".into(),
            _ => "a restore is replacing the database: wait for it to finish".into(),
        })?;
        let mut locks = vec![shared];
        if how != Use::Beside {
            let host = lock_file(&root, HOST_LOCK)?;
            taken(host.try_lock(), || {
                format!("another host already runs on {}", root.display())
            })?;
            locks.push(host);
            // Those two files can be deleted, and the next program would make
            // and lock new ones. The directory stays the same. (Windows
            // cannot lock one.)
            #[cfg(unix)]
            {
                let itself = File::open(&root)?;
                taken(itself.try_lock(), || {
                    format!("another program already runs on {}", root.display())
                })?;
                locks.push(itself);
            }
        }
        if how != Use::Alone && root.join(RESTORING).exists() {
            return Err(bad(
                "a restore did not finish: run it again (`sc-host db restore`, or `sc-host restore` if it was a whole backup)".into(),
            ));
        }
        Ok(DataDir {
            root,
            how,
            _locks: locks,
        })
    }

    /// For a command that changes the database: alone if no host runs,
    /// beside it if one does.
    pub fn for_command(path: &Path) -> Result<DataDir> {
        match DataDir::open(path, Use::Host) {
            Err(DbError::InUse(_)) => DataDir::open(path, Use::Beside),
            other => other,
        }
    }

    /// Whether a host may be running on it now.
    pub(crate) fn shared(&self) -> bool {
        self.how == Use::Beside
    }

    /// The file with which a program beside the host asks for its turn.
    pub(crate) fn turn(&self) -> Result<File> {
        lock_file(&self.root, TURN_LOCK)
    }

    /// The directory's real path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The database file's path.
    pub fn db(&self) -> PathBuf {
        self.root.join(DB_FILE)
    }

    /// A directory inside, created for the owner only and never a link.
    pub fn sub(&self, name: &str) -> Result<PathBuf> {
        let p = self.root.join(name);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => check_owner(&p)?,
            Ok(_) => return Err(bad(format!("{} must be a plain directory", p.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => private_dir(&p)?,
            Err(e) => return Err(e.into()),
        }
        Ok(p)
    }

    /// Checks the database's own files, creating an empty owner-only
    /// `host.db` if there is none. Says whether it was created.
    pub(crate) fn check_db_files(&self) -> Result<bool> {
        let db = self.db();
        let mut found = false;
        for name in ["", "-wal", "-shm", "-journal"] {
            let p = beside(&db, name);
            if let Some(m) = plain_file(&p)? {
                if name.is_empty() {
                    found = true;
                } else if !found {
                    // SQLite would delete this log as left over, and with it
                    // the last changes of a database someone moved away.
                    return Err(bad(format!(
                        "{} is there without {DB_FILE}: put the database file back, or restore a backup",
                        p.display()
                    )));
                }
                only_owner(&p, &m)?;
            }
        }
        if !found {
            new_private_file(&db)?;
            sync_dir(&self.root)?;
        }
        Ok(!found)
    }
}

/// A directory outside the data directory, made for this host's user only if
/// `make`. It may be on a network drive: no database is opened there.
pub(crate) fn elsewhere(path: &Path, make: bool) -> Result<PathBuf> {
    if path.is_relative() {
        return Err(bad(format!(
            "name the backup's directory from the root, not {}",
            path.display()
        )));
    }
    match fs::metadata(path) {
        Ok(m) if !m.is_dir() => {
            return Err(bad(format!("{} is not a directory", path.display())));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound && make => private_dir(path)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(bad(format!("{} is not there", path.display())));
        }
        Err(e) => return Err(e.into()),
    }
    let root = fs::canonicalize(path)?;
    refuse_repository(&root)?;
    check_owner(&root)?;
    Ok(root)
}

/// `path` with `suffix` added to its file name.
pub(crate) fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// The metadata of `p` if it is there. Anything but a plain file with one
/// name is refused: a link could lead a write to a file elsewhere.
pub(crate) fn plain_file(p: &Path) -> Result<Option<fs::Metadata>> {
    let m = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    #[cfg(unix)]
    let names = std::os::unix::fs::MetadataExt::nlink(&m);
    #[cfg(not(unix))]
    let names = 1u64;
    if !m.file_type().is_file() || names > 1 {
        return Err(bad(format!(
            "{} must be a plain file of its own, not a link or anything else",
            p.display()
        )));
    }
    Ok(Some(m))
}

/// What [`my_uid`] calls its file, before 16 random digits.
pub(crate) const PROBE: &str = ".probe-";

/// Whether it is surely a file that a killed program of ours left: `start` and
/// 16 random digits, and at most `most` bytes.
pub(crate) fn is_left(e: &fs::DirEntry, start: &str, most: u64) -> bool {
    let name = e.file_name();
    let ours = name.to_str().and_then(|n| n.strip_prefix(start));
    ours.is_some_and(|n| n.len() == 16 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        && e.metadata().is_ok_and(|m| m.is_file() && m.len() <= most)
}

/// Creates a file only its owner can read. Fails if anything is there.
pub(crate) fn new_private_file(p: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true).write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(p)
}

pub(crate) fn private_dir(p: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(p)
}

/// Makes a rename or new file in `dir` survive a power cut (Unix; Windows
/// has no such call and does not need it).
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn lock_file(root: &Path, name: &str) -> Result<File> {
    let p = root.join(name);
    if plain_file(&p)?.is_none() {
        match new_private_file(&p) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                plain_file(&p)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(OpenOptions::new().read(true).write(true).open(&p)?)
}

fn taken(got: std::result::Result<(), TryLockError>, who: impl FnOnce() -> String) -> Result<()> {
    match got {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(DbError::InUse(who())),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

/// A data directory inside a repository would one day be committed.
fn refuse_repository(root: &Path) -> Result<()> {
    match repository_around(root) {
        Some(dir) => Err(bad(format!(
            "the data directory is inside the repository {}: keep the host's data outside any repository",
            dir.display()
        ))),
        None => Ok(()),
    }
}

/// The repository `path` is in, if any; `path` must be a real path. By `sc`'s
/// own rule a repository has a `config.json` in its `.sc`. A `.sc` without one
/// is where `sc` keeps a person's settings, in their home directory: a host in
/// there would stop starting once its own user had run `sc`.
pub(crate) fn repository_around(path: &Path) -> Option<&Path> {
    path.ancestors()
        .find(|d| d.join(".git").exists() || d.join(".sc").join("config.json").exists())
}

/// SQLite's write-ahead log and our locks need a disk of this computer: on a
/// network drive two computers can each believe they are alone.
fn refuse_network_drive(root: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    let mounts = fs::read_to_string("/proc/self/mountinfo").ok();
    #[cfg(all(test, target_os = "linux"))]
    let mounts = tests::MOUNTS.take().or(mounts);
    #[cfg(target_os = "linux")]
    let remote = mounts
        .and_then(|t| filesystem_of(&t, root))
        .filter(|kind| is_network(kind));
    #[cfg(not(target_os = "linux"))]
    let remote = {
        // `canonicalize` gives `\\?\UNC\server\share` for a network path.
        let s = root.to_string_lossy();
        (s.starts_with(r"\\?\UNC\") || (s.starts_with(r"\\") && !s.starts_with(r"\\?\")))
            .then(|| "network share".to_string())
    };
    match remote {
        Some(kind) => Err(bad(format!(
            "{} is on a network drive ({kind}): the database needs a disk of this computer",
            root.display()
        ))),
        None => Ok(()),
    }
}

/// The kind of file system `path` is on, from Linux's list of mounts.
#[cfg(any(target_os = "linux", test))]
fn filesystem_of(mountinfo: &str, path: &Path) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for line in mountinfo.lines() {
        // `... <root> <mount point> <options> ... - <kind> <source> ...`
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let (Some(at), Some(kind)) = (left.split(' ').nth(4), right.split(' ').next()) else {
            continue;
        };
        let at = at.replace("\\040", " ");
        // The last of equally long ones is the one mounted on top.
        if path.starts_with(&at) && best.as_ref().is_none_or(|(n, _)| at.len() >= *n) {
            best = Some((at.len(), kind.to_string()));
        }
    }
    best.map(|b| b.1)
}

#[cfg(any(target_os = "linux", test))]
fn is_network(kind: &str) -> bool {
    [
        "nfs",
        "cifs",
        "smb",
        "9p",
        "ceph",
        "glusterfs",
        "afs",
        "lustre",
        "fuse.sshfs",
        "fuse.s3fs",
        "fuse.rclone",
        "davfs",
    ]
    .iter()
    .any(|n| kind.starts_with(n))
}

/// Refuses a directory that someone else owns, can write to or can read,
/// and one whose parents a stranger could swap it in.
#[cfg(unix)]
fn check_owner(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let m = fs::metadata(dir)?;
    if m.permissions().mode() & 0o077 != 0 {
        return Err(bad(format!(
            "other users can open {}: run `chmod 700` on it",
            dir.display()
        )));
    }
    let me = my_uid(dir)?;
    if m.uid() != me {
        return Err(bad(format!(
            "{} belongs to another user: run the host as its owner",
            dir.display()
        )));
    }
    for up in dir.ancestors().skip(1) {
        let m = fs::metadata(up)?;
        if let Some(who) = who_else_can_replace(m.uid(), m.permissions().mode(), me) {
            return Err(bad(format!(
                "{who} can replace what is in {}: it must belong to root or the host's user, and nobody else may write there (`chmod go-w`)",
                up.display()
            )));
        }
    }
    Ok(())
}

/// Who but root and `me` can rename what is in a directory of `owner`.
#[cfg(unix)]
fn who_else_can_replace(owner: u32, mode: u32, me: u32) -> Option<&'static str> {
    // Sticky (like /tmp): others can add files there, not move ours. That
    // does not hold for its owner.
    let open = mode & 0o1000 == 0;
    if owner != 0 && owner != me {
        Some("its owner")
    } else if open && mode & 0o002 != 0 {
        Some("anyone")
    } else if open && mode & 0o020 != 0 {
        Some("its group")
    } else {
        None
    }
}

/// Windows: a new directory inherits its parent's access list; see
/// docs/host.md for how to set it. Not checked here.
#[cfg(not(unix))]
fn check_owner(_dir: &Path) -> Result<()> {
    Ok(())
}

/// This program's user, read off a file it just made (std has no call for
/// it). Also shows that the directory can be written. Such a file that a
/// killed program left goes: a backup or restore into an empty place would
/// refuse it.
#[cfg(unix)]
fn my_uid(dir: &Path) -> Result<u32> {
    use std::os::unix::fs::MetadataExt;
    #[cfg(test)]
    if let Some(me) = tests::ME.get() {
        return Ok(me);
    }
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        // (Of one in use right now only the name goes, which it is done with.)
        if is_left(&e, PROBE, 0) {
            let _ = fs::remove_file(e.path());
        }
    }
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
    let p = dir.join(format!("{PROBE}{}", sc::crypto::hex(&rnd)));
    let uid = new_private_file(&p)
        .and_then(|f| f.metadata())
        .map(|m| m.uid());
    let _ = fs::remove_file(&p);
    uid.map_err(|e| {
        bad(format!(
            "cannot write to {} ({e}): run the host as its owner",
            dir.display()
        ))
    })
}

#[cfg(unix)]
pub(crate) fn only_owner(p: &Path, m: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if m.permissions().mode() & 0o077 != 0 {
        return Err(bad(format!(
            "other users can open {}: run `chmod 600` on it",
            p.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn only_owner(_p: &Path, _m: &fs::Metadata) -> Result<()> {
    Ok(())
}

/// Bytes free for this user on the disk that holds `p`.
pub fn free_space(p: &Path) -> io::Result<u64> {
    #[cfg(test)]
    if let Some(n) = tests::FREE.get() {
        return Ok(n);
    }
    fs4::available_space(p)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;
    use std::time::Duration;

    thread_local! {
        /// The free space every disk has for this thread, instead of its own.
        pub(crate) static FREE: Cell<Option<u64>> = const { Cell::new(None) };
        /// Another user this program runs as.
        pub(super) static ME: Cell<Option<u32>> = const { Cell::new(None) };
        /// Another list of mounts, for one look.
        pub(super) static MOUNTS: Cell<Option<String>> = const { Cell::new(None) };
    }

    /// [`DataDir::open`], patient: a program that another test starts holds this
    /// one's locks for a moment, until it runs.
    pub(crate) fn patient(p: &Path, how: Use) -> Result<DataDir> {
        for _ in 0..10_000 {
            match DataDir::open(p, how) {
                Err(DbError::InUse(_)) => std::thread::sleep(Duration::from_millis(1)),
                other => return other,
            }
        }
        DataDir::open(p, how)
    }

    #[cfg(unix)]
    #[test]
    fn t327_only_the_hosts_user_and_root_may_own_or_change_the_way_to_it() {
        let t = tempfile::tempdir().unwrap();
        let p = fs::canonicalize(t.path()).unwrap().join("data");
        drop(data(&p, Use::Host));
        ME.set(Some(4_000_000_000));
        let e = DataDir::open(&p, Use::Host).unwrap_err().to_string();
        ME.set(None);
        assert!(e.contains("belongs to another user"), "{e}");

        let me = 1000;
        for (owner, mode, safe) in [
            (0, 0o755, true),
            (me, 0o700, true),
            (0, 0o1777, true),
            (me, 0o1770, true),
            (7, 0o755, false),
            (7, 0o1777, false),
            (0, 0o777, false),
            (me, 0o775, false),
            (0, 0o757, false),
        ] {
            let who = who_else_can_replace(owner, mode, me);
            assert_eq!(who.is_none(), safe, "{owner} {mode:o}: {who:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t327_a_directory_on_a_network_drive_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let p = fs::canonicalize(t.path()).unwrap().join("data");
        let nfs = format!("30 22 0:40 / {} rw - nfs4 host:/x rw\n", p.display());
        MOUNTS.set(Some(nfs));
        let e = DataDir::open(&p, Use::Host).unwrap_err().to_string();
        assert!(e.contains("network drive"), "{e}");
        drop(data(&p, Use::Host));
    }

    pub(crate) fn data(p: &Path, how: Use) -> DataDir {
        patient(p, how).unwrap()
    }

    #[test]
    fn network_drives_are_told_from_the_list_of_mounts() {
        let list = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                    30 22 0:40 / /srv/shared\\040disk rw,x shared:1 - nfs4 host:/x rw\n\
                    31 30 8:2 / /srv/shared\\040disk/local rw - xfs /dev/sdb rw\n";
        let kind = |p: &str| filesystem_of(list, Path::new(p)).unwrap();
        assert_eq!(kind("/home/x"), "ext4");
        assert_eq!(kind("/srv/shared disk/host"), "nfs4");
        assert_eq!(kind("/srv/shared disk/local/host"), "xfs");
        assert_eq!(kind("/srv/shared disk2"), "ext4", "whole names only");
        assert!(is_network("nfs4") && is_network("cifs") && is_network("fuse.sshfs"));
        assert!(!is_network("ext4") && !is_network("overlay") && !is_network("fuseblk"));
    }
}
