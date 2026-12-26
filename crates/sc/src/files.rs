//! Files of a project as an editor or an agent's tools work with them
//! (docs/environment.md, T199): list, read, change, search. The same from
//! this computer or, over SSH, from another.
//!
//! Paths are from the top of the project. Nothing outside it is read or
//! written: not by `..`, and not through a link, also not one that is put
//! there meanwhile ([`crate::within`]).

use crate::access::clean_line;
use crate::lockfile;
use crate::policy::{self, Class, Policy};
use crate::within::{Folder, Kind};
use regex::{Regex, RegexBuilder};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Largest file that is opened as text.
pub const TEXT_MAX: u64 = 4 << 20;
/// Most files listed, and most matches of a search.
const FILES_MAX: usize = 200_000;
const HITS_MAX: usize = 1000;

/// What is wrong.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    /// Something to fix.
    #[error("{0}")]
    Usage(String),
    /// The file is not as whoever changes it last saw it.
    #[error(
        "{0} was changed by someone else since it was read. Nothing was written; read it again"
    )]
    Moved(String),
    /// The rules for what is private.
    #[error(transparent)]
    Policy(#[from] policy::PolicyError),
    /// Files.
    #[error(transparent)]
    Io(#[from] io::Error),
}

type Result<T> = std::result::Result<T, FileError>;

fn usage<T>(m: impl Into<String>) -> Result<T> {
    Err(FileError::Usage(m.into()))
}

/// One file of the project.
#[derive(Debug, Clone, Serialize)]
pub struct Item {
    /// Its path.
    pub path: String,
    /// `public`, `private` or `never`.
    pub class: Class,
    /// Bytes.
    pub size: u64,
}

/// A text file, or a part of it.
#[derive(Debug, Clone, Serialize)]
pub struct Text {
    /// Its path.
    pub path: String,
    /// The text of the lines asked for.
    pub text: String,
    /// The first of them, counted from 1.
    pub from: usize,
    /// How many lines the file has.
    pub lines: usize,
    /// Tells this state of the file from any other.
    pub hash: String,
}

/// One line that matches a search.
#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    /// The file.
    pub path: String,
    /// The line, counted from 1.
    pub line: usize,
    /// The line itself, shortened.
    pub text: String,
}

/// `path` as a clean path inside a project, or why it is none.
pub fn clean(path: &str) -> Result<String> {
    let bad = |why: &str| usage(format!("{:?} {why}", clean_line(path)));
    let p = path.replace('\\', "/");
    if p.starts_with('/') || p.contains([':', '\0']) {
        return bad("is not a path from the top of this project");
    }
    let mut v: Vec<&str> = vec![];
    for x in p.split('/') {
        match x {
            "" | "." => {}
            ".." => return bad("leads out of this project"),
            x if policy::SKIP_ANYWHERE
                .iter()
                .any(|s| x.eq_ignore_ascii_case(s)) =>
            {
                return bad("is version control's own");
            }
            x => v.push(x),
        }
    }
    if v.is_empty() {
        return bad("names no file");
    }
    Ok(v.join("/"))
}

/// Where a file is, or would be.
struct Spot {
    /// Its path, clean.
    path: String,
    top: Folder,
    /// From the top, with links to folders of the project followed.
    real: PathBuf,
}

/// Finds `path`. The folders on the way are followed only when they stay
/// inside; the last part is never followed. What was found is a path without
/// links, and one that appears in it later is refused.
fn place(root: &Path, path: &str) -> Result<Spot> {
    let p = clean(path)?;
    let root = fs::canonicalize(root)?;
    let mut at = root.clone();
    let mut parts = p.split('/').peekable();
    while let Some(x) = parts.next() {
        at.push(x);
        if parts.peek().is_none() {
            break;
        }
        match fs::canonicalize(&at) {
            Ok(real) if !real.starts_with(&root) => {
                return usage(format!("{:?} leads out of this project", clean_line(path)));
            }
            Ok(real)
                if real.strip_prefix(&root).is_ok_and(|r| {
                    r.components().any(|c| {
                        let c = c.as_os_str().to_string_lossy();
                        policy::SKIP_ANYWHERE
                            .iter()
                            .any(|s| c.eq_ignore_ascii_case(s))
                    })
                }) =>
            {
                return usage(format!(
                    "{:?} leads into version control's own files",
                    clean_line(path)
                ));
            }
            Ok(real) => at = real,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(Spot {
        real: at.strip_prefix(&root).unwrap_or(&at).to_path_buf(),
        top: Folder::open(&root)?,
        path: p,
    })
}

impl Spot {
    /// The folder it is in, held, and its name there. `None` when there is
    /// no such folder.
    fn at(&self) -> Result<Option<(Folder, &str)>> {
        match self.top.of(&self.real) {
            Ok(x) => Ok(Some(x)),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Whether it is there. Anything but a plain file is an error.
    fn is_there(&self, at: &Option<(Folder, &str)>) -> Result<bool> {
        let p = clean_line(&self.path);
        match at.as_ref().map(|(d, n)| d.kind(n)).transpose()?.flatten() {
            None => Ok(false),
            Some(Kind::File) => Ok(true),
            Some(Kind::Folder) => usage(format!("{p} is a folder")),
            Some(_) => usage(format!("{p} is a link or a pipe, not a plain file")),
        }
    }

    /// Up to `max` bytes of it, and one more if there are more. `None` when
    /// it is not there.
    fn read(&self, max: u64) -> Result<Option<Vec<u8>>> {
        let at = self.at()?;
        if !self.is_there(&at)? {
            return Ok(None);
        }
        let mut v = vec![];
        if let Some((d, n)) = at {
            match d.open_file(n) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                f => f?.take(max + 1).read_to_end(&mut v)?,
            };
        }
        Ok(Some(v))
    }
}

/// Held while a file of the project at `root` is looked at and changed, so
/// that of two who saw the same state only one writes. The copy of a
/// confined agent has no data of its own, and one writer.
pub(crate) fn hold(root: &Path) -> io::Result<Option<lockfile::Held>> {
    const NAME: &str = "files.lock";
    let rel = Path::new(crate::repo::DIR).join("local");
    let d = match Folder::open(root)?.at(&rel) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        d => d?,
    };
    // Made here and not by the lock, which goes by the path.
    match d.create_new(NAME, false) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    lockfile::lock(&root.join(rel).join(NAME), lockfile::wait()?)?
        .map(Some)
        .ok_or_else(|| io::Error::other("another command is changing files here; try again"))
}

fn hash(b: &[u8]) -> String {
    blake3::hash(b).to_hex()[..32].to_string()
}

/// The path, the whole of a text file, and its hash.
fn whole(root: &Path, path: &str) -> Result<(String, String, String)> {
    let at = place(root, path)?;
    let p = clean_line(&at.path);
    let Some(v) = at.read(TEXT_MAX)? else {
        return usage(format!("there is no file {p:?} here"));
    };
    if v.len() as u64 > TEXT_MAX {
        return usage(format!(
            "{p} is too large to open as text (over {TEXT_MAX} bytes)"
        ));
    }
    let h = hash(&v);
    match String::from_utf8(v) {
        Ok(t) if !t.contains('\0') => Ok((at.path, t, h)),
        _ => usage(format!("{p} is not text")),
    }
}

/// The project's rules for what is private, from its folder.
fn rules(root: &Path) -> Result<Policy> {
    Ok(Policy::load(root)?)
}

/// Files of the project whose path holds `with` (in any case), in order.
/// Build output and version control's own files are left out. True when
/// there are more than are given.
pub fn list(root: &Path, with: &str, max: usize) -> Result<(Vec<Item>, bool)> {
    let pol = rules(root)?;
    let with = with.to_lowercase();
    let max = max.min(FILES_MAX);
    let mut out = vec![];
    let mut more = false;
    walk(root, &mut |p, at, _| {
        if !with.is_empty() && !p.to_lowercase().contains(&with) {
            return Ok(true);
        }
        if out.len() == max {
            more = true;
            return Ok(false);
        }
        out.push(Item {
            class: pol.classify(p),
            size: at.metadata()?.len(),
            path: p.into(),
        });
        Ok(true)
    })?;
    Ok((out, more))
}

/// Every file of the project as [`list`] has them, with its size and when it
/// was last written: two looks tell what changed on the disk in between.
pub fn stamps(root: &Path) -> Result<BTreeMap<String, (u64, Option<SystemTime>)>> {
    let mut all = BTreeMap::new();
    walk(root, &mut |p, at, _| {
        // One that goes while this looks is gone.
        if let Ok(m) = at.metadata() {
            all.insert(p.into(), (m.len(), m.modified().ok()));
        }
        Ok(all.len() < FILES_MAX)
    })?;
    Ok(all)
}

/// Hears of every plain file and the folder it is in, folder by folder in
/// order, until it says no.
type Hears<'a> = &'a mut dyn FnMut(&str, &fs::DirEntry, &Folder) -> io::Result<bool>;

fn walk(root: &Path, f: Hears) -> Result<()> {
    fn go(held: &Folder, dir: &Path, rel: &str, f: Hears) -> io::Result<bool> {
        let mut v: Vec<fs::DirEntry> = fs::read_dir(dir)?.collect::<io::Result<_>>()?;
        v.sort_by_key(fs::DirEntry::file_name);
        for e in v {
            let Ok(name) = e.file_name().into_string() else {
                continue;
            };
            let p = format!("{rel}{name}");
            let t = e.file_type()?;
            if t.is_dir() {
                let skip = policy::SKIP_ANYWHERE.contains(&name.as_str())
                    || (rel.is_empty() && policy::SKIP_AT_ROOT.contains(&name.as_str()));
                if skip {
                    continue;
                }
                if !go(&held.at(&name)?, &e.path(), &format!("{p}/"), f)? {
                    return Ok(false);
                }
            } else if t.is_file() && !f(&p, &e, held)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    go(&Folder::open(root)?, root, "", f)?;
    Ok(())
}

/// Lines `from` (counted from 1) to `from + count` of a text file.
pub fn read(root: &Path, path: &str, from: usize, count: usize) -> Result<Text> {
    let (path, t, hash) = whole(root, path)?;
    let lines = t.split_inclusive('\n').count();
    let from = from.max(1);
    let text = if from == 1 && count >= lines {
        t
    } else {
        t.split_inclusive('\n').skip(from - 1).take(count).collect()
    };
    Ok(Text {
        path,
        text,
        from,
        lines,
        hash,
    })
}

/// Writes a text file, whole or not at all. `seen` is the hash the writer
/// last saw (`new`: there was none); when the file is not in that state any
/// more, nothing is written.
pub fn write(root: &Path, path: &str, text: &str, seen: Option<&str>) -> Result<Text> {
    let _held = hold(root)?;
    let at = place(root, path)?;
    let p = clean_line(&at.path);
    at.is_there(&at.at()?)?;
    if let Some(s) = seen
        && state_of(&at)? != s
    {
        return Err(FileError::Moved(p));
    }
    if text.len() as u64 > TEXT_MAX {
        return usage(format!("{p} would be too large"));
    }
    if let Some(d) = at.real.parent() {
        at.top.make(d)?;
    }
    let (dir, name) = at.top.of(&at.real)?;
    put(&dir, name, text.as_bytes())?;
    Ok(Text {
        lines: text.split_inclusive('\n').count(),
        text: String::new(),
        from: 1,
        hash: hash(text.as_bytes()),
        path: at.path,
    })
}

/// A new file in the old one's place, with its permissions.
fn put(dir: &Folder, name: &str, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut salt = [0u8; 8];
    getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
    let tmp = format!(".sc-new-{}", crate::crypto::hex(&salt));
    let r = (|| {
        let old = dir.permissions(name)?;
        let mut f = dir.create_new(&tmp, false)?;
        f.write_all(data)?;
        if let Some(p) = old {
            f.set_permissions(p)?;
        }
        f.sync_all()?;
        drop(f);
        dir.rename(&tmp, dir, name)
    })();
    if r.is_err() {
        let _ = dir.remove_file(&tmp);
    }
    r
}

/// Puts `new` in place of `old` in a file. `old` must be there exactly
/// once, unless `all`. Gives how often it was replaced.
pub fn edit(root: &Path, path: &str, old: &str, new: &str, all: bool) -> Result<usize> {
    if old.is_empty() || old == new {
        return usage("say which text to replace, and with what other text");
    }
    let (p, t, h) = whole(root, path)?;
    let n = t.matches(old).count();
    if n == 0 {
        return usage(format!("that text is not in {}", clean_line(&p)));
    }
    if n > 1 && !all {
        return usage(format!(
            "that text is in {} {n} times; give more of what is around it, or replace all",
            clean_line(&p)
        ));
    }
    write(root, &p, &t.replace(old, new), Some(&h))?;
    Ok(n)
}

/// Deletes a file.
pub fn delete(root: &Path, path: &str) -> Result<()> {
    let _held = hold(root)?;
    let at = place(root, path)?;
    let found = at.at()?;
    match found {
        Some((ref dir, name)) if at.is_there(&found)? => Ok(dir.remove_file(name)?),
        _ => usage(format!("there is no file {:?} here", clean_line(&at.path))),
    }
}

/// Tells the state a file is in from any other; `new`: there is none.
pub fn state(root: &Path, path: &str) -> Result<String> {
    state_of(&place(root, path)?)
}

fn state_of(at: &Spot) -> Result<String> {
    Ok(match at.read(TEXT_MAX)? {
        None => "new".into(),
        Some(v) if v.len() as u64 > TEXT_MAX => String::new(),
        Some(v) => hash(&v),
    })
}

/// Lines that match `what` (a regular expression, or with `exact` the text
/// itself) in text files whose path holds `with`. True when there are more
/// than are given.
pub fn search(
    root: &Path,
    what: &str,
    exact: bool,
    any_case: bool,
    with: &str,
    max: usize,
) -> Result<(Vec<Hit>, bool)> {
    let pattern = if exact {
        regex::escape(what)
    } else {
        what.into()
    };
    let re: Regex = match RegexBuilder::new(&pattern)
        .case_insensitive(any_case)
        .size_limit(16 << 20)
        .build()
    {
        Ok(r) => r,
        Err(e) => return usage(format!("that is not a pattern: {e}")),
    };
    let max = max.clamp(1, HITS_MAX);
    let with = with.to_lowercase();
    let mut out = vec![];
    let mut more = false;
    walk(root, &mut |p, e, dir| {
        if !with.is_empty() && !p.to_lowercase().contains(&with) {
            return Ok(true);
        }
        if e.metadata()?.len() > TEXT_MAX {
            return Ok(true);
        }
        // By its name in the folder that is held.
        let mut b = vec![];
        let read = e.file_name().to_str().map(|n| {
            dir.open_file(n)
                .and_then(|f| f.take(TEXT_MAX).read_to_end(&mut b))
        });
        if !matches!(read, Some(Ok(_))) {
            return Ok(true);
        }
        if b[..b.len().min(8000)].contains(&0) {
            return Ok(true);
        }
        for (i, l) in String::from_utf8_lossy(&b).lines().enumerate() {
            if re.is_match(l) {
                if out.len() == max {
                    more = true;
                    return Ok(false);
                }
                out.push(Hit {
                    path: p.into(),
                    line: i + 1,
                    text: l.chars().take(300).collect(),
                });
            }
        }
        Ok(true)
    })?;
    Ok((out, more))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let p = |f: &str, t: &str| {
            let f = d.path().join("p").join(f);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, t).unwrap();
        };
        p("src/a.rs", "one\ntwo\nthree\n");
        p("target/x", "one");
        p(".sc/config.json", "{}");
        p("b.bin", "a\0b");
        fs::write(d.path().join("outside.txt"), "keep out").unwrap();
        d
    }

    #[test]
    fn files_are_read_and_changed() {
        let d = at();
        let r = &d.path().join("p");
        let v: Vec<String> = list(r, "", 10)
            .unwrap()
            .0
            .into_iter()
            .map(|i| i.path)
            .collect();
        assert_eq!(v, ["b.bin", "src/a.rs"]);
        assert!(list(r, "", 1).unwrap().1);
        let t = read(r, "src/a.rs", 2, 1).unwrap();
        assert_eq!((t.text.as_str(), t.lines), ("two\n", 3));
        assert_eq!(edit(r, "src/a.rs", "two", "2", false).unwrap(), 1);
        assert!(edit(r, "src/a.rs", "e", "E", false).is_err());
        assert_eq!(edit(r, "src/a.rs", "e", "E", true).unwrap(), 3);
        // Someone who saw the older state does not undo that.
        assert!(matches!(
            write(r, "src/a.rs", "x", Some(&t.hash)),
            Err(FileError::Moved(_))
        ));
        assert!(matches!(
            write(r, "src/a.rs", "x", Some("new")),
            Err(FileError::Moved(_))
        ));
        let n = write(r, "new/deep/c.txt", "c", Some("new")).unwrap();
        assert_eq!(read(r, "new/deep/c.txt", 1, 9).unwrap().hash, n.hash);
        let (h, more) = search(r, "^TWO|c$", false, true, "", 10).unwrap();
        assert_eq!((h.len(), more), (1, false));
        assert_eq!(
            search(r, "nE", true, false, "a.rs", 10).unwrap().0[0].line,
            1
        );
        delete(r, "new/deep/c.txt").unwrap();
        assert!(delete(r, "new/deep/c.txt").is_err());
        assert!(read(r, "b.bin", 1, 1).is_err());
    }

    /// Someone who may write only in the project swaps a folder for a link
    /// while its files are read, written, deleted and searched.
    #[cfg(target_os = "linux")]
    #[test]
    fn t199_a_folder_swapped_for_a_link_leads_nowhere() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let d = tempfile::tempdir().unwrap();
        let (r, out) = (&d.path().join("p"), &d.path().join("out"));
        fs::create_dir_all(r.join("a")).unwrap();
        fs::create_dir(out).unwrap();
        fs::write(r.join("a/x"), "mine").unwrap();
        fs::write(out.join("x"), "theirs").unwrap();
        std::os::unix::fs::symlink(out, r.join("b")).unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let _ = rustix::fs::renameat_with(
                        rustix::fs::CWD,
                        r.join("a"),
                        rustix::fs::CWD,
                        r.join("b"),
                        rustix::fs::RenameFlags::EXCHANGE,
                    );
                }
            });
            // Also when an assertion fails.
            struct Stop<'a>(&'a AtomicBool);
            impl Drop for Stop<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Relaxed);
                }
            }
            let _stop = Stop(&stop);
            let mut did = 0;
            let t = std::time::Instant::now();
            let secs = std::time::Duration::from_secs;
            // Two seconds of tries, and more where the machine is so slow that
            // hardly one read hits the moment in which the folder is there.
            while t.elapsed() < secs(2) || did <= 10 && t.elapsed() < secs(60) {
                if let Ok(t) = read(r, "a/x", 1, 9) {
                    assert_ne!(t.text, "theirs", "read from outside");
                    did += 1;
                }
                if let Ok((h, _)) = search(r, "theirs", true, false, "", 9) {
                    assert!(h.is_empty(), "searched outside");
                }
                let _ = write(r, "a/new/y", "z", None);
                let _ = delete(r, "a/x");
                let _ = write(r, "a/x", "mine", None);
                assert_eq!(fs::read_to_string(out.join("x")).unwrap(), "theirs");
                assert_eq!(fs::read_dir(out).unwrap().count(), 1, "wrote outside");
            }
            assert!(did > 10, "{did}");
        });
    }

    /// The lock and the project's mark are made in `.sc/local`: a link there
    /// leads to nothing of theirs outside.
    #[cfg(unix)]
    #[test]
    fn t199_a_link_among_our_own_files_leads_nowhere() {
        let d = at();
        let (r, out) = (&d.path().join("p"), &d.path().join("out"));
        fs::create_dir(out).unwrap();
        std::os::unix::fs::symlink(out, r.join(".sc/local")).unwrap();
        assert!(write(r, "src/a.rs", "x", None).is_err());
        assert!(crate::env::make_mark(r).is_err());
        assert_eq!(fs::read_dir(out).unwrap().count(), 0);
    }

    #[test]
    fn t199_nothing_outside_is_reached() {
        let d = at();
        let r = &d.path().join("p");
        for bad in [
            "../outside.txt",
            "src/../../outside.txt",
            "/etc/passwd",
            "C:\\x",
            "..\\outside.txt",
            ".sc/config.json",
            "src/.GIT/config",
            "",
            ".",
            "src",
        ] {
            assert!(read(r, bad, 1, 1).is_err(), "{bad}");
            assert!(write(r, bad, "x", None).is_err(), "{bad}");
            assert!(delete(r, bad).is_err(), "{bad}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(d.path(), r.join("up")).unwrap();
            symlink(d.path().join("outside.txt"), r.join("link")).unwrap();
            for bad in ["up/outside.txt", "up/new.txt", "link"] {
                assert!(read(r, bad, 1, 1).is_err(), "{bad}");
                assert!(write(r, bad, "x", None).is_err(), "{bad}");
                assert!(delete(r, bad).is_err(), "{bad}");
            }
            assert!(
                search(r, "keep out", true, false, "", 9)
                    .unwrap()
                    .0
                    .is_empty()
            );
        }
        assert_eq!(
            fs::read_to_string(d.path().join("outside.txt")).unwrap(),
            "keep out"
        );
        assert!(!d.path().join("new.txt").exists());
    }
}
