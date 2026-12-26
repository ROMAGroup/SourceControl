//! Half a sandbox, for Windows: a command can write to its copy and to
//! nothing else, but it can read what the person can, and reach the network
//! (docs/queue.md, "On Windows"; T210).
//!
//! It is Windows' own integrity levels. A program whose file is marked "low"
//! runs as low, with all it starts, and what is low writes only to what is
//! marked low: here the copy, its temporary folder and its caches. Everything
//! else is "medium" without a mark, on a drive that knows such marks: whether
//! the ones that count do is tried ([`holds_not`]). So every command is
//! started by a copy of `cmd.exe` that is marked so. It waits for a word before
//! it goes on, until it is in a job that ends all of it: what one command
//! leaves running could otherwise write in the copy of the next.
//!
//! Nothing is started from an administrator's prompt ([`ordinary`]).
//!
//! What it does not hold is why a person has to choose it.

use super::*;
use std::io::Write;
use std::process::Child;
use std::sync::OnceLock;

/// Why it cannot be done here, if it cannot: tried once.
pub(super) fn cannot() -> Option<String> {
    static SEEN: OnceLock<Option<String>> = OnceLock::new();
    SEEN.get_or_init(look).clone()
}

/// The same for work in the folder `bench` that must not change anything in
/// `keep`, tried anew each time. Not every disk and folder knows such levels: a
/// drive without Windows' rights (FAT, exFAT) does not, nor does another
/// computer, which takes a command for the person.
pub(super) fn holds_not(bench: &Path, keep: &[PathBuf]) -> Option<String> {
    let tried = || {
        let d = bench.join(format!("low-{}", random()?));
        crate::repo::owner_dir(&d)?;
        let r = tried_in(&d);
        let _ = std::fs::remove_dir_all(&d);
        r
    };
    let why = tried().unwrap_or_else(|e| Some(e.to_string()));
    if let Some(why) = why {
        return Some(format!(
            "what the tests write cannot be held in {}, where they would run: {why}. {ELSEWHERE}, with --bench",
            plain(bench).display()
        ));
    }
    let d = crate::repo::scratch_dir("low").map_err(io::Error::other);
    let found = d.and_then(|d| {
        let r = keep.iter().find_map(|p| match writable(&d, p, p) {
            Ok(false) => None,
            Ok(true) => Some(Ok(p)),
            Err(e) => Some(Err(e)),
        });
        let _ = std::fs::remove_dir_all(&d);
        r.transpose()
    });
    match found {
        Ok(None) => None,
        Ok(Some(p)) => Some(format!(
            "what the tests write cannot be held in {}: a command could write there all the same. {ELSEWHERE}",
            plain(p).display()
        )),
        Err(e) => Some(format!("Windows' low integrity could not be tried: {e}")),
    }
}

const ELSEWHERE: &str = "A drive without Windows' rights (FAT, exFAT) and another computer's folder do not keep these limits. Use a folder on a drive of this computer that does (NTFS)";

/// Whether this program is one of an ordinary account, or of an administrator
/// who did not start it as one: at the level "medium", by the number that is
/// the same in every language.
fn ordinary() -> io::Result<bool> {
    let mut c = started::program(system("whoami.exe"));
    let o = c.args(["/groups", "/fo", "csv", "/nh"]).output()?;
    let said = String::from_utf8_lossy(&o.stdout).into_owned();
    Ok(o.status.success() && said.contains("\"S-1-16-8192\""))
}

fn look() -> Option<String> {
    match ordinary() {
        Ok(true) => {}
        Ok(false) => return Some("it does not hold what an administrator starts. Start it from an ordinary prompt, not \"as administrator\"".into()),
        Err(e) => return Some(format!("Windows does not say whether this is an administrator's prompt: {e}")),
    }
    let tried = || {
        let d = crate::repo::scratch_dir("low").map_err(io::Error::other)?;
        let r = tried_in(&d);
        let _ = std::fs::remove_dir_all(&d);
        r
    };
    let why = tried().unwrap_or_else(|e| Some(e.to_string()))?;
    Some(format!("Windows' low integrity does not hold here: {why}"))
}

/// Has a command write where it may and where it may not.
fn tried_in(d: &Path) -> io::Result<Option<String>> {
    let (inside, outside) = (d.join("inside"), d.join("outside"));
    for d in [&inside, &outside] {
        std::fs::create_dir(d)?;
    }
    open(&inside)?;
    let mut c = shell(d, "echo x> tried")?;
    ended(c.current_dir(plain(&inside)))?;
    // What the tries below rely on: such a command does write where it may.
    if !inside.join("tried").exists() || !writable(d, &inside, &inside)? {
        return Ok(Some("a command could not write to its own folder".into()));
    }
    if writable(d, &outside, &outside)? {
        return Ok(Some("a command could write outside of its folder".into()));
    }
    // The other way in: Windows' file server on this computer, which does
    // what it is asked as the person and not as low.
    if let Some((drive, rest)) = plain(&outside).display().to_string().split_once(":\\") {
        for host in ["localhost", "127.0.0.1"] {
            let way = format!(r"\\{host}\{drive}$\{rest}");
            if writable(d, Path::new(&way), &outside)? {
                return Ok(Some("a command could write outside of its folder through this computer's own file shares (run it from an account that is no administrator)".into()));
            }
        }
    }
    Ok(None)
}

/// Whether a command that is held can change anything in the folder `at`,
/// which it knows as `way`: make a file, write to one, remove one, or put one
/// there as a backup that is restored. What it is tried on is taken away again.
/// `place` as for [`shell`].
fn writable(place: &Path, way: &Path, at: &Path) -> io::Result<bool> {
    let name = |what| Ok::<_, io::Error>(format!("sc-tried-{what}-{}", random()?));
    let (new, old, gone) = (name("new")?, name("old")?, name("gone")?);
    let back = name("back")?;
    let from = place.join(name("from")?);
    std::fs::create_dir(&from)?;
    std::fs::write(from.join(&back), "x")?;
    let clean = |r| {
        for f in [&new, &old, &gone, &back] {
            let _ = std::fs::remove_file(at.join(f));
        }
        r
    };
    for f in [&old, &gone] {
        if let Err(e) = std::fs::write(at.join(f), "x") {
            return clean(Err(e));
        }
    }
    // By variables: a name with a `%` in it would be another one. Each by
    // itself, so that none keeps the next from being tried.
    let ask = "echo x> \"%SC_AT%\\%SC_NEW%\"\
        & echo x>> \"%SC_AT%\\%SC_OLD%\"\
        & del /f /q \"%SC_AT%\\%SC_GONE%\"\
        & \"%SC_COPY%\" \"%SC_FROM%\" \"%SC_AT%\" \"%SC_BACK%\" /B /R:0 /W:0";
    let tried = shell(place, ask).and_then(|mut c| {
        c.env("SC_AT", plain(way)).env("SC_NEW", &new);
        c.env("SC_OLD", &old).env("SC_GONE", &gone);
        c.env("SC_BACK", &back).env("SC_FROM", plain(&from));
        c.env("SC_COPY", system("robocopy.exe"));
        ended(c.current_dir(plain(place)))
    });
    // Not `exists`: what cannot be looked at is not known to be held.
    let there = |f: &str| match std::fs::symlink_metadata(at.join(f)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    };
    let changed =
        || {
            tried?;
            Ok(there(&new)?
                || there(&back)?
                || !there(&gone)?
                || std::fs::read(at.join(&old))? != b"x")
        };
    clean(changed())
}

fn random() -> io::Result<String> {
    crate::repo::random_hex(8).map_err(io::Error::other)
}

fn ended(c: &mut Command) -> io::Result<()> {
    let mut child = c.stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    let _job = go(&mut child)?;
    child.wait().map(drop)
}

/// What [`shell`] started may begin, held by what this gives: all it starts
/// ends with that.
pub(super) fn go(child: &mut Child) -> io::Result<win32job::Job> {
    let job = crate::running::hold_with(child, false).ok_or_else(|| {
        io::Error::other("Windows does not let the sandbox hold what a command starts")
    })?;
    let mut line = child.stdin.take().expect("a pipe");
    // One that has ended already says so by itself.
    let _ = line.write_all(b"go\r\n");
    Ok(job)
}

fn system(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    Path::new(&root).join("System32").join(name)
}

fn mark(p: &Path, level: &str) -> io::Result<()> {
    let mut c = started::program(system("icacls.exe"));
    c.arg(plain(p)).args(["/setintegritylevel", level]);
    c.stdin(Stdio::null()).stdout(Stdio::null());
    match c.stderr(Stdio::null()).status()?.code() {
        Some(0) => Ok(()),
        _ => Err(io::Error::other(format!(
            "{} could not be marked for the sandbox (icacls)",
            p.display()
        ))),
    }
}

/// Lets such commands write to the new, empty folder `d`, and to what comes
/// into it from now on.
pub(super) fn open(d: &Path) -> io::Result<()> {
    mark(d, "(OI)(CI)low")
}

/// Without the `\\?\` that `canonicalize` puts in front, which older
/// programs do not know.
pub(super) fn plain(p: &Path) -> PathBuf {
    match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(s) => match s.strip_prefix(r"UNC\") {
            Some(s) => format!(r"\\{s}").into(),
            None => s.into(),
        },
        None => p.into(),
    }
}

/// Windows' shell with `command`, as low, which waits for [`go`]. `place` is a
/// folder no such command can write to; the copy of the shell stays there until
/// that is removed.
pub(super) fn shell(place: &Path, command: &str) -> io::Result<Command> {
    use std::os::windows::process::CommandExt;
    // A new one each time: what is marked low, an earlier command can change.
    let to = plain(place).join(format!("cmd-{}.exe", random()?));
    std::fs::copy(system("cmd.exe"), &to)?;
    mark(&to, "low")?;
    let mut c = started::program(&to);
    // Without the word it ends: nothing runs that is not held.
    c.raw_arg(format!("/S /C \"set /p _=||exit 1&{command}\""));
    c.stdin(Stdio::piped());
    Ok(c)
}

#[cfg(test)]
mod probe {
    use super::*;

    #[test]
    fn what_a_held_command_can_do() {
        println!("ordinary {:?}", ordinary());
        let place = tempfile::tempdir().unwrap();
        let mut at = vec![tempfile::tempdir().unwrap()];
        if let Some(d) = std::env::var_os("SC_TEST_FAT") {
            at.push(tempfile::tempdir_in(d).unwrap());
        }
        for d in &at {
            let p = d.path();
            for f in ["old", "gone"] {
                std::fs::write(p.join(f), "1").unwrap();
            }
            let ask = "(cd /d \"%SC_AT%\" & cd & echo x> new & echo x>> old & del gone & mkdir sub & dir /b) 2>&1";
            let mut c = shell(place.path(), ask).unwrap();
            c.env("SC_AT", p).stdout(Stdio::piped());
            let mut child = c.spawn().unwrap();
            let _job = go(&mut child).unwrap();
            let o = child.wait_with_output().unwrap();
            println!("== {}\n{}", p.display(), String::from_utf8_lossy(&o.stdout));
            println!("writable: {:?}", writable(place.path(), p, p));
            let sub = p.join("low");
            std::fs::create_dir(&sub).unwrap();
            println!("mark: {:?}", open(&sub));
            println!("writable marked: {:?}", writable(place.path(), &sub, &sub));
            let t = p.join("t");
            std::fs::create_dir(&t).unwrap();
            println!("tried_in {:?}", tried_in(&t));
            println!(
                "holds_not {:?}",
                holds_not(place.path(), &[p.to_path_buf()])
            );
            println!("holds_not bench {:?}", holds_not(p, &[]));
        }
    }
}
