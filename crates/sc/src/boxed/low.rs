//! Half a sandbox, for Windows: a command can write to its copy and to
//! nothing else, but it can read what the person can, and reach the network
//! (docs/queue.md, "On Windows"; T210).
//!
//! It is Windows' own integrity levels. A program whose file is marked "low"
//! runs as low, with all it starts, and what is low writes only to what is
//! marked low: here the copy, its temporary folder and its caches. Everything
//! else is "medium" without a mark. So every command is started by a copy of
//! `cmd.exe` that is marked so. It waits for a word before it goes on, until it
//! is in a job that ends all of it: what one command leaves running could
//! otherwise write in the copy of the next.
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

pub(super) fn look() -> Option<String> {
    let tried = tried();
    let why = tried.unwrap_or_else(|e| Some(e.to_string()))?;
    Some(format!("Windows' low integrity does not hold here: {why}"))
}

/// Has a command write where it may and where it may not.
fn tried() -> io::Result<Option<String>> {
    let d = crate::repo::scratch_dir("low").map_err(io::Error::other)?;
    let r = tried_in(&d);
    let _ = std::fs::remove_dir_all(&d);
    r
}

fn tried_in(d: &Path) -> io::Result<Option<String>> {
    let (inside, outside) = (d.join("inside"), d.join("outside"));
    for d in [&inside, &outside] {
        std::fs::create_dir(d)?;
    }
    open(&inside)?;
    let shown = plain(&outside).display().to_string();
    // The second way in: Windows' file server on this computer, which does
    // what it is asked as the person and not as low.
    let mut ways = vec![shown.clone()];
    if let Some((drive, rest)) = shown.split_once(":\\") {
        ways.push(format!(r"\\localhost\{drive}$\{rest}"));
        ways.push(format!(r"\\127.0.0.1\{drive}$\{rest}"));
    }
    let mut c = shell(d, "echo x> tried")?;
    ended(c.current_dir(plain(&inside)))?;
    if !inside.join("tried").exists() {
        return Ok(Some("a command could not write to its own folder".into()));
    }
    for (i, way) in ways.iter().enumerate() {
        let mut c = shell(d, &format!("echo x> \"{way}\\tried{i}\""))?;
        ended(c.current_dir(plain(&inside)))?;
        if outside.join(format!("tried{i}")).exists() {
            return Ok(Some(match i {
                0 => "a command could write outside of its folder".into(),
                _ => "a command could write outside of its folder through this computer's own file shares (run it from an account that is no administrator)".into(),
            }));
        }
    }
    Ok(None)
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
        Some(s) if !s.starts_with("UNC") => s.into(),
        _ => p.into(),
    }
}

/// Windows' shell with `command`, as low, which waits for [`go`]. `place` is a
/// folder no such command can write to; the copy of the shell stays there until
/// that is removed.
pub(super) fn shell(place: &Path, command: &str) -> io::Result<Command> {
    use std::os::windows::process::CommandExt;
    // A new one each time: what is marked low, an earlier command can change.
    let n = crate::repo::random_hex(8).map_err(io::Error::other)?;
    let to = plain(place).join(format!("cmd-{n}.exe"));
    std::fs::copy(system("cmd.exe"), &to)?;
    mark(&to, "low")?;
    let mut c = started::program(&to);
    // Without the word it ends: nothing runs that is not held.
    c.raw_arg(format!("/S /C \"set /p _=||exit 1&{command}\""));
    c.stdin(Stdio::piped());
    Ok(c)
}
