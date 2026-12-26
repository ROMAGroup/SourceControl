//! Between `sc` and a debugger that speaks only over a socket (Go's): it is
//! given one that nobody else can reach, in a folder of the person's own or
//! in the sandbox's, and no port (T473).

use super::{Result, usage};
use crate::{env, started};
use socket2::{Domain, SockAddr, Socket, Type};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// Longest it may take to call back.
const CALLS: Duration = Duration::from_secs(30);
/// How often to look again whether something came.
const LOOKS: Duration = Duration::from_millis(100);
/// How long its line may stay open once it has ended. After that the first
/// moment in which nothing comes is the end.
const STAYS: Duration = Duration::from_secs(2);

fn copy(mut from: impl Read, mut to: impl Write) -> io::Result<()> {
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match from.read(&mut buf)? {
            0 => return Ok(()),
            n => {
                to.write_all(&buf[..n])?;
                to.flush()?;
            }
        }
    }
}

/// Whether there is something to read, or the other side closed it, within
/// `LOOKS`.
///
/// Windows does not always wake one who is reading when the other side closes
/// such a socket: of 63,000 that waited in `read`, 12 waited for ever, while
/// a new look saw the end. So nobody waits in `read` here.
#[cfg(windows)]
fn ready(line: &Socket) -> io::Result<bool> {
    use std::os::windows::io::AsRawSocket;
    let mut one = [filedescriptor::pollfd {
        fd: line.as_raw_socket() as _,
        events: filedescriptor::POLLIN,
        revents: 0,
    }];
    let n = filedescriptor::poll(&mut one, Some(LOOKS)).map_err(io::Error::other)?;
    Ok(n > 0)
}

/// Whether there is something to read, or the other side closed it, within
/// `LOOKS`.
#[cfg(unix)]
fn ready(line: &Socket) -> io::Result<bool> {
    // macOS refuses this once the other side has closed. Then nothing waits,
    // and what it said last is still there to read.
    let _ = line.set_read_timeout(Some(LOOKS));
    match line.peek(&mut [std::mem::MaybeUninit::uninit()]) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(false),
        Err(e) => Err(e),
    }
}

/// Passes on what `child` says until it closes its line, or has ended and
/// the line stays open for no reason, or nobody speaks to it any more
/// (`left`): Windows may not say then that the line was shut here.
fn hear(line: &Socket, child: &mut Child, left: &AtomicBool, mut out: impl Write) -> Result<()> {
    let mut buf = vec![0u8; 64 << 10];
    let mut ended: Option<Instant> = None;
    // A line that breaks has ended, too.
    while let Ok(some) = ready(line) {
        if some {
            let Ok(n @ 1..) = (&mut &*line).read(&mut buf) else {
                break;
            };
            if out.write_all(&buf[..n]).and_then(|()| out.flush()).is_err() {
                break;
            }
        } else if left.load(Relaxed) {
            break;
        } else if let Some(s) = child.try_wait()?
            && ended.get_or_insert_with(Instant::now).elapsed() > STAYS
        {
            return usage(format!(
                "the debugger ended ({s}), and something kept its connection open"
            ));
        }
    }
    Ok(())
}

/// Starts `argv` with one more argument, the address of a socket in `dir`,
/// and passes on what is said, until either side ends. `sc` starts this
/// itself.
pub fn relay(dir: &Path, argv: &[String]) -> Result<()> {
    let [program, args @ ..] = argv else {
        return usage("no program to start");
    };
    if dir != Path::new("/tmp") {
        env::private_dir(dir)?;
    }
    let mut salt = [0u8; 6];
    getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
    let at = dir.join(format!("sc-{}", crate::crypto::hex(&salt)));
    let door = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    door.bind(&SockAddr::unix(&at)?)?;
    let r = through(&door, &at, program, args, io::stdin(), io::stdout());
    let _ = std::fs::remove_file(&at);
    r
}

fn through(
    door: &Socket,
    at: &Path,
    program: &str,
    args: &[String],
    from: impl Read + Send + 'static,
    out: impl Write,
) -> Result<()> {
    door.listen(1)?;
    door.set_nonblocking(true)?;
    let mut child = started::program(program)
        .args(args)
        .arg(format!("unix:{}", at.display()))
        .stdin(Stdio::null())
        // Its output is no message; what it has to say is an error.
        .stdout(io::stderr())
        .spawn()
        .map_err(|e| io::Error::other(format!("{program} does not start: {e}")))?;
    let until = Instant::now() + CALLS;
    let line = loop {
        match door.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
        if let Some(s) = child.try_wait()? {
            return usage(format!("{program} ended at once ({s})"));
        }
        if Instant::now() > until {
            let _ = child.kill();
            return usage(format!("{program} did not call back"));
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // Nobody else needs the door.
    let _ = std::fs::remove_file(at);
    line.set_nonblocking(false)?;
    let to = line.try_clone()?;
    let left = Arc::new(AtomicBool::new(false));
    let leaves = left.clone();
    std::thread::spawn(move || {
        let _ = copy(from, &to);
        // It ends when nobody speaks to it any more.
        let _ = to.shutdown(Shutdown::Both);
        leaves.store(true, Relaxed);
    });
    let heard = hear(&line, &mut child, &left, out);
    let until = Instant::now() + Duration::from_secs(2);
    while child.try_wait()?.is_none() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    heard
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not a test of its own: what the next one starts, which gets the
    /// address as one more name of a test.
    #[test]
    fn calls_back() {
        let to = std::env::args().next_back().unwrap_or_default();
        let Some(at) = to.strip_prefix("unix:") else {
            return;
        };
        let line = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        line.connect(&SockAddr::unix(at).unwrap()).unwrap();
        let mut said = [0u8; 5];
        (&line).read_exact(&mut said).unwrap();
        (&line).write_all(&said).unwrap();
        (&line).write_all(b" yourself").unwrap();
    }

    #[test]
    fn t473_a_debugger_with_a_socket_is_spoken_to() {
        let d = tempfile::tempdir().unwrap();
        let at = d.path().join("s");
        let door = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        door.bind(&SockAddr::unix(&at).unwrap()).unwrap();
        let me = std::env::current_exe().unwrap().display().to_string();
        let args = ["--exact", "debug::relay::tests::calls_back"].map(String::from);
        let mut out = vec![];
        // Open until the end, as `sc` holds it.
        let (from, mut to) = io::pipe().unwrap();
        to.write_all(b"hello").unwrap();
        through(&door, &at, &me, &args, from, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "hello yourself");
        assert!(!at.exists());
    }

    #[test]
    fn t473_a_line_that_stays_open_ends_with_its_debugger() {
        let d = tempfile::tempdir().unwrap();
        let at = d.path().join("s");
        let door = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        door.bind(&SockAddr::unix(&at).unwrap()).unwrap();
        door.listen(1).unwrap();
        let other = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        other.connect(&SockAddr::unix(&at).unwrap()).unwrap();
        let line = door.accept().unwrap().0;
        (&other).write_all(b"last words").unwrap();
        // One that has ended, while `other` is open all the time.
        let mut c = started::program(std::env::current_exe().unwrap());
        c.args(["--exact", "no test has this name"]);
        let mut child = c.stdout(Stdio::null()).spawn().unwrap();
        let mut out = vec![];
        let t = Instant::now();
        let left = AtomicBool::new(false);
        let e = hear(&line, &mut child, &left, &mut out).unwrap_err();
        assert!(e.to_string().contains("kept its connection open"), "{e}");
        assert!(t.elapsed() >= STAYS);
        assert_eq!(out, b"last words");
        // And closed, it is no error.
        drop(other);
        hear(&line, &mut child, &left, &mut out).unwrap();
    }

    /// Not tests of their own, as `calls_back`.
    #[test]
    fn calls_back_late() {
        let to = std::env::args().next_back().unwrap_or_default();
        let Some(at) = to.strip_prefix("unix:") else {
            return;
        };
        let line = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        line.connect(&SockAddr::unix(at).unwrap()).unwrap();
        std::thread::sleep(STAYS + Duration::from_secs(1));
        (&line).write_all(b"still here").unwrap();
    }

    #[test]
    fn stays_a_moment() {
        if std::env::args()
            .next_back()
            .unwrap_or_default()
            .starts_with("unix:")
        {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Longer than any limit here, and not for ever.
    const LONG: Duration = Duration::from_secs(40);

    #[test]
    fn calls_back_and_goes_on() {
        let to = std::env::args().next_back().unwrap_or_default();
        let Some(at) = to.strip_prefix("unix:") else {
            return;
        };
        let line = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        line.connect(&SockAddr::unix(at).unwrap()).unwrap();
        std::thread::sleep(LONG);
    }

    #[test]
    fn t474_a_debugger_that_nobody_speaks_to_is_not_waited_for() {
        let d = tempfile::tempdir().unwrap();
        let at = d.path().join("s");
        let door = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        door.bind(&SockAddr::unix(&at).unwrap()).unwrap();
        let me = std::env::current_exe().unwrap().display().to_string();
        let args = ["--exact", "debug::relay::tests::calls_back_and_goes_on"].map(String::from);
        let t = Instant::now();
        through(&door, &at, &me, &args, io::empty(), vec![]).unwrap();
        assert!(t.elapsed() < LONG / 2, "{:?}", t.elapsed());

        // And where the system does not say that the line was shut.
        let at = d.path().join("t");
        let door = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        door.bind(&SockAddr::unix(&at).unwrap()).unwrap();
        door.listen(1).unwrap();
        let mut c = started::program(me);
        c.args(args).arg(format!("unix:{}", at.display()));
        let mut child = c.stdout(Stdio::null()).spawn().unwrap();
        let line = door.accept().unwrap().0;
        let t = Instant::now();
        hear(&line, &mut child, &AtomicBool::new(true), vec![]).unwrap();
        assert!(t.elapsed() < LONG / 2, "{:?}", t.elapsed());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn t473_a_silent_debugger_that_runs_is_waited_for() {
        let d = tempfile::tempdir().unwrap();
        let at = d.path().join("s");
        let door = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        door.bind(&SockAddr::unix(&at).unwrap()).unwrap();
        let me = std::env::current_exe().unwrap().display().to_string();
        let args = ["--exact", "debug::relay::tests::calls_back_late"].map(String::from);
        let (from, _to) = io::pipe().unwrap();
        let mut out = vec![];
        through(&door, &at, &me, &args, from, &mut out).unwrap();
        assert_eq!(out, b"still here");
    }

    #[test]
    fn t473_a_session_says_that_its_line_stayed_open() {
        let d = tempfile::tempdir().unwrap();
        let at = d.path().join("s");
        let door = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        door.bind(&SockAddr::unix(&at).unwrap()).unwrap();
        door.listen(1).unwrap();
        // Another than the debugger has the line, and keeps it.
        let other = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        other.connect(&SockAddr::unix(&at).unwrap()).unwrap();
        let me = std::env::current_exe().unwrap().display().to_string();
        let args = ["--exact", "debug::relay::tests::stays_a_moment"].map(String::from);
        let (from, _to) = io::pipe().unwrap();
        let e = through(&door, &at, &me, &args, from, vec![]).unwrap_err();
        assert!(e.to_string().contains("kept its connection open"), "{e}");
    }

    #[test]
    fn t473_what_was_said_before_it_closed_is_heard() {
        let d = tempfile::tempdir().unwrap();
        let at = d.path().join("s");
        let door = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        door.bind(&SockAddr::unix(&at).unwrap()).unwrap();
        door.listen(1).unwrap();
        let other = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        other.connect(&SockAddr::unix(&at).unwrap()).unwrap();
        let line = door.accept().unwrap().0;
        (&other).write_all(b"last words").unwrap();
        drop(other);
        let mut c = started::program(std::env::current_exe().unwrap());
        c.args(["--exact", "no test has this name"]);
        let mut child = c.stdout(Stdio::null()).spawn().unwrap();
        let mut out = vec![];
        hear(&line, &mut child, &AtomicBool::new(false), &mut out).unwrap();
        child.wait().unwrap();
        assert_eq!(out, b"last words");
    }

    #[test]
    fn t473_one_that_never_calls_back_or_is_not_there_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("own");
        let e = relay(&dir, &["sc-no-such-program".into()]).unwrap_err();
        assert!(e.to_string().contains("does not start"), "{e}");
        let me = std::env::current_exe().unwrap().display().to_string();
        // The test program itself, asked for tests that it has not.
        let e = relay(&dir, &[me, "--exact".into()]).unwrap_err();
        assert!(e.to_string().contains("ended at once"), "{e}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        assert!(relay(&dir, &[]).is_err());
    }
}
