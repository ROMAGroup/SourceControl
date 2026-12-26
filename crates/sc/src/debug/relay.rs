//! Between `sc` and a debugger that speaks only over a socket (Go's): it is
//! given one that nobody else can reach, in a folder of the person's own or
//! in the sandbox's, and no port (T473).

use super::{Result, usage};
use crate::{env, started};
use socket2::{Domain, SockAddr, Socket, Type};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

/// Longest it may take to call back.
const CALLS: Duration = Duration::from_secs(30);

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
    std::thread::spawn(move || {
        let _ = copy(from, &to);
        // It ends when nobody speaks to it any more.
        let _ = to.shutdown(Shutdown::Both);
    });
    let _ = copy(&line, out);
    let until = Instant::now() + Duration::from_secs(2);
    while child.try_wait()?.is_none() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    Ok(())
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
