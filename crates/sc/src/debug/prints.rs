//! What a program prints under LLDB on Windows. There LLDB gives a program
//! its own output when it is told of no other, and that is the line on which
//! the debugger speaks to `sc`: what the program prints would be taken for
//! its debugger's messages (T479). So LLDB is told of two pipes that only
//! this account can write to. Elsewhere it reads a terminal of its own.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

/// Pieces that wait to be read here; the program waits then.
#[cfg(windows)]
const UNREAD: usize = 8;

/// The two pipes.
pub struct Prints {
    /// Where standard output and standard error go.
    pub paths: [String; 2],
    from: Receiver<(usize, Vec<u8>)>,
    /// The beginning of a letter whose rest is not here yet.
    part: [Vec<u8>; 2],
    /// Dropped with it: nobody reads the pipes any more.
    #[cfg(windows)]
    _here: Arc<()>,
    /// How many of the two were opened.
    open: Arc<AtomicUsize>,
}

impl Prints {
    /// Whether LLDB opened both, which it has when the program is there. If
    /// it could not, the program has LLDB's own output.
    pub fn taken(&self) -> bool {
        let end = Instant::now() + Duration::from_secs(2);
        while self.open.load(Ordering::SeqCst) < 2 {
            if Instant::now() > end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }

    /// What came since, without waiting, or until `wait`: which of the two
    /// it was on, and whole letters. `None`: nothing now, or no more.
    pub fn next(&mut self, wait: Option<Instant>) -> Option<(usize, Vec<u8>)> {
        let (kind, new) = match wait {
            None => match self.from.try_recv() {
                Ok(v) => v,
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return None,
            },
            Some(t) => {
                let left = t.saturating_duration_since(Instant::now());
                self.from.recv_timeout(left).ok()?
            }
        };
        let mut all = std::mem::take(&mut self.part[kind]);
        all.extend(new);
        self.part[kind] = all.split_off(whole(&all));
        Some((kind, all))
    }
}

/// How much of `b` is no letter that was cut in two.
fn whole(b: &[u8]) -> usize {
    let from = b.len().saturating_sub(3);
    for i in (from..b.len()).rev() {
        let needs = match b[i] {
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            0x80..=0xBF => continue,
            _ => return b.len(),
        };
        return if b.len() - i < needs { i } else { b.len() };
    }
    b.len()
}

/// Nothing to do: LLDB reads what a program prints by itself.
#[cfg(not(windows))]
pub fn open() -> io::Result<Option<Prints>> {
    Ok(None)
}

/// Opens two, for one program.
#[cfg(windows)]
pub fn open() -> io::Result<Option<Prints>> {
    use std::sync::mpsc::{SyncSender, sync_channel};
    use tokio::io::AsyncReadExt;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

    async fn read(
        mut pipe: NamedPipeServer,
        kind: usize,
        to: SyncSender<(usize, Vec<u8>)>,
        open: &AtomicUsize,
    ) {
        if pipe.connect().await.is_err() {
            return;
        }
        open.fetch_add(1, Ordering::SeqCst);
        let mut buf = vec![0u8; 16 << 10];
        while let Ok(n @ 1..) = pipe.read(&mut buf).await {
            if to.send((kind, buf[..n].to_vec())).is_err() {
                return;
            }
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
    let name = |what: &str| format!(r"\\.\pipe\sc-{}-{what}", crate::crypto::hex(&salt));
    let paths = [name("out"), name("err")];
    // Opened once, from this computer. To be read as well, though nothing is
    // written to it: CodeLLDB's LLDB asks for both, and gives the program its
    // own output without a word when it does not get them.
    let make = |path: &str| {
        let _in = rt.enter();
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .max_instances(1)
            .create(path)
    };
    let (out, err) = (make(&paths[0])?, make(&paths[1])?);
    let (to, from) = sync_channel(UNREAD);
    let here = Arc::new(());
    let there = Arc::downgrade(&here);
    let open = Arc::new(AtomicUsize::new(0));
    let opened = open.clone();
    std::thread::spawn(move || {
        rt.block_on(async move {
            let both = async {
                tokio::join!(read(out, 0, to.clone(), &opened), read(err, 1, to, &opened));
            };
            let gone = async {
                while there.strong_count() > 0 {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            };
            tokio::select! { () = both => {}, () = gone => {} }
        });
    });
    Ok(Some(Prints {
        paths,
        from,
        part: [vec![], vec![]],
        _here: here,
        open,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn what_is_written_comes_whole() {
        fn write(to: &str, what: &[u8]) -> io::Result<()> {
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(to)?;
            io::Write::write_all(&mut f, what)
        }
        let mut p = open().unwrap().unwrap();
        assert!(!p.taken());
        // One that is gone before anybody read, and one that writes a lot.
        write(&p.paths[1], b"short\n").unwrap();
        let to = p.paths[0].clone();
        let much = std::thread::spawn(move || write(&to, "long\n".repeat(200_000).as_bytes()));
        let mut got = [vec![], vec![]];
        let end = Instant::now() + Duration::from_secs(30);
        while let Some((kind, b)) = p.next(Some(end)) {
            got[kind].extend(b);
        }
        assert!(Instant::now() < end);
        much.join().unwrap().unwrap();
        assert_eq!(got[1], b"short\n");
        assert_eq!(got[0], "long\n".repeat(200_000).as_bytes());
        assert!(p.taken());
        // Nobody else gets in.
        assert!(write(&p.paths[0], b"x").is_err());
    }

    #[test]
    fn a_letter_stays_whole() {
        for (b, n) in [
            (&b""[..], 0),
            (b"ab", 2),
            ("aé".as_bytes(), 3),
            (&"aé".as_bytes()[..2], 1),
            (&"€".as_bytes()[..2], 0),
            ("€".as_bytes(), 3),
            (&"a𝄞".as_bytes()[..4], 1),
            // No letters at all: not kept for ever.
            (&[0x80, 0x80, 0x80, 0x80], 4),
        ] {
            assert_eq!(whole(b), n, "{b:?}");
        }
    }
}
