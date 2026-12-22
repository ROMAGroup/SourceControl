//! Reading Linux's /proc. The parsers take text so they are tested on any
//! platform; the readers around them are thin.

use std::collections::HashMap;
use std::fs;
use std::io;

/// What `measure` needs from `/proc/<pid>/stat`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Stat {
    /// One letter: `R`, `S`, `Z` (exited, not yet reaped), ...
    pub state: char,
    /// User plus system CPU time of every thread, in clock ticks.
    pub cpu_ticks: u64,
    /// The same for child processes it has waited for.
    pub child_ticks: u64,
}

/// Parses `/proc/<pid>/stat`. The command name in parentheses may hold
/// spaces and `)`, so fields are counted after the last `)`: state is the
/// first, utime the 12th and stime the 13th, then the same two for its
/// children (fields 3 and 14 to 17 in proc(5)).
pub fn parse_stat(text: &str) -> Option<Stat> {
    let (_, rest) = text.rsplit_once(')')?;
    let f: Vec<&str> = rest.split_whitespace().collect();
    let state = f.first()?.chars().next()?;
    let ticks = |i: usize| f.get(i)?.parse::<u64>().ok();
    Some(Stat {
        state,
        cpu_ticks: ticks(11)? + ticks(12)?,
        child_ticks: ticks(13)? + ticks(14)?,
    })
}

/// Parses `/proc/<pid>/status` into key and trimmed value.
pub fn parse_status(text: &str) -> HashMap<String, String> {
    text.lines()
        .map(|line| {
            let (k, v) = line.split_once(':').unwrap_or((line, ""));
            (k.to_string(), v.trim().to_string())
        })
        .collect()
}

/// `"34000 kB"` to MiB (the Python version's `kb_to_mb`).
pub fn kb_to_mb(v: &str) -> Option<f64> {
    kb(v).map(|k| k as f64 / 1024.0)
}

/// `"34000 kB"` to 34000.
pub fn kb(v: &str) -> Option<u64> {
    v.split_whitespace().next()?.parse().ok()
}

/// Counts the CPUs in a kernel CPU list such as `0-3,6,8-9`
/// (`/sys/devices/system/cpu/online`).
pub fn count_cpu_list(text: &str) -> Option<usize> {
    let mut n = 0;
    for part in text.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                let (a, b): (usize, usize) = (a.parse().ok()?, b.parse().ok()?);
                n += b.checked_sub(a)? + 1;
            }
            None => {
                part.parse::<usize>().ok()?;
                n += 1;
            }
        }
    }
    (n > 0).then_some(n)
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("cannot parse {what}"))
}

pub fn stat(pid: u32) -> io::Result<Stat> {
    let path = format!("/proc/{pid}/stat");
    parse_stat(&fs::read_to_string(&path)?).ok_or_else(|| bad(&path))
}

pub fn status(path: &str) -> io::Result<HashMap<String, String>> {
    Ok(parse_status(&fs::read_to_string(format!(
        "/proc/{path}/status"
    ))?))
}

/// A status field that must be there, such as `VmRSS` or `Threads`.
pub fn field<'a>(st: &'a HashMap<String, String>, key: &str) -> io::Result<&'a str> {
    st.get(key).map(String::as_str).ok_or_else(|| bad(key))
}

/// A thread that ended: its file is gone, or (ESRCH) it went between being
/// opened and being read.
fn ended(e: &io::Error) -> bool {
    const ESRCH: i32 = 3;
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(ESRCH)
}

/// Context switches of every thread of `pid`, voluntary and not. A thread
/// that ends while being read is skipped.
pub fn ctx_switches(pid: u32) -> io::Result<u64> {
    let mut total = 0;
    for entry in fs::read_dir(format!("/proc/{pid}/task"))? {
        let tid = entry?.file_name();
        let st = match status(&format!("{pid}/task/{}", tid.to_string_lossy())) {
            Ok(st) => st,
            Err(e) if ended(&e) => continue,
            Err(e) => return Err(e),
        };
        for key in ["voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"] {
            total += field(&st, key)?.parse::<u64>().map_err(|_| bad(key))?;
        }
    }
    Ok(total)
}

/// Threads `pid` still has, counting itself.
pub fn task_count(pid: u32) -> io::Result<usize> {
    Ok(fs::read_dir(format!("/proc/{pid}/task"))?.count())
}

/// Online CPUs, as Python's `os.cpu_count()` reports them on Linux.
pub fn cpu_count() -> usize {
    fs::read_to_string("/sys/devices/system/cpu/online")
        .ok()
        .and_then(|t| count_cpu_list(&t))
        .or_else(|| std::thread::available_parallelism().ok().map(Into::into))
        .unwrap_or(1)
}

/// Clock ticks per second (`getconf CLK_TCK`); 100 when it cannot be asked,
/// which is what Linux uses on every common architecture.
pub fn clock_ticks() -> f64 {
    std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .filter(|t: &f64| *t > 0.0)
        .unwrap_or(100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_counts_fields_after_the_last_paren() {
        // A real line, with a command name holding spaces and ") ".
        let line = "4242 (list) bench) S 1 4242 4242 0 -1 4194560 1200 0 0 0 \
                    37 12 5 6 20 0 3 0 99999 1000000 2000 18446744073709551615";
        let s = parse_stat(line).unwrap();
        assert_eq!(s.state, 'S');
        assert_eq!((s.cpu_ticks, s.child_ticks), (49, 11));
        let zombie = "7 (x) Z 1 7 7 0 -1 4227084 0 0 0 0 500 25 0 0 20 0 1 0 1 0 0";
        assert_eq!(
            parse_stat(zombie),
            Some(Stat {
                state: 'Z',
                cpu_ticks: 525,
                child_ticks: 0,
            })
        );
    }

    #[test]
    fn stat_rejects_short_or_garbled_lines() {
        assert_eq!(parse_stat(""), None);
        assert_eq!(parse_stat("1 (x) S 1 2 3"), None);
        assert_eq!(parse_stat("1 (x) S 1 1 1 0 -1 0 0 0 0 0 a 1"), None);
    }

    #[test]
    fn status_fields_and_sizes() {
        let text = "Name:\tlistbench\nState:\tS (sleeping)\nVmHWM:\t   35000 kB\n\
                    VmRSS:\t   34000 kB\nThreads:\t1\n\
                    voluntary_ctxt_switches:\t120\nnonvoluntary_ctxt_switches:\t3\n";
        let st = parse_status(text);
        assert_eq!(st["Name"], "listbench");
        assert_eq!(st["Threads"], "1");
        assert_eq!(st["VmRSS"], "34000 kB");
        assert_eq!(kb_to_mb(&st["VmRSS"]), Some(34000.0 / 1024.0));
        assert_eq!(kb(&st["VmHWM"]), Some(35000));
        assert_eq!(kb_to_mb("kB"), None);
        assert!(field(&st, "VmSwap").is_err());
    }

    #[test]
    fn cpu_lists() {
        assert_eq!(count_cpu_list("0-3\n"), Some(4));
        assert_eq!(count_cpu_list("0"), Some(1));
        assert_eq!(count_cpu_list("0-1,4,6-7"), Some(5));
        assert_eq!(count_cpu_list(""), None);
        assert_eq!(count_cpu_list("3-1"), None);
        assert_eq!(count_cpu_list("x"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ctx_switches_skips_threads_that_end() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = std::thread::spawn(|| {}).join();
                    }
                });
            }
            let bad = (0..5000).find_map(|_| ctx_switches(std::process::id()).err());
            stop.store(true, Ordering::Relaxed);
            assert!(bad.is_none(), "{bad:?}");
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_this_process() {
        let pid = std::process::id();
        // The state is the main thread's: running or waiting for this test.
        assert!(matches!(stat(pid).unwrap().state, 'R' | 'S' | 'D'));
        let st = status(&pid.to_string()).unwrap();
        assert!(kb_to_mb(field(&st, "VmRSS").unwrap()).unwrap() > 0.0);
        assert!(task_count(pid).unwrap() >= 1);
        ctx_switches(pid).unwrap();
        assert!(cpu_count() >= 1);
        // clock_ticks() starts a process: tested in main.rs with the others,
        // so no test thread forks while a test script is being written.
    }
}
