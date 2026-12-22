//! `measure`: measures UI apps that follow the listbench protocol. Linux
//! only, standard library only.
//!
//! An app follows the protocol when it shows the 10,000-row history list,
//! prints `FIRST_FRAME_EPOCH_MS <ms>` once its first frame is on screen,
//! reads `BENCH_MODE` (idle, anim, select) and `BENCH_SECS`, and in anim and
//! select prints `FRAMES <n> ...` when it exits.
//!
//! ```sh
//! cd ui && cargo build --release -p scui-shell -p uibench
//! target/release/measure --app scui=target/release/listbench \
//!     --app gpui=/path/to/gpui-list --trials 3 --out results.json
//! ```
//!
//! Each app may be given as `name=path` or `name=path:ENV=value,ENV=value`.
//!
//! What is measured, per app and mode, over `--trials` runs (median and
//! range):
//! - `startup_ms`: from just before the process starts to its first frame.
//! - idle (no input after the first frame, `--idle-secs` long, after a
//!   settle): `rss_mb`, `peak_rss_mb`, `threads`, `cpu_pct` (one core = 100)
//!   and `wakeups_per_s` (context switches of all threads per second).
//! - anim and select: `cpu_ms_per_frame` (process CPU time from first frame
//!   to exit, divided by frames), `fps` and `peak_rss_mb`.
//!
//! Process CPU time counts every thread, so when the GPU is a software one
//! (llvmpipe, lavapipe), GPU work shows up here as CPU time. Say so when you
//! report numbers from such a machine.
//!
//! Ported from `ui/bench/measure.py` with the same flags, measurements and
//! JSON, so older results in `ui/bench/results/` stay comparable. Two
//! readings are taken differently, because reading a child's resource usage
//! at `wait4` needs `unsafe` here: CPU time at exit is read from
//! `/proc/<pid>/stat` while the exited app is not yet reaped (its threads
//! and the children it waited for, as `wait4` counts, in clock ticks rather
//! than microseconds), and peak memory is the app's `VmHWM`, read every
//! 10 ms and when it prints `FRAMES`, until its memory is released at exit.
//! That is the app alone: `wait4` also counted a child's peak, so measure
//! the app itself, or a wrapper script that ends in `exec`.
#![forbid(unsafe_code)]

mod args;
mod procfs;
mod report;

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Write};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use args::{App, Args, Parsed};
use report::{Json, Num, Trial};

/// Output lines kept for an error message.
const KEEP_LINES: usize = 20;
/// How often a busy run's state and memory are read.
const POLL: Duration = Duration::from_millis(10);

fn epoch_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0)
}

/// What the reader thread has seen of the app's output.
#[derive(Default)]
struct Seen {
    first: Option<f64>,
    cpu_at_first: Option<f64>,
    frames: Option<u64>,
    peak_kb: Option<u64>,
    lines: VecDeque<String>,
    eof: bool,
}

impl Seen {
    fn note_peak(&mut self, pid: u32) {
        let kb = procfs::status(&pid.to_string())
            .ok()
            .and_then(|st| st.get("VmHWM").and_then(|v| procfs::kb(v)));
        if let Some(kb) = kb {
            self.peak_kb = Some(self.peak_kb.map_or(kb, |p| p.max(kb)));
        }
    }

    fn tail(&self) -> String {
        Vec::from(self.lines.clone()).join("\n")
    }
}

type Shared = Arc<(Mutex<Seen>, Condvar)>;

/// One process, with its output (stdout and stderr together) read on a
/// thread.
struct Run {
    child: Child,
    pid: u32,
    t0_ms: f64,
    timeout: Duration,
    tick: f64,
    seen: Shared,
    reaped: bool,
}

impl Run {
    fn start(
        app: &App,
        env: &[(&str, Option<String>)],
        timeout: f64,
        tick: f64,
    ) -> io::Result<Run> {
        let (reader, writer) = io::pipe()?;
        let t0_ms = epoch_ms();
        let child = {
            let mut cmd = Command::new(&app.path);
            cmd.envs(&app.env)
                .stdin(Stdio::null())
                .stdout(writer.try_clone()?)
                .stderr(writer);
            for (k, v) in env {
                match v {
                    Some(v) => cmd.env(k, v),
                    None => cmd.env_remove(k),
                };
            }
            cmd.spawn()?
            // `cmd` drops here with its copies of the pipe, so the reader
            // sees the end of output when the app exits.
        };
        let pid = child.id();
        let seen: Shared = Arc::default();
        let shared = Arc::clone(&seen);
        thread::spawn(move || read_output(reader, pid, tick, &shared));
        Ok(Run {
            child,
            pid,
            t0_ms,
            timeout: Duration::from_secs_f64(timeout),
            tick,
            seen,
            reaped: false,
        })
    }

    /// Milliseconds from start to the first frame.
    fn wait_first(&mut self) -> Result<f64, String> {
        let deadline = Instant::now() + self.timeout;
        let (lock, cv) = &*self.seen;
        let mut seen = lock.lock().expect("reader thread panicked");
        while seen.first.is_none() && !seen.eof {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            seen = cv
                .wait_timeout(seen, left)
                .expect("reader thread panicked")
                .0;
        }
        match seen.first {
            Some(first) => Ok(first - self.t0_ms),
            None => {
                let tail = seen.tail();
                drop(seen);
                self.kill();
                Err(format!("no first frame; output:\n{tail}"))
            }
        }
    }

    /// Waits for the app to exit by itself and returns its CPU seconds.
    /// The exited app is read before it is reaped: its `/proc` entry then
    /// still holds the CPU time of all its threads.
    fn wait_exit(&mut self) -> Result<f64, String> {
        let pid = self.pid;
        loop {
            let st = procfs::stat(pid).map_err(|e| format!("/proc/{pid}/stat: {e}"))?;
            let alone = || procfs::task_count(pid).map(|n| n <= 1).unwrap_or(false);
            if st.state == 'Z' && alone() {
                let cpu = (st.cpu_ticks + st.child_ticks) as f64 / self.tick;
                self.child.wait().map_err(|e| format!("wait: {e}"))?;
                self.reaped = true;
                return Ok(cpu);
            }
            self.seen
                .0
                .lock()
                .expect("reader thread panicked")
                .note_peak(pid);
            thread::sleep(POLL);
        }
    }

    /// Waits up to `limit` for the reader to reach the end of the output.
    fn wait_eof(&self, limit: Duration) {
        let (lock, cv) = &*self.seen;
        let seen = lock.lock().expect("reader thread panicked");
        let _ = cv.wait_timeout_while(seen, limit, |s| !s.eof);
    }

    /// SIGTERM, then SIGKILL after 5 s, as before.
    fn kill(&mut self) {
        if self.reaped || !matches!(self.child.try_wait(), Ok(None)) {
            return;
        }
        // std can only send SIGKILL; `kill` sends SIGTERM without `unsafe`.
        let _ = Command::new("kill")
            .args(["-TERM", &self.pid.to_string()])
            .stderr(Stdio::null())
            .status();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if !matches!(self.child.try_wait(), Ok(None)) {
                self.reaped = true;
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.reaped = true;
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        self.kill();
    }
}

fn read_output(reader: io::PipeReader, pid: u32, tick: f64, shared: &Shared) {
    let (lock, cv) = &**shared;
    let mut r = BufReader::new(reader);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match r.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let line = String::from_utf8_lossy(&buf).trim_end().to_string();
        let mut parts = line.split_whitespace();
        let mut seen = lock.lock().expect("measure thread panicked");
        match (parts.next(), parts.next()) {
            (Some("FIRST_FRAME_EPOCH_MS"), Some(ms)) if seen.first.is_none() => {
                if let Ok(ms) = ms.parse::<f64>() {
                    seen.first = Some(ms);
                    seen.cpu_at_first = procfs::stat(pid).ok().map(|s| s.cpu_ticks as f64 / tick);
                    seen.note_peak(pid);
                    cv.notify_all();
                }
            }
            (Some("FRAMES"), Some(n)) => {
                seen.frames = n.parse().ok();
                // Printed just before exit: memory is at its peak or past it.
                seen.note_peak(pid);
            }
            _ => {}
        }
        if seen.lines.len() == KEEP_LINES {
            seen.lines.pop_front();
        }
        seen.lines.push_back(line);
    }
    lock.lock().expect("measure thread panicked").eof = true;
    cv.notify_all();
}

fn io_err(what: String) -> impl FnOnce(io::Error) -> String {
    move |e| format!("{what}: {e}")
}

fn idle_trial(app: &App, a: &Args, tick: f64) -> Result<Trial, String> {
    let env = [
        ("BENCH_MODE", Some("idle".to_string())),
        ("BENCH_SECS", None),
    ];
    let mut run = Run::start(app, &env, a.timeout, tick).map_err(io_err(app.path.clone()))?;
    let startup = run.wait_first()?;
    thread::sleep(Duration::from_secs_f64(a.settle_secs));
    let pid = run.pid;
    let sample = || -> io::Result<(f64, u64, Instant)> {
        let cpu = procfs::stat(pid)?.cpu_ticks as f64 / tick;
        Ok((cpu, procfs::ctx_switches(pid)?, Instant::now()))
    };
    let gone = |e| {
        format!(
            "app exited while idle: {e}; output:\n{}",
            run.seen.0.lock().unwrap().tail()
        )
    };
    let (c0, w0, t0) = sample().map_err(gone)?;
    thread::sleep(Duration::from_secs_f64(a.idle_secs));
    let (c1, w1, t1) = sample().map_err(gone)?;
    let st = procfs::status(&pid.to_string()).map_err(gone)?;
    let mb = |k| {
        procfs::field(&st, k)
            .ok()
            .and_then(procfs::kb_to_mb)
            .ok_or_else(|| format!("/proc/{pid}/status: no {k}"))
    };
    let threads = procfs::field(&st, "Threads")
        .ok()
        .and_then(|t| t.parse().ok())
        .ok_or_else(|| format!("/proc/{pid}/status: no Threads"))?;
    let dt = (t1 - t0).as_secs_f64();
    Ok(vec![
        ("startup_ms", Num::Float(startup)),
        ("rss_mb", Num::Float(mb("VmRSS")?)),
        ("peak_rss_mb", Num::Float(mb("VmHWM")?)),
        ("threads", Num::Int(threads)),
        ("cpu_pct", Num::Float(100.0 * (c1 - c0) / dt)),
        (
            "wakeups_per_s",
            Num::Float(w1.saturating_sub(w0) as f64 / dt),
        ),
    ])
}

fn busy_trial(app: &App, mode: &str, a: &Args, tick: f64) -> Result<Trial, String> {
    let env = [
        ("BENCH_MODE", Some(mode.to_string())),
        // `2.0`, not `2`: the text the Python version passed.
        ("BENCH_SECS", Some(report::float(a.busy_secs))),
    ];
    let mut run = Run::start(app, &env, a.timeout, tick).map_err(io_err(app.path.clone()))?;
    let startup = run.wait_first()?;
    let total = run.wait_exit()?;
    run.wait_eof(Duration::from_secs(1)); // let the reader see FRAMES
    let seen = run.seen.0.lock().expect("reader thread panicked");
    let frames = match seen.frames {
        Some(n) if n > 0 => n,
        _ => return Err(format!("no FRAMES line; output:\n{}", seen.tail())),
    };
    let peak_kb = seen
        .peak_kb
        .ok_or_else(|| format!("no memory reading before exit; output:\n{}", seen.tail()))?;
    let busy = total - seen.cpu_at_first.unwrap_or(0.0);
    Ok(vec![
        ("startup_ms", Num::Float(startup)),
        (
            "cpu_ms_per_frame",
            Num::Float(1000.0 * busy / frames as f64),
        ),
        ("fps", Num::Float(frames as f64 / a.busy_secs)),
        ("peak_rss_mb", Num::Float(peak_kb as f64 / 1024.0)),
    ])
}

fn measure(a: &Args) -> Result<Json, String> {
    if !std::path::Path::new("/proc/self/stat").exists() {
        return Err("Linux only: needs /proc".into());
    }
    let tick = procfs::clock_ticks();
    let mut results = Json::obj();
    for app in &a.apps {
        for mode in &a.modes {
            let mut trials = Vec::with_capacity(a.trials);
            for i in 0..a.trials {
                let t = if mode == "idle" {
                    idle_trial(app, a, tick)
                } else {
                    busy_trial(app, mode, a, tick)
                }
                .map_err(|e| format!("{} {mode} trial {}: {e}", app.name, i + 1))?;
                println!(
                    "{} {mode} trial {}: {}",
                    app.name,
                    i + 1,
                    report::trial_line(&t)
                );
                let _ = io::stdout().flush();
                trials.push(t);
            }
            let mut by_key = Json::obj();
            for (k, s) in report::summarize(&trials) {
                by_key.set(k, s.into());
            }
            results.entry(&app.name).set(mode, by_key);
        }
    }
    let mut out = Json::obj();
    out.set("trials", Json::Num(Num::Int(a.trials as i64)));
    out.set("cpus", Json::Num(Num::Int(procfs::cpu_count() as i64)));
    out.set("results", results);
    Ok(out)
}

fn main() -> ExitCode {
    let a = match args::parse(std::env::args().skip(1)) {
        Ok(Parsed::Run(a)) => a,
        Ok(Parsed::Help) => {
            println!("{}", args::USAGE);
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("measure: error: {e}\n(see --help)");
            return ExitCode::from(2);
        }
    };
    let report = match measure(&a) {
        Ok(r) => report::pretty(&r),
        Err(e) => {
            eprintln!("measure: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(path) = &a.out
        && let Err(e) = std::fs::write(path, &report)
    {
        eprintln!("measure: {path}: {e}");
        return ExitCode::FAILURE;
    }
    println!("{report}");
    ExitCode::SUCCESS
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Writes a shell script that plays a protocol app.
    fn script(dir: &std::path::Path, name: &str, body: &str) -> App {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        App {
            name: name.into(),
            path: path.to_string_lossy().into_owned(),
            env: [("EXTRA".to_string(), "yes".to_string())].into(),
        }
    }

    fn args(app: &App) -> Args {
        Args {
            apps: vec![app.clone()],
            trials: 1,
            modes: vec!["idle".into(), "anim".into()],
            idle_secs: 0.3,
            settle_secs: 0.1,
            busy_secs: 0.5,
            timeout: 5.0,
            out: None,
        }
    }

    fn get(t: &Trial, key: &str) -> f64 {
        t.iter().find(|(k, _)| *k == key).unwrap().1.as_f64()
    }

    // One test, so no other test thread forks while a script is written
    // (a forked child holding it open would make running it fail).
    #[test]
    fn runs_protocol_apps() {
        let tick = procfs::clock_ticks();
        assert!(tick > 0.0);
        let dir = std::env::temp_dir().join(format!("uibench-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = r#"echo "FIRST_FRAME_EPOCH_MS $(date +%s%3N)""#;

        // Busy: the mode and seconds arrive, CPU after the first frame is
        // counted, frames come from the FRAMES line.
        let busy = script(
            &dir,
            "busy",
            &format!(
                "[ \"$BENCH_MODE\" = anim ] && [ \"$BENCH_SECS\" = 0.5 ] && [ \"$EXTRA\" = yes ] || exit 3\n\
                 echo 'some log line' >&2\n{first}\n\
                 i=0; while [ $i -lt 200000 ]; do i=$((i+1)); done\n\
                 echo 'FRAMES 40 PRESENTS 40 SKIPPED 0'"
            ),
        );
        let t = busy_trial(&busy, "anim", &args(&busy), tick).unwrap();
        let keys: Vec<&str> = t.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            keys,
            ["startup_ms", "cpu_ms_per_frame", "fps", "peak_rss_mb"]
        );
        assert!(get(&t, "startup_ms") >= 0.0 && get(&t, "startup_ms") < 5000.0);
        assert!(get(&t, "cpu_ms_per_frame") > 0.0, "{t:?}");
        assert_eq!(get(&t, "fps"), 80.0);
        assert!(get(&t, "peak_rss_mb") > 0.0);

        // The numbers themselves: CPU before the first frame is left out,
        // times are in ms, memory in MB.
        let spin = |n: u32| format!("i=0; while [ $i -lt {n} ]; do i=$((i+1)); done");
        let units = script(
            &dir,
            "units",
            &format!(
                "{}\n{first}\n{}\nsleep 0.1\necho 'FRAMES 1'",
                spin(1_000_000),
                spin(200_000)
            ),
        );
        let t = busy_trial(&units, "anim", &args(&units), tick).unwrap();
        let (cpu, startup) = (get(&t, "cpu_ms_per_frame"), get(&t, "startup_ms"));
        assert!(cpu >= 10.0 && cpu < startup / 2.0, "{t:?}");
        assert!(get(&t, "peak_rss_mb") < 100.0, "{t:?}");
        // An app that never rests uses most of a core. Then it ignores
        // SIGTERM, so only SIGKILL ends it, 5 s later.
        let spinner = script(
            &dir,
            "spinner",
            &format!("trap '' TERM\necho $$ > \"$0.pid\"\n{first}\nwhile :; do :; done"),
        );
        let started = Instant::now();
        let t = idle_trial(&spinner, &args(&spinner), tick).unwrap();
        assert!((20.0..150.0).contains(&get(&t, "cpu_pct")), "{t:?}");
        assert!(get(&t, "startup_ms") < 1000.0, "{t:?}");
        assert!(started.elapsed() >= Duration::from_secs(5));
        let pid = std::fs::read_to_string(dir.join("spinner.pid")).unwrap();
        assert!(procfs::stat(pid.trim().parse().unwrap()).is_err());
        // CPU time of a child the app waited for counts.
        let parent = script(
            &dir,
            "parent",
            &format!("{first}\nsh -c '{}'\necho 'FRAMES 1'", spin(500_000)),
        );
        let t = busy_trial(&parent, "anim", &args(&parent), tick).unwrap();
        assert!(get(&t, "cpu_ms_per_frame") >= 50.0, "{t:?}");
        // One wakeup per nap, about ten a second.
        let naps = script(
            &dir,
            "naps",
            &format!("{first}\nwhile :; do sleep 0.1; done"),
        );
        let t = idle_trial(&naps, &args(&naps), tick).unwrap();
        assert!((3.0..200.0).contains(&get(&t, "wakeups_per_s")), "{t:?}");

        // Whole seconds arrive as `1.0`, as before the port.
        let whole = script(
            &dir,
            "whole",
            &format!("[ \"$BENCH_SECS\" = 1.0 ] || exit 3\n{first}\nsleep 0.1\necho 'FRAMES 10'"),
        );
        let mut one = args(&whole);
        one.busy_secs = 1.0;
        let t = busy_trial(&whole, "anim", &one, tick).unwrap();
        assert_eq!(get(&t, "fps"), 10.0);

        // Idle: BENCH_SECS is removed even when the app spec sets it.
        let mut idle = script(
            &dir,
            "idle",
            &format!(
                "[ \"$BENCH_MODE\" = idle ] && [ -z \"$BENCH_SECS\" ] || exit 3\n{first}\nexec sleep 30"
            ),
        );
        idle.env.insert("BENCH_SECS".into(), "9".into());
        let started = Instant::now();
        let t = idle_trial(&idle, &args(&idle), tick).unwrap();
        let keys: Vec<&str> = t.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            keys,
            [
                "startup_ms",
                "rss_mb",
                "peak_rss_mb",
                "threads",
                "cpu_pct",
                "wakeups_per_s"
            ]
        );
        assert_eq!(get(&t, "threads"), 1.0);
        assert!(get(&t, "cpu_pct") < 50.0, "sleep should be idle: {t:?}");
        assert!(get(&t, "rss_mb") > 0.0 && get(&t, "peak_rss_mb") >= get(&t, "rss_mb"));
        // SIGTERM ended it at once, not the 5 s fallback.
        assert!(started.elapsed() < Duration::from_secs(4));

        // No first frame: an error with the output, as soon as it exits.
        let silent = script(&dir, "silent", "echo 'cannot open display' >&2");
        let started = Instant::now();
        let err = busy_trial(&silent, "anim", &args(&silent), tick).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(4));
        assert!(
            err.contains("no first frame") && err.contains("cannot open display"),
            "{err}"
        );

        // First frame but no FRAMES line.
        let noframes = script(&dir, "noframes", &format!("{first}\necho bye"));
        let err = busy_trial(&noframes, "anim", &args(&noframes), tick).unwrap_err();
        assert!(
            err.contains("no FRAMES line") && err.contains("bye"),
            "{err}"
        );

        // The whole run, as main does it, with an app that does both modes.
        let both = script(
            &dir,
            "both",
            &format!(
                "{first}\n[ \"$BENCH_MODE\" = idle ] && exec sleep 30\nsleep 0.2\necho 'FRAMES 10'"
            ),
        );
        let report = report::pretty(&measure(&args(&both)).unwrap());
        let idle_first = "\"results\": {\n  \"both\": {\n   \"idle\": {\n    \"startup_ms\": {\n     \"median\": ";
        assert!(report.contains(idle_first), "{report}");
        assert!(
            report.contains("   \"anim\": {\n    \"startup_ms\""),
            "{report}"
        );
        assert!(
            report.contains("\"fps\": {\n     \"median\": 20.0,"),
            "{report}"
        );
        assert!(
            report.contains("\"threads\": {\n     \"median\": 1,"),
            "{report}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
