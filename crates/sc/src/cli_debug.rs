//! `sc debug`: a program that stops where it is asked to, and says what its
//! variables hold there (docs/debug.md).

use crate::cli_env::Place;
use crate::cli_repo::Who;
use clap::Subcommand;
use sc::access::clean_line;
use sc::debug::{self, Debug, Heard, MARK};
use sc::files;
use sc::jobs::Spec;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

type Res<T = ExitCode> = Result<T, Box<dyn std::error::Error>>;

/// Longest request `serve` takes.
const REQUEST_MAX: u64 = 1 << 20;
/// Of what the program printed, kept until it is asked for.
const OUTPUT_KEPT: usize = 64 << 10;
/// A question has no limit here: each has one of its own where it goes.
const FOREVER: Duration = Duration::from_secs(1 << 30);
/// Of one stop, in text.
const FRAMES_SHOWN: usize = 12;
const LOCALS_SHOWN: usize = 60;

#[derive(Subcommand)]
pub enum DebugCmd {
    /// Which debuggers are installed here, and what this project could
    /// debug. Starts nothing.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Start a program, and say at every stop where it is and what its
    /// variables hold. It goes on by itself, and exits with 1 when the
    /// program failed.
    Run {
        /// Stop at FILE:LINE, or `FILE:LINE if CONDITION`. More than once
        /// for more places. A panic or an error that nobody catches stops
        /// it as well.
        #[arg(long = "break", value_name = "PLACE")]
        places: Vec<String>,
        /// Work this out at every stop, in the program's language.
        #[arg(long, value_name = "EXPRESSION")]
        show: Vec<String>,
        /// Stop before the program's own first line too.
        #[arg(long)]
        entry: bool,
        /// End the program at this stop.
        #[arg(long, default_value_t = 10)]
        stops: u64,
        /// Longest it may take, build and all.
        #[arg(long, default_value_t = 600)]
        seconds: u64,
        /// Start a program as it is, without the project's build before it.
        #[arg(long)]
        no_build: bool,
        /// One JSON object a line, as `serve` prints them.
        #[arg(long)]
        json: bool,
        /// A program and its arguments, `cargo run`, `cargo test NAME`,
        /// `python FILE`, `go run .`, `dart run FILE`.
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND"
        )]
        command: Vec<String>,
    },
    /// Work for an editor: one JSON request a line in, answers and events
    /// out (docs/debug.md).
    Serve,
    /// Ends what a debugger left when `sc` was stopped by force. `sc`
    /// starts this itself.
    #[command(hide = true)]
    Guard { mark: String },
    /// Between `sc` and a debugger that speaks over a socket. `sc` starts
    /// this itself.
    #[command(hide = true)]
    Relay {
        dir: PathBuf,
        #[arg(last = true)]
        program: Vec<String>,
    },
}

fn here(who: &Who) -> Res<Spec> {
    let mut s = Place::here()?.spec(who, "debug", String::new(), None)?;
    s.typed = false;
    Ok(s)
}

pub fn run(cmd: DebugCmd, who: &Who) -> Res {
    match cmd {
        DebugCmd::List { json } => {
            let mut h = Hand::new(here(who)?, Arc::default())?;
            let a = h.ask("list", json!({}))?;
            if json {
                println!(
                    "{}",
                    json!({ "adapters": a["adapters"], "commands": a["commands"], "build": a["build"] })
                );
                return Ok(ExitCode::SUCCESS);
            }
            print!("{}", list_text(&a));
        }
        DebugCmd::Run {
            places,
            show,
            entry,
            stops,
            seconds,
            no_build,
            json,
            command,
        } => {
            let spec = here(who)?;
            let cwd = std::fs::canonicalize(std::env::current_dir()?)?;
            let folder = cwd
                .strip_prefix(std::fs::canonicalize(&spec.work)?)
                .map(|d| d.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let start = json!({
                "command": as_command(&command),
                "folder": folder,
                "entry": entry,
                "build": !no_build,
            });
            let limit = Duration::from_secs(seconds.clamp(1, 86_400));
            return go_through(spec, &places, &show, &start, (stops.max(1), limit, json));
        }
        DebugCmd::Serve => serve(here(who)?)?,
        DebugCmd::Guard { mark } => {
            sc::running::stand_guard(MARK, &mark, std::io::stdin());
        }
        DebugCmd::Relay { dir, program } => debug::relay(&dir, &program)?,
    }
    Ok(ExitCode::SUCCESS)
}

/// One word is a whole command, as for `sc exec`.
fn as_command(words: &[String]) -> String {
    match words {
        [one] => one.clone(),
        v => v
            .iter()
            .map(|w| debug::adapters::quoted(w))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

pub fn list_text(a: &Value) -> String {
    let word = |v: &Value| clean_line(v.as_str().unwrap_or_default());
    let mut s = String::new();
    for d in a["adapters"].as_array().into_iter().flatten() {
        s += &format!(
            "{:<10} {:<42} {}\n",
            word(&d["name"]),
            word(&d["about"]),
            match &d["path"] {
                Value::Null => format!("not installed; {}", word(&d["get"])),
                p => word(p),
            }
        );
    }
    for c in a["commands"].as_array().into_iter().flatten() {
        s += &format!("to debug here: {}\n", word(c));
    }
    s
}

fn serve(spec: Spec) -> Res<()> {
    let out = std::io::stdout();
    let mut debug = Debug::new(spec, move |v: Value| {
        let mut out = out.lock();
        // Whoever reads it is gone: its input ends too, which ends this.
        let _ = writeln!(out, "{v}").and_then(|()| out.flush());
    })?;
    sc::started::stand_aside()?;
    let door = debug.door();
    std::thread::spawn(move || {
        let mut from = std::io::stdin().lock();
        loop {
            let mut line = vec![];
            let n = (&mut from)
                .take(REQUEST_MAX + 1)
                .read_until(b'\n', &mut line);
            if !matches!(n, Ok(1..)) || line.len() as u64 > REQUEST_MAX {
                let _ = door.send(Heard::Gone);
                return;
            }
            let v = serde_json::from_slice(&line).unwrap_or(json!({}));
            if door.send(Heard::Asked(v)).is_err() {
                return;
            }
        }
    });
    debug.serve();
    Ok(())
}

type Hears = Box<dyn FnMut(&Value)>;

/// What a place in the stack holds.
pub struct Values {
    /// Its variables by scope, and whether there are more.
    scopes: Vec<(String, Vec<Value>, bool)>,
    /// Expressions, and what they come to there.
    shown: Vec<(String, Result<Value, String>)>,
}

/// A debugger for a program that asks one thing after another.
pub struct Hand {
    door: SyncSender<Heard>,
    from: Receiver<Value>,
    works: Option<JoinHandle<()>>,
    n: u64,
    /// What was said last of how it stands.
    pub state: Value,
    /// What the program printed since somebody took it.
    pub output: String,
    /// How it stands with the places to stop at, by file.
    pub lines: BTreeMap<String, Value>,
    /// Told of everything as it comes.
    hears: Option<Hears>,
    /// Whoever asks does not wait any more.
    ending: Arc<AtomicBool>,
}

impl Hand {
    pub fn new(spec: Spec, ending: Arc<AtomicBool>) -> Res<Hand> {
        let (tx, from) = channel();
        let (ready, door) = channel();
        let works =
            std::thread::spawn(
                move || match Debug::new(spec, move |v: Value| drop(tx.send(v))) {
                    Err(e) => drop(ready.send(Err(e.to_string()))),
                    Ok(mut d) => {
                        let _ = ready.send(Ok(d.door()));
                        d.serve();
                    }
                },
            );
        Ok(Hand {
            door: door.recv()??,
            from,
            works: Some(works),
            n: 0,
            state: json!({}),
            output: String::new(),
            lines: BTreeMap::new(),
            hears: None,
            ending,
        })
    }

    /// What comes next, until then; an error once nobody waits.
    fn next(&self, until: Instant) -> Result<Value, RecvTimeoutError> {
        loop {
            let left = until.saturating_duration_since(Instant::now());
            let r = self.from.recv_timeout(left.min(Duration::from_millis(200)));
            match r {
                Err(RecvTimeoutError::Timeout) if self.ending.load(SeqCst) => {
                    return Err(RecvTimeoutError::Disconnected);
                }
                Err(RecvTimeoutError::Timeout) if Instant::now() < until => {}
                r => return r,
            }
        }
    }

    fn take(&mut self, v: &Value) {
        if let Some(f) = &mut self.hears {
            f(v);
        }
        match v["event"].as_str() {
            Some("state") => self.state = v.clone(),
            Some("breakpoints") => {
                let p = v["path"].as_str().unwrap_or_default();
                self.lines.insert(p.into(), v["lines"].clone());
            }
            Some("output") if v["kind"] != "debugger" => {
                self.output += v["text"].as_str().unwrap_or_default();
                let mut over = self.output.len().saturating_sub(OUTPUT_KEPT);
                while !self.output.is_char_boundary(over) {
                    over += 1;
                }
                self.output.drain(..over);
            }
            _ => {}
        }
    }

    pub fn ask(&mut self, what: &str, mut v: Value) -> Res<Value> {
        self.n += 1;
        v["id"] = json!(self.n);
        v["do"] = what.into();
        self.door.send(Heard::Asked(v))?;
        loop {
            // Every question gets an answer: each has a limit of its own.
            let a = self.next(Instant::now() + FOREVER)?;
            if a["id"] == self.n {
                return match a["error"].as_str() {
                    Some(e) => Err(e.into()),
                    None => Ok(a),
                };
            }
            self.take(&a);
        }
    }

    pub fn is(&self, state: &str) -> bool {
        self.state["state"] == state
    }

    /// Waits until the program stands still or ended. False: it does not
    /// yet.
    pub fn wait(&mut self, until: Instant) -> Res<bool> {
        loop {
            // What is here already may be the news.
            while let Ok(v) = self.from.try_recv() {
                self.take(&v);
            }
            if self.is("stopped") || self.is("ended") {
                return Ok(true);
            }
            match self.next(until) {
                Ok(v) => self.take(&v),
                Err(RecvTimeoutError::Timeout) => return Ok(false),
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Has it stop at `places`, and nowhere else.
    pub fn places(&mut self, places: &[String]) -> Res<()> {
        let mut all: BTreeMap<String, Vec<Value>> =
            self.lines.keys().map(|k| (k.clone(), vec![])).collect();
        for p in places {
            let (path, line, when) = place(p)?;
            let path = files::clean(&path)?;
            let v = all.entry(path).or_default();
            v.push(json!({ "line": line, "if": when }));
        }
        for (path, lines) in all {
            self.ask("breakpoints", json!({ "path": path, "lines": lines }))?;
            if lines.is_empty() {
                self.lines.remove(&path);
            } else {
                self.lines.entry(path).or_default();
            }
        }
        Ok(())
    }

    /// Where it stands, for reading: the frame at `frame`, its variables,
    /// and what `show` comes to.
    pub fn stop_text(&mut self, work: &Path, frame: Option<usize>, show: &[String]) -> Res<String> {
        let frame = self.frame(frame);
        let Values {
            scopes: values,
            shown: asked,
        } = self.values(Some(frame), show)?;
        let st = &self.state;
        let word = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let mut s = format!("stopped: {}", word(&st["reason"]));
        if let Some(t) = st["text"].as_str().filter(|t| !t.is_empty()) {
            s += &format!(": {t}");
        }
        s.push('\n');
        let frames = st["frames"].as_array().cloned().unwrap_or_default();
        // Of what is not the project's, only where it stands.
        let ours = |i: usize, f: &Value| {
            i == 0 || i == frame || f["path"].is_string() && f["outside"] == false
        };
        let (mut shown, mut others) = (0, 0);
        let skipped = |s: &mut String, n: &mut usize| {
            if *n > 0 {
                *s += &format!("  ... {n} outside the project\n");
            }
            *n = 0;
        };
        for (i, f) in frames.iter().enumerate() {
            if !ours(i, f) {
                others += 1;
                continue;
            }
            skipped(&mut s, &mut others);
            shown += 1;
            if shown > FRAMES_SHOWN {
                break;
            }
            let at = match (&f["path"], &f["line"]) {
                (Value::String(p), l) => format!("{}:{l}", clean_line(p)),
                _ => word(&f["file"]),
            };
            let here = if i == frame { '>' } else { ' ' };
            s += &format!("{here} #{i} {}  {at}\n", word(&f["name"]));
        }
        skipped(&mut s, &mut others);
        if shown > FRAMES_SHOWN || st["more"] == true {
            s += "  ... more frames\n";
        }
        if let Some(f) = frames.get(frame)
            && f["outside"] == false
            && let (Some(p), Some(l)) = (f["path"].as_str(), f["line"].as_u64())
            && let Ok(t) = files::read(work, p, l as usize, 1)
        {
            s += &format!("line {l}: {}\n", clean_line(t.text.trim_end()));
        }
        let threads = st["threads"].as_array().map_or(0, Vec::len);
        if threads > 1 {
            s += &format!("{threads} threads; this one is {}\n", st["thread"]);
        }
        for (name, vars, more) in &values {
            s += &format!("{name}:\n");
            for v in vars {
                s += &variable_text(v, "  ");
            }
            if *more {
                s += "  ... more\n";
            }
        }
        for (what, r) in &asked {
            match r {
                Ok(v) => {
                    let mut v = v.clone();
                    v["name"] = clean_line(what).into();
                    s += &variable_text(&v, "");
                    for c in v["parts"].as_array().into_iter().flatten() {
                        s += &variable_text(c, "  ");
                    }
                }
                Err(e) => s += &format!("{}: {e}\n", clean_line(what)),
            }
        }
        Ok(s)
    }

    /// The frame that was asked for, or the one to look at first.
    fn frame(&self, asked: Option<usize>) -> usize {
        asked.unwrap_or_else(|| self.state["frame"].as_u64().unwrap_or(0) as usize)
    }

    /// The variables around a frame, by scope, and expressions there.
    pub fn values(&mut self, frame: Option<usize>, show: &[String]) -> Res<Values> {
        let frame = self.frame(frame);
        let stop = self.state["stop"].clone();
        let id = self.state["frames"][frame]["id"].clone();
        if id.is_null() {
            return Ok(Values {
                scopes: vec![],
                shown: vec![],
            });
        }
        let at = json!({ "stop": stop, "frame": id });
        let scopes = self.ask("scopes", at.clone())?;
        let mut values = vec![];
        for sc in scopes["scopes"].as_array().into_iter().flatten() {
            if sc["slow"] == true || values.len() == 3 {
                continue;
            }
            let name = sc["name"].as_str().unwrap_or_default();
            // Everything that the whole program can see.
            if name.to_ascii_lowercase().contains("global") || name.starts_with("Static") {
                continue;
            }
            let a = self.ask("variables", json!({ "stop": stop, "ref": sc["ref"] }))?;
            let mut v = a["variables"].as_array().cloned().unwrap_or_default();
            let more = a["more"] == true || v.len() > LOCALS_SHOWN;
            v.truncate(LOCALS_SHOWN);
            values.push((name.to_string(), v, more));
        }
        let mut shown = vec![];
        for e in show {
            let mut q = at.clone();
            q["text"] = e.as_str().into();
            let mut r = self.ask("evaluate", q).map_err(|e| e.to_string());
            if let Ok(v) = &mut r
                && v["ref"].as_i64().is_some_and(|n| n > 0)
                // The letters of a text say no more.
                && !v["value"].as_str().is_some_and(|t| t.starts_with('"'))
                && let Ok(a) = self.ask("variables", json!({ "stop": stop, "ref": v["ref"] }))
            {
                let parts = a["variables"].as_array().into_iter().flatten();
                v["parts"] = parts.take(LOCALS_SHOWN).cloned().collect();
            }
            shown.push((e.clone(), r));
        }
        Ok(Values {
            scopes: values,
            shown,
        })
    }

    /// Does one thing for an agent, and says how it stands after that.
    pub fn told(
        &mut self,
        what: &str,
        start: Value,
        wait: Duration,
        frame: Option<usize>,
        show: &[String],
        work: &Path,
    ) -> Res<String> {
        let until = Instant::now() + wait;
        match what {
            "start" => {
                self.output.clear();
                self.state = json!({});
                self.ask("start", start)?;
            }
            "go" | "over" | "into" | "out" => {
                // A question first: what is said of this may be the next stop.
                let was = std::mem::replace(&mut self.state, json!({}));
                if let Err(e) = self.ask(what, json!({})) {
                    if self.state == json!({}) {
                        self.state = was;
                    }
                    return Err(e);
                }
            }
            "pause" => drop(self.ask("pause", json!({}))?),
            "stop" if self.is("ended") => {}
            "stop" => {
                self.state = json!({});
                self.ask("stop", json!({}))?;
            }
            "look" => {}
            _ => return Err("`do` is start, go, over, into, out, pause, look or stop".into()),
        }
        if self.state["state"].is_null() && what == "look" {
            return Err("nothing was started yet".into());
        }
        let done = self.wait(until)?;
        let mut s = String::new();
        let out = std::mem::take(&mut self.output);
        if !out.trim().is_empty() {
            s += &format!("--- it printed ---\n{}\n---\n", out.trim_end());
        }
        for t in self.trouble() {
            s += &format!("{t}\n");
        }
        if !done {
            s += &format!(
                "it is {} and did not stop yet: `look` waits on, `pause` stops it where it is",
                self.state["state"].as_str().unwrap_or("starting")
            );
        } else if self.is("ended") {
            s += &self.end_text().0;
        } else {
            s += &self.stop_text(work, frame, show)?;
        }
        Ok(s)
    }

    /// Places where it cannot stop, and why.
    pub fn trouble(&self) -> Vec<String> {
        let mut v = vec![];
        for (path, lines) in &self.lines {
            for l in lines.as_array().into_iter().flatten() {
                if l["ok"] != true {
                    let why = l["why"].as_str().map(|w| format!(": {w}"));
                    v.push(format!(
                        "it does not stop at {}:{}{}",
                        clean_line(path),
                        l["line"],
                        why.unwrap_or_default()
                    ));
                }
            }
        }
        v
    }

    /// How it ended, in a line, and whether that was well.
    pub fn end_text(&self) -> (String, bool) {
        if let Some(why) = self.state["why"].as_str() {
            return (format!("it did not work: {why}"), false);
        }
        match self.state["code"].as_i64() {
            Some(0) => ("the program ended".into(), true),
            Some(n) => (format!("the program ended with {n}"), false),
            None => ("the program ended".into(), true),
        }
    }
}

impl Drop for Hand {
    fn drop(&mut self) {
        let _ = self.door.send(Heard::Gone);
        if let Some(w) = self.works.take() {
            let _ = w.join();
        }
    }
}

fn variable_text(v: &Value, before: &str) -> String {
    let word = |k: &str| v[k].as_str().unwrap_or_default();
    let kind = match word("type") {
        "" => String::new(),
        t => format!(": {t}"),
    };
    let value = match word("value") {
        "" if v["ref"].as_i64().is_some_and(|n| n > 0) => "{...}".into(),
        t => t.replace('\n', &format!("\n{before}  ")),
    };
    format!("{before}{}{kind} = {value}\n", word("name"))
}

/// `FILE:LINE`, or `FILE:LINE if CONDITION`.
fn place(s: &str) -> Res<(String, u64, Option<String>)> {
    let (at, when) = match s.split_once(" if ") {
        Some((a, w)) => (a, Some(w.trim().to_string())),
        None => (s, None),
    };
    at.trim()
        .rsplit_once(':')
        .and_then(|(f, l)| Some((f.to_string(), l.parse().ok().filter(|n| *n > 0)?, when)))
        .ok_or_else(|| {
            format!(
                "{:?} is not FILE:LINE, or FILE:LINE if CONDITION",
                clean_line(s)
            )
            .into()
        })
}

fn go_through(
    spec: Spec,
    places: &[String],
    show: &[String],
    start: &Value,
    (stops, limit, json): (u64, Duration, bool),
) -> Res {
    let work = spec.work.clone();
    let mut h = Hand::new(spec, Arc::default())?;
    h.hears = Some(Box::new(move |v: &Value| {
        let mut out = std::io::stdout().lock();
        let _ = if json {
            writeln!(out, "{v}")
        } else if v["event"] == "output" && v["kind"] != "debugger" {
            write!(out, "{}", v["text"].as_str().unwrap_or_default())
        } else {
            Ok(())
        }
        .and_then(|()| out.flush());
    }));
    h.places(places)?;
    h.ask("start", start.clone())?;
    let until = Instant::now() + limit;
    let mut n = 0;
    loop {
        if !h.wait(until)? {
            eprintln!(
                "sc: it did not end within {} seconds (--seconds)",
                limit.as_secs()
            );
            return Ok(ExitCode::from(2));
        }
        if h.is("ended") {
            let (text, well) = h.end_text();
            if !json {
                if n == 0 {
                    h.trouble().iter().for_each(|t| println!("{t}"));
                }
                println!("{text}");
            }
            return Ok(ExitCode::from(u8::from(!well)));
        }
        n += 1;
        if json {
            let Values {
                scopes: values,
                shown,
            } = h.values(None, show)?;
            let values: Vec<Value> = values
                .iter()
                .map(|(n, v, more)| json!({ "scope": n, "variables": v, "more": more }))
                .collect();
            let shown: Vec<Value> = shown
                .into_iter()
                .map(|(e, r)| {
                    let mut v = r.unwrap_or_else(|e| json!({ "error": e }));
                    v.as_object_mut().map(|o| o.remove("id"));
                    v["expression"] = e.into();
                    v
                })
                .collect();
            println!(
                "{}",
                json!({ "event": "values", "values": values, "shown": shown })
            );
        } else {
            if n == 1 {
                h.trouble().iter().for_each(|t| println!("{t}"));
            }
            println!("--- stop {n} ---\n{}", h.stop_text(&work, None, show)?);
        }
        if n == stops {
            if !json {
                println!("the program is ended after {n} stops (--stops)");
            }
            return Ok(ExitCode::SUCCESS);
        }
        h.state = json!({});
        h.ask("go", json!({}))?;
    }
}

#[cfg(test)]
mod tests {
    use super::place;

    #[test]
    fn a_place_to_stop_may_have_a_condition() {
        let of = |s: &str| place(s).ok();
        assert_eq!(of("a.rs:3"), Some(("a.rs".into(), 3, None)));
        assert_eq!(
            of("a.rs:3 if x == ':' "),
            Some(("a.rs".into(), 3, Some("x == ':'".into())))
        );
        for no in ["a.rs", "a.rs:0", "a.rs:x", ""] {
            assert_eq!(of(no), None);
        }
    }
}
