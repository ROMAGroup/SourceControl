//! One program that is debugged, and what is asked of its debugger.

use super::adapters::{self, Adapter, Built, Kind, Look, Plan, Program, Start};
use super::prints::{self, Prints};
use super::{DebugError, Result, usage};
use crate::access::clean_line;
use crate::env::{self, Local, Project};
use crate::hide::{Hide, Stream};
use crate::jobs::{self, Spec, State as JobState};
use crate::language::servers;
use crate::language::talk::{place_in, plain_path, text_outside, words};
use crate::speaker::{How, Speaker};
use crate::{access, boxed, files, repo};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::io;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant};

/// Marks the programs of a debugger, and the one it debugs.
pub const MARK: &str = "SC_DEBUG";
/// Messages of a debugger that wait to be read here; it waits then.
const UNREAD: usize = 2;
/// Longest message of one: CodeLLDB sends every element of a long list.
const MESSAGE_MAX: usize = 64 << 20;
const ASK_LIMIT: Duration = Duration::from_secs(30);
/// For the parts of a stop, before it is told without the rest.
const STOP_LIMIT: Duration = Duration::from_secs(10);
/// After the program ended, for its debugger to say so.
const ENDS: Duration = Duration::from_secs(2);
/// How long a stop that nobody asked for may last before it is told.
const PASSES: Duration = Duration::from_secs(1);
const LINES_MAX: usize = 1000;
const FRAMES_MAX: u64 = 50;
const THREADS_MAX: usize = 200;
const VALUES_MAX: u64 = 200;
const VALUE_MAX: usize = 4000;
const NAME_MAX: usize = 300;
const WHY_MAX: usize = 4000;
/// Output that is told at once, and longest that it waits for more.
const PIECE: usize = 32 << 10;
const GATHER: Duration = Duration::from_millis(50);
/// Why one does not go on whose program could speak for it (T479).
const MIXED: &str =
    "this debugger does not keep what the program prints apart from its own messages";
/// Pieces of what a program printed, at a time, and how long the last of it
/// may take.
const PIECES: usize = 64;
const REST: Duration = Duration::from_secs(1);
/// How long GDB has to be quiet after it said that the program is over: what
/// the program printed comes another way and may be later.
const QUIET: Duration = Duration::from_millis(300);
/// Of a build's log, read at a time.
const LOG_PIECE: usize = 64 << 10;

/// What reaches [`Debug`].
pub enum Heard {
    /// A request.
    Asked(Value),
    /// Whoever asks is gone.
    Gone,
    /// From the debugger of that session: `None` at its end.
    Said(u64, io::Result<Option<Value>>),
}

/// A line to stop at.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Break {
    line: u64,
    /// Only when this holds, in the program's language.
    when: Option<String>,
    /// What the debugger calls it.
    id: Option<i64>,
    /// Whether it knows a place for it, where that is, and what it says.
    ok: bool,
    at: Option<u64>,
    why: Option<String>,
}

impl Break {
    fn forget(&mut self) {
        (self.id, self.ok, self.at, self.why) = (None, false, None, None);
    }
}

enum Ask {
    Hello,
    Launch,
    Lines(String),
    Configured,
    /// Functions and errors to stop at.
    Told,
    /// Nothing depends on the answer.
    Nothing,
    /// The threads, to stop one of them.
    Pause(Value),
    /// Going on, and what it was called.
    Move(Value),
    /// For the stop of that number.
    Threads(u64),
    Frames(u64),
    About(u64),
    /// More frames of a thread.
    Stack(Value, u64),
    Scopes(Value),
    /// The variables from that number on; whether it was asked for only
    /// those.
    Variables(Value, u64, bool),
    Evaluate(Value),
}

/// What is being told about a stop, until all of it is here.
struct Stop {
    reason: String,
    text: String,
    thread: i64,
    threads: Vec<Value>,
    frames: Vec<Value>,
    more: bool,
    waits: u8,
    until: Instant,
    /// Told.
    told: bool,
}

struct Session {
    speaker: Speaker,
    pending: HashMap<i64, (Ask, Instant)>,
    next: i64,
    launch: Option<Value>,
    launch_last: bool,
    /// It said something of the program that it started.
    begun: bool,
    functions: Vec<&'static str>,
    /// What the debugger can do.
    can: Value,
    /// It may be told where to stop, and has not been told that this is all.
    open: bool,
    asking: bool,
    /// It was told, and it started the program.
    configured: bool,
    launched: bool,
    running: bool,
    /// Someone wants it to stop where it is.
    pausing: bool,
    stop: Option<Stop>,
    /// GDB said that the program is over: when, and when it last sent some of
    /// what the program printed.
    over: Option<(Instant, Instant)>,
    /// A stop that nobody asked for: Dart makes some at the beginning and
    /// the end of a thread, and goes on by itself.
    passing: Option<(Instant, Value)>,
    /// The numbers of the lines it knows, and whether GDB said its word on
    /// each or will not: it says another on those from before the program.
    words: BTreeMap<i64, bool>,
    /// How many lines GDB refused after it made a number for them, which its
    /// answer does not say; and the files it was told of.
    refused: usize,
    /// The numbers that came with a word before the answer.
    early: Vec<i64>,
    told_of: BTreeSet<String>,
    /// Files whose lines it is to hear of again when it stands still.
    again: BTreeSet<String>,
    entry: bool,
    /// It looks for the program's own beginning.
    seeks: bool,
    /// Where `main` begins, for a debugger that has no stop there: a file and
    /// lines. Until the program stood at one.
    begins: Option<(String, RangeInclusive<u64>)>,
    threads: Vec<i64>,
    /// Frames and values of this stop that may be asked about; how many
    /// elements a value has.
    frames: BTreeSet<i64>,
    refs: HashMap<i64, u64>,
    code: Option<i64>,
    ended: Option<Instant>,
    hide: Arc<Hide>,
    out: [Stream<Arc<Hide>>; 2],
    /// Output by kind that was not told yet, and since when.
    said: Vec<(&'static str, String)>,
    since: Instant,
    /// Which files it can see: all without a sandbox.
    sees: Box<dyn Fn(&Path) -> bool>,
    /// What the program prints, when that comes on lines of its own.
    prints: Option<Prints>,
}

struct Building {
    job: String,
    plan: Plan,
    folder: PathBuf,
    entry: bool,
    read: u64,
    /// The end of the log that is no whole line yet.
    rest: String,
}

/// The debugger of one project: one program at a time.
pub struct Debug<'a> {
    spec: Spec,
    real: PathBuf,
    lines: BTreeMap<String, Vec<Break>>,
    building: Option<Building>,
    session: Option<Session>,
    /// Counts sessions, and stops.
    starts: u64,
    stops: u64,
    /// Files outside the project that a debugger led to.
    led: BTreeSet<PathBuf>,
    tx: SyncSender<Heard>,
    rx: Receiver<Heard>,
    out: Box<dyn FnMut(Value) + 'a>,
}

fn text_of(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

fn list(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn same(a: &OsString, b: &OsString) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// The number of the line to stop at that `text` is GDB's word on. GDB says it
/// where the program's output comes.
fn word_of_gdb(text: &str) -> Option<i64> {
    let (n, at) = text.strip_prefix("Breakpoint ")?.split_once(' ')?;
    let one = at.starts_with("at 0x") && at.trim_end().lines().count() == 1;
    n.parse().ok().filter(|_| one)
}

/// Whether `text` is only what GDB says of lines before there is a program:
/// that comes where the program's output comes, and may be late.
fn words_before(text: &str) -> bool {
    let word = |l: &str| {
        let pending = |l: &str| {
            let (n, rest) = l.split_once(" (")?;
            Some(n.parse::<u32>().is_ok() && rest.ends_with(") pending."))
        };
        l == "No symbol table is loaded.  Use the \"file\" command."
            || l.strip_prefix("Breakpoint ").and_then(pending) == Some(true)
    };
    !text.is_empty() && text.lines().all(word)
}

/// Why a debugger may have ended without a word.
fn cause(code: Option<i32>) -> &'static str {
    match code {
        // STATUS_DLL_NOT_FOUND
        Some(c) if c as u32 == 0xC000_0135 => {
            ". A library (DLL) that it needs is not on this computer. LLVM's lldb-dap usually needs the Python that its LLVM was made with"
        }
        _ => ". Start it yourself in a terminal to see whether it works",
    }
}

/// What a refusal says: its text, with the parts filled in that it names.
fn refusal(m: &Value) -> String {
    let e = &m["body"]["error"];
    let mut s = match text_of(&e["format"]) {
        "" => text_of(&m["message"]).to_string(),
        f => f.to_string(),
    };
    for (k, v) in e["variables"].as_object().into_iter().flatten().take(20) {
        s = s.replace(&format!("{{{k}}}"), text_of(v));
    }
    if s.is_empty() {
        s = "it says no, and not why".into();
    }
    s
}

impl<'a> Debug<'a> {
    /// For what `spec` says: the project, who asks, and in which limits. Its
    /// command is not used. `out` gets every answer and event.
    pub fn new(spec: Spec, out: impl FnMut(Value) + 'a) -> Result<Debug<'a>> {
        let (tx, rx) = sync_channel(UNREAD);
        Ok(Debug {
            real: repo::for_git(&spec.work.canonicalize()?),
            spec,
            lines: BTreeMap::new(),
            building: None,
            session: None,
            starts: 0,
            stops: 0,
            led: BTreeSet::new(),
            tx,
            rx,
            out: Box::new(out),
        })
    }

    /// Where requests go in.
    pub fn door(&self) -> SyncSender<Heard> {
        self.tx.clone()
    }

    /// Works until whoever asks is gone.
    pub fn serve(&mut self) {
        while self.step(Duration::from_millis(100)) {}
        self.end();
    }

    /// Takes in what comes within `wait`. False: whoever asks is gone.
    fn step(&mut self, wait: Duration) -> bool {
        let busy = self.building.is_some()
            || self.session.as_ref().is_some_and(|s| {
                !s.said.is_empty() || s.over.is_some() || s.prints.is_some() && s.running
            });
        let wait = if busy { wait.min(GATHER) } else { wait };
        match self.rx.recv_timeout(wait) {
            Ok(Heard::Asked(v)) => self.asked(&v),
            Ok(Heard::Gone) | Err(RecvTimeoutError::Disconnected) => return false,
            Ok(Heard::Said(n, v)) if n == self.starts && self.session.is_some() => match v {
                Ok(Some(m)) => self.said(&m),
                Ok(None) => self.over(None),
                Err(e) => self.over(Some(format!("the debugger sent {e}"))),
            },
            Ok(Heard::Said(..)) | Err(RecvTimeoutError::Timeout) => {}
        }
        self.tick();
        true
    }

    /// Ends the program and its debugger, or the build before them.
    pub fn end(&mut self) {
        if let Some(b) = self.building.take() {
            let _ = jobs::stop(&b.job);
            self.state("ended", json!({ "stopped": true }));
        }
        if self.session.is_some() {
            self.close(json!({ "stopped": true }));
        }
    }

    fn answer(&mut self, id: &Value, mut v: Value) {
        v["id"] = id.clone();
        (self.out)(v);
    }

    fn refuse(&mut self, id: &Value, why: &str) {
        let why = match &self.session {
            Some(s) => s.hide.text(why),
            None => why.into(),
        };
        self.answer(id, json!({ "error": words(&why, WHY_MAX) }));
    }

    fn state(&mut self, state: &str, mut v: Value) {
        v["event"] = "state".into();
        v["state"] = state.into();
        (self.out)(v);
    }

    // ---- requests ----

    /// Takes one request: `{"id", "do", ...}`.
    pub fn asked(&mut self, v: &Value) {
        let id = v["id"].clone();
        if let Err(e) = self.ask(&id, v) {
            self.refuse(&id, &e.to_string());
        }
    }

    fn ask(&mut self, id: &Value, v: &Value) -> Result<()> {
        let what = text_of(&v["do"]);
        match what {
            "list" => {
                let a = self.list()?;
                self.answer(id, a);
            }
            "breakpoints" => {
                let path = files::clean(text_of(&v["path"]))
                    .map_err(|e| DebugError::Usage(e.to_string()))?;
                self.breakpoints(&path, &v["lines"])?;
                self.answer(id, json!({}));
                self.tell_lines(&path);
            }
            "start" => {
                if self.session.is_some() || self.building.is_some() {
                    return usage("a program is debugged already: stop it first");
                }
                self.start(v)?;
                self.answer(id, json!({}));
            }
            "stop" => {
                self.answer(id, json!({}));
                self.end();
            }
            "read" => {
                let p = PathBuf::from(text_of(&v["path"]));
                if !self.led.contains(&p) {
                    return usage("no debugger led to that file");
                }
                let (path, text) = text_outside(&p)?;
                self.answer(id, json!({ "path": path, "text": text }));
            }
            "pause" => {
                let s = self.on()?;
                if !s.running {
                    return usage("it is not running");
                }
                s.pausing = true;
                self.send("threads", json!({}), Ask::Pause(id.clone()));
            }
            "go" | "over" | "into" | "out" => {
                let s = self.stopped(v)?;
                let of = v["thread"].as_i64().filter(|t| s.threads.contains(t));
                let thread = of.or(s.stop.as_ref().map(|p| p.thread)).unwrap_or(1);
                let command = match what {
                    "go" => "continue",
                    "over" => "next",
                    "into" => "stepIn",
                    _ => "stepOut",
                };
                self.runs();
                self.send(
                    command,
                    json!({ "threadId": thread }),
                    Ask::Move(id.clone()),
                );
            }
            "stack" => {
                let s = self.stopped(v)?;
                let thread = v["thread"].as_i64().unwrap_or_default();
                if !s.threads.contains(&thread) {
                    return usage("there is no such thread now");
                }
                let from = v["from"].as_u64().unwrap_or(0);
                let a = json!({
                    "threadId": thread,
                    "startFrame": from,
                    "levels": FRAMES_MAX,
                });
                self.send("stackTrace", a, Ask::Stack(id.clone(), from));
            }
            "scopes" => {
                let frame = self.frame(v)?;
                self.send(
                    "scopes",
                    json!({ "frameId": frame }),
                    Ask::Scopes(id.clone()),
                );
            }
            "variables" => {
                let s = self.stopped(v)?;
                let of = v["ref"].as_i64().unwrap_or_default();
                let Some(elements) = s.refs.get(&of).copied() else {
                    return usage("there is no such value now");
                };
                let from = v["from"].as_u64().unwrap_or(0);
                let mut a = json!({ "variablesReference": of });
                // Only then: a debugger that cannot do it says nothing of
                // elements.
                let part = elements > VALUES_MAX;
                if part {
                    a["filter"] = "indexed".into();
                    a["start"] = from.into();
                    a["count"] = VALUES_MAX.min(elements.saturating_sub(from)).into();
                }
                self.send("variables", a, Ask::Variables(id.clone(), from, part));
            }
            "evaluate" => {
                let frame = self.frame(v)?;
                let text = text_of(&v["text"]);
                if text.trim().is_empty() || text.len() > VALUE_MAX {
                    return usage("say what to work out");
                }
                // Not `repl`: there LLDB and GDB take commands of their own.
                let a = json!({ "expression": text, "frameId": frame, "context": "watch" });
                self.send("evaluate", a, Ask::Evaluate(id.clone()));
            }
            _ => return usage("there is no such request"),
        }
        Ok(())
    }

    fn on(&mut self) -> Result<&mut Session> {
        match &mut self.session {
            Some(s) => Ok(s),
            None => usage("no program is debugged"),
        }
    }

    /// The session, when the program stands still, and where the request
    /// thinks it does.
    fn stopped(&mut self, v: &Value) -> Result<&mut Session> {
        let now = self.stops;
        let s = self.on()?;
        if s.running || s.stop.as_ref().is_none_or(|p| !p.told) {
            return usage("the program is running: it has to stop first");
        }
        if v["stop"].as_u64().is_some_and(|n| n != now) {
            return usage("the program went on since then");
        }
        Ok(s)
    }

    fn frame(&mut self, v: &Value) -> Result<i64> {
        let s = self.stopped(v)?;
        let first = || text_id(&s.stop.as_ref()?.frames.first()?["id"]);
        let f = text_id(&v["frame"]).or_else(first).unwrap_or(-1);
        if !s.frames.contains(&f) {
            return usage("there is no such place in the stack now");
        }
        Ok(f)
    }

    // ---- before it starts ----

    fn look(&self) -> Vec<PathBuf> {
        servers::dirs_apart(&self.spec.root, &self.spec.work)
    }

    /// Which debuggers are here, and what could be debugged. Starts nothing.
    fn list(&self) -> Result<Value> {
        let dirs = self.look();
        let look = Look {
            work: &self.spec.work,
            dirs: &dirs,
        };
        let p = Project::load(&self.spec.work)?;
        let mut commands: Vec<String> = p.tasks.get("debug").cloned().into_iter().collect();
        commands.extend(adapters::guess(&self.spec.work));
        Ok(json!({
            "adapters": adapters::ALL.iter().map(|a| json!({
                "name": a.name,
                "about": a.about,
                "path": look.find(a),
                "get": a.get,
            })).collect::<Vec<_>>(),
            "commands": commands,
            "build": p.tasks.get("build"),
        }))
    }

    fn breakpoints(&mut self, path: &str, lines: &Value) -> Result<()> {
        let Some(lines) = lines.as_array().filter(|l| l.len() <= LINES_MAX) else {
            return usage(format!("`lines` is a list of at most {LINES_MAX} lines"));
        };
        let mut v: Vec<Break> = vec![];
        for l in lines {
            let line = l["line"].as_u64().filter(|n| (1..10_000_000).contains(n));
            let Some(line) = line else {
                return usage("a line is a number from 1");
            };
            let when = text_of(&l["if"]).trim();
            if when.len() > VALUE_MAX || when.contains(['\n', '\r', '\0']) {
                return usage("a condition is one line");
            }
            if v.iter().any(|b| b.line == line) {
                continue;
            }
            v.push(Break {
                line,
                when: (!when.is_empty()).then(|| when.into()),
                id: None,
                ok: false,
                at: None,
                why: None,
            });
        }
        if v.is_empty() {
            self.lines.remove(path);
        } else {
            self.lines.insert(path.into(), v);
        }
        Ok(())
    }

    /// Has the debugger know the lines of `path`.
    fn tell_lines(&mut self, path: &str) {
        if !self.session.as_ref().is_some_and(|s| s.open) {
            return;
        }
        let at = path.split('/').fold(self.real.clone(), |p, x| p.join(x));
        let lines = self.lines.get(path).map(Vec::as_slice).unwrap_or_default();
        let mut to: Vec<Value> = lines
            .iter()
            .map(|b| match &b.when {
                Some(w) => json!({ "line": b.line, "condition": w }),
                None => json!({ "line": b.line }),
            })
            .collect();
        // Last, so that the answers for the others keep their places.
        let begins = self.session.as_ref().and_then(|s| s.begins.as_ref());
        if let Some((_, all)) = begins.filter(|(p, _)| p == path) {
            to.extend(all.clone().map(|line| json!({ "line": line })));
        }
        let name = path.rsplit('/').next();
        let at = at.display().to_string();
        if let Some(s) = &mut self.session {
            s.told_of.insert(at.clone());
        }
        let a = json!({
            "source": { "path": at, "name": name },
            "breakpoints": &to,
            "lines": to.iter().map(|b| b["line"].clone()).collect::<Vec<_>>(),
        });
        self.send("setBreakpoints", a, Ask::Lines(path.into()));
    }

    /// Where `main` begins in a Dart program of this project.
    fn begins(&self, program: &Path) -> Option<(String, RangeInclusive<u64>)> {
        let at = program.canonicalize().ok()?;
        let path = place_in(&self.real, &repo::for_git(&at))?.ok()?;
        // Larger than any program that a person wrote.
        let small = std::fs::metadata(&at).ok()?.len() <= 4 << 20;
        let text = std::fs::read_to_string(&at).ok().filter(|_| small)?;
        Some((path, adapters::main_of_dart(&text)?))
    }

    /// Says how it stands with the lines of `path`.
    fn show_lines(&mut self, path: &str) {
        let hide = self.session.as_ref().map(|s| s.hide.clone());
        let v: Vec<Value> = self
            .lines
            .get(path)
            .into_iter()
            .flatten()
            .map(|b| {
                // The condition too: whoever wrote it may have put one in it.
                let told = |s: &String, max| match &hide {
                    Some(h) => words(&h.text(s), max),
                    None => words(s, max),
                };
                let when = b.when.as_ref().map(|w| told(w, VALUE_MAX));
                let why = b.why.as_ref().map(|w| told(w, NAME_MAX));
                json!({ "line": b.line, "if": when, "ok": b.ok, "at": b.at, "why": why })
            })
            .collect();
        (self.out)(json!({ "event": "breakpoints", "path": path, "lines": v }));
    }

    fn start(&mut self, v: &Value) -> Result<()> {
        let words = adapters::split(text_of(&v["command"]))?;
        let folder = match text_of(&v["folder"]) {
            "" => self.real.clone(),
            f => {
                let f = files::clean(f).map_err(|e| DebugError::Usage(e.to_string()))?;
                f.split('/').fold(self.real.clone(), |p, x| p.join(x))
            }
        };
        if !folder.is_dir() {
            return usage("there is no such folder here");
        }
        let plan = adapters::plan(&folder, &words)?;
        let entry = v["entry"] == true;
        // Before a build that would be for nothing.
        self.debugger(plan.kind)?;
        let build = match &plan.build {
            Some(b) => Some(b.clone()),
            // What the project builds is as old as its last build.
            None if plan.kind == Kind::Native && v["build"] != false => {
                let p = Project::load(&self.spec.work)?;
                p.tasks.get("build").cloned()
            }
            None => None,
        };
        let Some(command) = build else {
            return self.launch(&plan, &folder, None, entry);
        };
        let from = folder.strip_prefix(&self.real).unwrap_or(Path::new(""));
        let j = jobs::start(&Spec {
            name: "build".into(),
            folder: match &plan.build {
                Some(_) => from.to_string_lossy().into_owned(),
                None => String::new(),
            },
            command: command.clone(),
            typed: false,
            cargo: plan.build.is_some(),
            ..self.spec.clone()
        })?;
        self.state("building", json!({ "command": command, "job": j.id }));
        self.building = Some(Building {
            job: j.id,
            plan,
            folder,
            entry,
            read: 0,
            rest: String::new(),
        });
        Ok(())
    }

    /// Reads on in the build's log, and starts the program after it.
    fn build(&mut self) {
        let Some(mut b) = self.building.take() else {
            return;
        };
        let done = jobs::read(&b.job).map(|j| (j.state != JobState::Running).then_some(j));
        let mut said = String::new();
        while let Ok(p) = jobs::log(&b.job, Some(b.read), LOG_PIECE) {
            if p.next == b.read {
                break;
            }
            b.read = p.next;
            b.rest += &p.text;
            if let Some(i) = b.rest.rfind('\n') {
                said.extend(b.rest.drain(..=i));
            }
        }
        if !said.is_empty() {
            (self.out)(json!({ "event": "output", "kind": "build", "text": said }));
        }
        let r = match done {
            Ok(None) => {
                self.building = Some(b);
                return;
            }
            Ok(Some(j)) if j.state == JobState::Passed => match &b.plan.build {
                Some(_) => jobs::made_path(&b.job)
                    .and_then(|p| Ok(String::from_utf8_lossy(&std::fs::read(p)?).into_owned()))
                    .map_err(DebugError::from)
                    .and_then(|made| adapters::built(&made).map(Some)),
                None => Ok(None),
            }
            .and_then(|made| self.launch(&b.plan, &b.folder, made, b.entry)),
            Ok(Some(j)) => usage(match j.why {
                Some(w) => format!("the build did not start: {w}"),
                None => "the build failed".to_string(),
            }),
            Err(e) => Err(e.into()),
        };
        if let Err(e) = r {
            self.state("ended", json!({ "why": words(&e.to_string(), WHY_MAX) }));
        }
    }

    /// The debugger for programs of that kind, and where it is.
    fn debugger(&self, kind: Kind) -> Result<(&'static Adapter, PathBuf)> {
        let dirs = self.look();
        let look = Look {
            work: &self.spec.work,
            dirs: &dirs,
        };
        let l = Local::load(&self.spec.root)?;
        let wanted = l.setting("debugger");
        let all: Vec<&Adapter> = adapters::ALL
            .iter()
            .filter(|a| {
                a.kind == kind && (kind != Kind::Native || wanted == "auto" || a.name == wanted)
            })
            .collect();
        match all.iter().find_map(|a| Some((*a, look.find(a)?))) {
            Some(f) => Ok(f),
            None => usage(format!(
                "no debugger for {} is installed here. One is {}: {}",
                all.first().map_or("that", |a| a.about),
                all.first().map_or("", |a| a.name),
                all.first().map_or("", |a| a.get),
            )),
        }
    }

    /// The program that was typed, whole.
    fn program(&self, plan: &Plan, folder: &Path, dirs: &[PathBuf]) -> Result<PathBuf> {
        let p = folder.join(&plan.program);
        let there = |p: &Path| match plan.kind {
            Kind::Go => p.exists(),
            _ => p.is_file(),
        };
        if plan.how == "module" || there(&p) {
            return Ok(p);
        }
        if plan.kind == Kind::Native {
            let exe = folder.join(format!("{}.exe", plan.program));
            if cfg!(windows) && exe.is_file() {
                return Ok(exe);
            }
            let bare = !plan.program.contains(['/', '\\']);
            if let Some(p) = bare
                .then(|| servers::find(&self.spec.work, dirs, &plan.program))
                .flatten()
            {
                return Ok(p);
            }
        }
        usage(format!("there is no {:?} here", clean_line(&plan.program)))
    }

    fn launch(
        &mut self,
        plan: &Plan,
        folder: &Path,
        made: Option<Built>,
        entry: bool,
    ) -> Result<()> {
        let dirs = self.look();
        let look = Look {
            work: &self.spec.work,
            dirs: &dirs,
        };
        let (adapter, found) = self.debugger(plan.kind)?;
        let limits = self.spec.limits.as_deref();
        let (base, v) = jobs::variables(
            &self.spec.root,
            &self.spec.work,
            self.spec.run.as_deref(),
            self.spec.base.as_deref(),
            limits.is_some(),
        )?;
        // The debugger gets the person's own; what the project says is for
        // the program.
        let mut own = vec![];
        for (k, x) in &v.all {
            if !base.iter().any(|(n, y)| same(n, k) && x == y)
                && let (Some(k), Some(x)) = (k.to_str(), x.to_str())
            {
                own.push((k.to_string(), x.to_string()));
            }
        }
        let mut folder = folder.to_path_buf();
        let path = match made {
            Some(b) => {
                // As Cargo does it for `cargo run` and `cargo test`.
                own.push(("CARGO_MANIFEST_DIR".into(), b.package.display().to_string()));
                if b.test {
                    folder = b.package;
                }
                b.program
            }
            None => self.program(plan, &folder, &dirs)?,
        };
        let mut vars: Vec<(OsString, OsString)> = base
            .into_iter()
            .filter(|(k, _)| v.all.iter().any(|(n, _)| same(n, k)))
            .filter(|(k, _)| k != "DEBUGINFOD_URLS")
            .collect();
        // Nothing is fetched for a program that is looked into.
        vars.push(("DEBUGINFOD_URLS".into(), "".into()));

        let dir = env::dir_of(&self.spec.root)?.join("debug");
        let (empty, scratch) = (dir.join("empty"), dir.join("built"));
        for d in [&dir, &empty, &scratch] {
            env::private_dir(d)?;
        }
        let prints = match plan.kind {
            Kind::Native if adapter.name != "gdb" => prints::open()?,
            _ => None,
        };
        let begins = (entry && plan.kind == Kind::Dart)
            .then(|| self.begins(&path))
            .flatten();
        let program = Program {
            plan,
            path: &path,
            folder: &folder,
            vars: &own,
            entry,
            scratch: match limits {
                Some(_) => Path::new("/var/tmp"),
                None => &scratch,
            },
            prints: prints.as_ref().map(|p| &p.paths),
        };
        let Start {
            mut argv,
            show,
            socket,
            launch,
            launch_last,
            functions,
        } = adapters::start(adapter, &found, &look, &program)?;
        if socket {
            let at = match limits {
                Some(_) => "/tmp".into(),
                // Short: a socket's path has hardly a hundred letters.
                None => access::home()?.join("debug"),
            };
            let mut all: Vec<OsString> = vec![std::env::current_exe()?.into()];
            all.extend(["debug", "relay"].map(OsString::from));
            all.push(at.into());
            all.push("--".into());
            all.append(&mut argv);
            argv = all;
        }
        let limits = limits
            .map(|p| boxed::limits(p).map(|l| l.showing(&found, &show)))
            .transpose()?;
        let hide = Arc::new(Hide::new(
            v.secrets.iter().map(|(k, x)| (k.as_str(), x.as_str())),
        ));
        self.starts += 1;
        let (tx, n) = (self.tx.clone(), self.starts);
        let how = How {
            argv,
            vars,
            // A Python takes modules from where it starts.
            folder: if limits.is_some() {
                &self.spec.work
            } else {
                &empty
            },
            work: &self.spec.work,
            limits: limits.as_ref(),
            whose: boxed::For {
                by: self.spec.by.clone(),
                run: self.spec.run.clone(),
                dir: &dir,
            },
            mark: MARK,
            guard: ["debug", "guard"],
            longest: MESSAGE_MAX,
        };
        let speaker = Speaker::start(how, move |m| tx.send(Heard::Said(n, m)).is_ok())?;
        self.led.clear();
        for b in self.lines.values_mut().flatten() {
            b.forget();
        }
        self.state("starting", json!({ "debugger": adapter.name }));
        let mut s = Session::new(speaker, hide);
        s.launch = Some(launch);
        s.launch_last = launch_last;
        s.functions = functions;
        s.prints = prints;
        s.entry = entry;
        s.seeks = entry && matches!(plan.kind, Kind::Native | Kind::Go) || begins.is_some();
        s.begins = begins;
        if let Some(l) = limits {
            s.sees = Box::new(l.sees());
        }
        self.session = Some(s);
        let hello = json!({
            "clientID": "sc",
            "clientName": "SourceControl",
            "adapterID": adapter.name,
            "locale": "en",
            "linesStartAt1": true,
            "columnsStartAt1": true,
            "pathFormat": "path",
            "supportsVariableType": true,
            "supportsVariablePaging": true,
            "supportsRunInTerminalRequest": false,
            "supportsStartDebuggingRequest": false,
        });
        self.send("initialize", hello, Ask::Hello);
        Ok(())
    }

    // ---- to and from the debugger ----

    fn send(&mut self, command: &str, arguments: Value, ask: Ask) {
        let Some(s) = &mut self.session else { return };
        let seq = s.next;
        s.next += 1;
        let m =
            json!({ "seq": seq, "type": "request", "command": command, "arguments": arguments });
        // Going on has no limit, and neither has a start: a debugger may
        // build first.
        let limit = match ask {
            Ask::Launch | Ask::Configured => Duration::from_secs(24 * 3600),
            _ => ASK_LIMIT,
        };
        s.pending.insert(seq, (ask, Instant::now() + limit));
        // One that reads nothing is found by the time limit.
        let _ = s.speaker.to.try_send(m);
    }

    fn said(&mut self, m: &Value) {
        match text_of(&m["type"]) {
            "event" => self.event(text_of(&m["event"]), &m["body"]),
            "response" => {
                let Some(s) = &mut self.session else { return };
                let seq = m["request_seq"].as_i64().unwrap_or_default();
                if let Some((ask, _)) = s.pending.remove(&seq) {
                    let r = if m["success"] == true {
                        Ok(&m["body"])
                    } else {
                        Err(refusal(m))
                    };
                    self.answered(ask, r);
                    self.told();
                }
            }
            // It asks for a terminal, or for a second session.
            "request" => {
                let Some(s) = &mut self.session else { return };
                let seq = s.next;
                s.next += 1;
                let _ = s.speaker.to.try_send(json!({
                    "seq": seq, "type": "response", "request_seq": m["seq"],
                    "command": m["command"], "success": false, "message": "notSupported",
                }));
            }
            _ => {}
        }
    }

    fn answered(&mut self, ask: Ask, r: std::result::Result<&Value, String>) {
        let now = self.stops;
        match (ask, r) {
            (Ask::Hello, Ok(b)) => {
                let Some(s) = &mut self.session else { return };
                s.can = b.clone();
                if !s.launch_last {
                    self.launch_now();
                }
            }
            (Ask::Hello | Ask::Launch, Err(e)) => {
                self.over(Some(format!("the debugger did not start the program: {e}")));
            }
            (Ask::Launch, Ok(_)) => {
                let prints = self.session.as_ref().and_then(|s| s.prints.as_ref());
                if prints.is_some_and(|p| !p.taken()) {
                    return self.over(Some(MIXED.into()));
                }
                self.going(false, true);
            }
            // GDB refuses it for a program that did not stop, and goes on.
            (Ask::Configured, _) => self.going(true, false),
            (Ask::Lines(path), Ok(b)) => {
                let all: Vec<&Value> = list(&b["breakpoints"]).collect();
                if let Some(s) = &mut self.session {
                    // (Its word on one may have come before.)
                    let known = |n: &i64| all.iter().any(|v| v["id"] == *n);
                    let came = std::mem::take(&mut s.early);
                    let came = came.iter().filter(|n| !known(n)).count();
                    let none = all.iter().filter(|v| v["id"].is_null()).count();
                    s.refused += none.saturating_sub(came);
                }
                for (i, l) in self.lines.get_mut(&path).into_iter().flatten().enumerate() {
                    l.forget();
                    if let Some(v) = all.get(i) {
                        learn(l, v);
                    }
                    if let (Some(id), Some(s)) = (l.id, &mut self.session) {
                        s.words.entry(id).or_insert(!s.begun);
                    }
                }
                self.show_lines(&path);
            }
            (Ask::Lines(path), Err(e)) => {
                // GDB takes none while the program runs.
                let again = e == "notStopped";
                let e = if again {
                    "when it stops next".into()
                } else {
                    e
                };
                for l in self.lines.get_mut(&path).into_iter().flatten() {
                    l.forget();
                    l.why = Some(e.clone());
                }
                if let Some(s) = self.session.as_mut().filter(|_| again) {
                    s.again.insert(path.clone());
                }
                self.show_lines(&path);
            }
            (Ask::Nothing | Ask::Told, _) => {}
            (Ask::Pause(id), r) => {
                let first = r.ok().and_then(|b| list(&b["threads"]).next());
                let thread = first.and_then(|t| t["id"].as_i64()).unwrap_or(1);
                self.send("pause", json!({ "threadId": thread }), Ask::Nothing);
                self.answer(&id, json!({}));
            }
            (Ask::Move(id), Ok(_)) => self.answer(&id, json!({})),
            (Ask::Move(id), Err(e)) => {
                self.refuse(&id, &e);
                // It stands where it stood.
                let Some(s) = &mut self.session else { return };
                if let Some(p) = s.stop.as_mut().filter(|_| s.running) {
                    p.told = false;
                    s.running = false;
                    self.tell_stop();
                }
            }
            (Ask::Threads(n), r) => {
                let Some(s) = self.session.as_mut().filter(|_| n == now) else {
                    return;
                };
                let hide = s.hide.clone();
                if let Some(p) = &mut s.stop {
                    p.waits &= !1;
                    for t in list(r.as_ref().map_or(&Value::Null, |b| &b["threads"])) {
                        if let Some(id) = t["id"].as_i64()
                            && p.threads.len() < THREADS_MAX
                        {
                            let name = words(&hide.text(text_of(&t["name"])), NAME_MAX);
                            p.threads.push(json!({ "id": id, "name": name }));
                            s.threads.push(id);
                        }
                    }
                }
                self.tell_stop();
            }
            (Ask::Frames(n), r) => {
                if n != now {
                    return;
                }
                let (frames, more) = match r {
                    Ok(b) => self.frames(b, 0),
                    Err(_) => (vec![], false),
                };
                if let Some(p) = self.session.as_mut().and_then(|s| s.stop.as_mut()) {
                    p.waits &= !2;
                    p.frames = frames;
                    p.more = more;
                }
                self.tell_stop();
            }
            (Ask::About(n), r) => {
                if n != now {
                    return;
                }
                if let Some(p) = self.session.as_mut().and_then(|s| s.stop.as_mut()) {
                    p.waits &= !4;
                    if let Ok(b) = r {
                        let what = text_of(&b["description"]);
                        let kind = text_of(&b["exceptionId"]);
                        if !what.is_empty() {
                            p.text = if kind.is_empty() || what.contains(kind) {
                                what.into()
                            } else {
                                format!("{kind}: {what}")
                            };
                        }
                    }
                }
                self.tell_stop();
            }
            (Ask::Stack(id, from), Ok(b)) => {
                let (frames, more) = self.frames(b, from);
                self.answer(&id, json!({ "frames": frames, "more": more }));
            }
            (Ask::Scopes(id), Ok(b)) => {
                let Some(s) = &mut self.session else { return };
                let mut v = vec![];
                for x in list(&b["scopes"]).take(50) {
                    let of = x["variablesReference"].as_i64().unwrap_or_default();
                    s.refs
                        .insert(of, x["indexedVariables"].as_u64().unwrap_or(0));
                    v.push(json!({
                        "name": words(text_of(&x["name"]), NAME_MAX),
                        "ref": of,
                        // The registers, or every global there is.
                        "slow": x["expensive"] == true
                            || x["presentationHint"] == "registers"
                            || text_of(&x["name"]).ends_with("egisters"),
                    }));
                }
                self.answer(&id, json!({ "scopes": v }));
            }
            (Ask::Variables(id, from, part), Ok(b)) => {
                let Some(s) = &mut self.session else { return };
                let all = b["variables"].as_array().map_or(0, Vec::len) as u64;
                let skip = if part { 0 } else { from };
                let v: Vec<Value> = list(&b["variables"])
                    .filter(|x| !nothing(x))
                    .skip(skip as usize)
                    .take(VALUES_MAX as usize)
                    .map(|x| value(s, x, "value"))
                    .collect();
                let more = if part {
                    v.len() as u64 == VALUES_MAX
                } else {
                    all > skip + v.len() as u64
                };
                self.answer(&id, json!({ "variables": v, "more": more }));
            }
            (Ask::Evaluate(id), Ok(b)) => {
                let Some(s) = &mut self.session else { return };
                let mut v = value(s, b, "result");
                v.as_object_mut().map(|o| o.remove("name"));
                self.answer(&id, v);
            }
            (
                Ask::Stack(id, _) | Ask::Scopes(id) | Ask::Variables(id, ..) | Ask::Evaluate(id),
                Err(e),
            ) => {
                self.refuse(&id, &e);
            }
        }
    }

    fn event(&mut self, name: &str, b: &Value) {
        let Some(s) = &mut self.session else { return };
        s.begun |= ["process", "thread", "stopped"].contains(&name);
        match name {
            // CodeLLDB knows panics only once it knows the language.
            "capabilities" => {
                if let (Some(all), Some(more)) =
                    (s.can.as_object_mut(), b["capabilities"].as_object())
                {
                    all.extend(more.clone());
                }
            }
            "initialized" if !s.open => {
                s.open = true;
                s.asking = true;
                let functions = std::mem::take(&mut s.functions);
                let filters: Vec<Value> = list(&s.can["exceptionBreakpointFilters"])
                    .map(|f| &f["filter"])
                    .filter(|f| adapters::STOPS_AT.contains(&text_of(f)))
                    .cloned()
                    .collect();
                let can = s.can["supportsFunctionBreakpoints"] == true;
                let begins = s.begins.iter().map(|(p, _)| p);
                let paths: BTreeSet<String> = self.lines.keys().chain(begins).cloned().collect();
                for p in paths {
                    self.tell_lines(&p);
                }
                if can && !functions.is_empty() {
                    let v: Vec<Value> = functions.iter().map(|f| json!({ "name": f })).collect();
                    let a = json!({ "breakpoints": v });
                    self.send("setFunctionBreakpoints", a, Ask::Told);
                }
                let a = json!({ "filters": filters });
                self.send("setExceptionBreakpoints", a, Ask::Told);
            }
            "stopped"
                if s.passing.is_none()
                    && match text_of(&b["reason"]) {
                        "entry" => !s.entry,
                        r => r == "exit",
                    } =>
            {
                s.passing = Some((Instant::now(), b.clone()));
            }
            "stopped" => {
                self.printed(None);
                let Some(s) = &mut self.session else { return };
                s.passing = None;
                self.stops += 1;
                let n = self.stops;
                s.running = false;
                s.frames.clear();
                s.refs.clear();
                s.threads.clear();
                let mut reason = text_of(&b["reason"]).to_string();
                let pausing = std::mem::take(&mut s.pausing);
                // LLDB calls it the signal that it does it with.
                let by = text_of(&b["description"]);
                if pausing
                    && ["SIGSTOP", "SIGINT", "0x80000003"]
                        .iter()
                        .any(|s| by.contains(s))
                {
                    reason = "pause".into();
                }
                let text = match text_of(&b["text"]) {
                    "" => text_of(&b["description"]),
                    t => t,
                };
                let thread = b["threadId"].as_i64();
                let asks = reason == "exception" && s.can["supportsExceptionInfoRequest"] == true;
                s.stop = Some(Stop {
                    reason,
                    text: text.into(),
                    thread: thread.unwrap_or(1),
                    threads: vec![],
                    frames: vec![],
                    more: false,
                    waits: if asks { 7 } else { 3 },
                    until: Instant::now() + STOP_LIMIT,
                    told: false,
                });
                let thread = thread.unwrap_or(1);
                for p in std::mem::take(&mut s.again) {
                    self.tell_lines(&p);
                }
                self.send("threads", json!({}), Ask::Threads(n));
                let a = json!({ "threadId": thread, "startFrame": 0, "levels": FRAMES_MAX });
                self.send("stackTrace", a, Ask::Frames(n));
                if asks {
                    self.send(
                        "exceptionInfo",
                        json!({ "threadId": thread }),
                        Ask::About(n),
                    );
                }
            }
            // Dart goes on by itself after some stops. Of our own steps it
            // is no news.
            "continued" if s.passing.is_some() => s.passing = None,
            "continued" if !s.running => {
                self.stops += 1;
                self.runs();
            }
            "exited" => {
                s.code = b["exitCode"].as_i64();
                s.ended.get_or_insert_with(Instant::now);
            }
            "terminated" if s.launch_last => {
                let now = Instant::now();
                s.over.get_or_insert((now, now));
            }
            "terminated" => self.over(None),
            "output" => {
                if let Some((_, last)) = &mut s.over {
                    *last = Instant::now();
                }
                let kind = match text_of(&b["category"]) {
                    "telemetry" => return,
                    // Before that there is no program that could have said it.
                    "stdout" if s.has_begun() && !s.own_word(text_of(&b["output"])) => 0,
                    "stderr" if s.has_begun() => 1,
                    _ => {
                        let t = s.hide.text(text_of(&b["output"]));
                        s.gather("debugger", &t);
                        return self.flush(false);
                    }
                };
                s.prints(kind, text_of(&b["output"]).as_bytes());
                self.flush(false);
            }
            "breakpoint" => {
                let v = &b["breakpoint"];
                let id = v["id"].as_i64();
                let mut path = None;
                for (p, all) in &mut self.lines {
                    if let Some(l) = all.iter_mut().find(|l| l.id.is_some() && l.id == id) {
                        learn(l, v);
                        path = Some(p.clone());
                    }
                }
                if let Some(p) = path {
                    self.show_lines(&p);
                }
            }
            _ => {}
        }
    }

    /// Has the program started, unless that was said.
    fn launch_now(&mut self) {
        let Some(s) = &mut self.session else { return };
        if let Some(a) = s.launch.take() {
            self.send("launch", a, Ask::Launch);
        }
    }

    /// Lets the program start once every place to stop at was answered for.
    fn told(&mut self) {
        let Some(s) = &mut self.session else { return };
        let waits = |a: &Ask| matches!(a, Ask::Lines(_) | Ask::Told);
        if !s.asking || s.pending.values().any(|(a, _)| waits(a)) {
            return;
        }
        s.asking = false;
        self.launch_now();
        let Some(s) = &mut self.session else { return };
        if s.can["supportsConfigurationDoneRequest"] == true {
            self.send("configurationDone", json!({}), Ask::Configured);
        } else {
            self.going(true, false);
        }
    }

    /// The program runs once its debugger was told everything and started
    /// it, unless it stopped before that was said.
    fn going(&mut self, configured: bool, launched: bool) {
        let Some(s) = &mut self.session else { return };
        s.configured |= configured;
        s.launched |= launched;
        if s.configured && s.launched && s.stop.is_none() && !s.running {
            self.runs();
        }
    }

    fn runs(&mut self) {
        let Some(s) = &mut self.session else { return };
        if std::mem::replace(&mut s.running, true) {
            return;
        }
        s.frames.clear();
        s.refs.clear();
        self.state("running", json!({}));
    }

    /// Says where it stopped, when all of that is here.
    fn tell_stop(&mut self) {
        let n = self.stops;
        let Some(s) = &mut self.session else { return };
        let Some(p) = s.stop.as_mut().filter(|p| !p.told && !s.running) else {
            return;
        };
        // One that goes on while its lines are being changed runs past them.
        let changes = |a: &Ask| matches!(a, Ask::Lines(_));
        let waits = p.waits != 0 || s.pending.values().any(|(a, _)| changes(a));
        if waits && Instant::now() < p.until {
            return;
        }
        let first = p.frames.first();
        // On the way to the program's own `main`: the system has one too.
        let seeks = std::mem::take(&mut s.seeks) && p.reason.contains("breakpoint");
        if seeks && first.is_some_and(|f| f["path"].is_null()) {
            s.seeks = true;
            let a = json!({ "threadId": p.thread });
            s.running = true;
            return self.send("continue", a, Ask::Nothing);
        }
        if seeks {
            p.reason = "entry".into();
        }
        // Where it began is no line to stop at from now on.
        if let Some((path, _)) = s.begins.take() {
            return self.tell_lines(&path);
        }
        p.told = true;
        let top = p.frames.first().map_or("", |f| text_of(&f["name"]));
        let panics = top.contains("rust_panic") && p.reason != "step" && p.reason != "pause";
        let reason = match p.reason.as_str() {
            _ if panics => "panic",
            r if r.contains("breakpoint") => "breakpoint",
            "exception" | "signal" => "exception",
            r @ ("step" | "pause" | "entry") => r,
            _ => "stopped",
        };
        let text = words(&s.hide.text(&p.text), WHY_MAX);
        // A panic is at home in Rust's own code, and nobody looks for it
        // there.
        let ours = |f: &Value| f["path"].is_string() && f["outside"] == false;
        let first = p.frames.iter().position(ours).unwrap_or(0);
        let v = json!({
            "stop": n,
            "frame": if matches!(reason, "panic" | "exception" | "pause" | "entry") { first } else { 0 },
            "reason": reason,
            // "breakpoint 1.1" says nothing that the reason does not.
            "text": if matches!(reason, "exception" | "stopped") { text } else { String::new() },
            "thread": p.thread,
            "threads": p.threads,
            "frames": p.frames,
            "more": p.more,
        });
        self.flush(true);
        self.state("stopped", v);
    }

    /// Frames as they are told, and whether there are more.
    fn frames(&mut self, b: &Value, from: u64) -> (Vec<Value>, bool) {
        let mut v = vec![];
        let Some(s) = &mut self.session else {
            return (v, false);
        };
        for f in list(&b["stackFrames"]).take(FRAMES_MAX as usize) {
            let Some(id) = f["id"].as_i64() else { continue };
            s.frames.insert(id);
            let named = text_of(&f["source"]["path"]);
            let place = plain_path(named).and_then(|p| place_in(&self.real, &p));
            let (path, outside) = match place {
                Some(Ok(rel)) => (Some(rel), false),
                Some(Err(p)) if (s.sees)(&p) => {
                    if self.led.len() < 10_000 {
                        self.led.insert(p.clone());
                    }
                    (Some(p.display().to_string()), true)
                }
                _ => (None, false),
            };
            let file = match text_of(&f["source"]["name"]) {
                "" => named.rsplit(['/', '\\']).next().unwrap_or_default(),
                n => n,
            };
            v.push(json!({
                "id": id,
                "name": words(&s.hide.text(text_of(&f["name"])), NAME_MAX),
                "path": path,
                "outside": outside,
                "file": words(file, NAME_MAX),
                "line": f["line"].as_u64().filter(|n| *n > 0),
                "column": f["column"].as_u64().filter(|n| *n > 0),
            }));
        }
        let total = b["totalFrames"].as_u64();
        let had = from + v.len() as u64;
        let more = v.len() as u64 == FRAMES_MAX && total.is_none_or(|t| t > had);
        (v, more)
    }

    fn tick(&mut self) {
        self.build();
        self.printed(None);
        self.flush(false);
        self.tell_stop();
        let Some(s) = &mut self.session else { return };
        if s.ended.is_some_and(|t| t.elapsed() > ENDS) {
            return self.over(None);
        }
        if s.over
            .is_some_and(|(t, last)| last.elapsed() > QUIET || t.elapsed() > REST)
        {
            return self.over(None);
        }
        if let Some((t, b)) = s.passing.take() {
            if t.elapsed() > PASSES {
                s.entry = true;
                let mut b = b;
                b["reason"] = "stop".into();
                return self.event("stopped", &b);
            }
            s.passing = Some((t, b));
        }
        let now = Instant::now();
        let late: Vec<i64> = s
            .pending
            .iter()
            .filter(|(_, (_, t))| now > *t)
            .map(|(k, _)| *k)
            .collect();
        for k in late {
            let Some(s) = &mut self.session else { return };
            if let Some((ask, _)) = s.pending.remove(&k) {
                // A long step is one that runs.
                if let Ask::Move(id) = ask {
                    self.answer(&id, json!({}));
                } else {
                    self.answered(ask, Err("the debugger does not answer".into()));
                    self.told();
                }
            }
        }
    }

    /// Takes in what the program printed on lines of its own: what is there,
    /// or all until `wait`.
    fn printed(&mut self, wait: Option<Instant>) {
        // Not for ever: one that never stops printing is asked to stop, too.
        for _ in 0..PIECES {
            let Some(s) = &mut self.session else { return };
            let Some((kind, raw)) = s.prints.as_mut().and_then(|p| p.next(wait)) else {
                return;
            };
            s.prints(kind, &raw);
            self.flush(false);
        }
    }

    /// Tells the output that waits, when there is enough or `now`.
    fn flush(&mut self, now: bool) {
        let Some(s) = &mut self.session else { return };
        let size: usize = s.said.iter().map(|(_, t)| t.len()).sum();
        if size == 0 || !(now || size > PIECE || s.since.elapsed() > GATHER) {
            return;
        }
        for (kind, text) in std::mem::take(&mut s.said) {
            (self.out)(json!({ "event": "output", "kind": kind, "text": text }));
        }
    }

    /// The program ended, or its debugger did: `why`, when that is no way to
    /// end.
    fn over(&mut self, why: Option<String>) {
        let Some(s) = &mut self.session else { return };
        let well = s.code.is_some() || s.launched && why.is_none();
        let mut v = json!({ "code": s.code });
        if !well {
            let ended = why.is_none().then(|| s.speaker.ended()).flatten();
            let last = s.speaker.last_words();
            let last = last.trim();
            let why = match (why, last) {
                (Some(w), "") => w,
                (Some(w), l) => format!("{w}\n{l}"),
                (None, "") => match ended {
                    Some(s) => format!(
                        "the debugger ended and said nothing ({s}){}",
                        cause(s.code())
                    ),
                    None => "the debugger ended".into(),
                },
                (None, l) => l.into(),
            };
            let why = if why.contains("No module named 'debugpy'") {
                "this Python has no debugger. `python -m pip install debugpy` gives it one; the Python extension of VS Code brings one too".into()
            } else {
                why
            };
            v["why"] = words(&s.hide.text(&why), WHY_MAX).into();
        }
        self.close(v);
    }

    fn close(&mut self, v: Value) {
        // One that ended has printed all it will.
        let ended = self.session.as_ref().is_some_and(|s| s.code.is_some());
        self.printed(ended.then(|| Instant::now() + REST));
        if let Some(s) = &mut self.session {
            for i in 0..2 {
                let raw = s.out[i].end();
                s.gather(["stdout", "stderr"][i], &String::from_utf8_lossy(&raw));
            }
        }
        self.flush(true);
        let Some(mut s) = self.session.take() else {
            return;
        };
        // Whoever waits for an answer gets none any more.
        for (ask, _) in std::mem::take(&mut s.pending).into_values() {
            if let Ask::Pause(id)
            | Ask::Move(id)
            | Ask::Stack(id, _)
            | Ask::Scopes(id)
            | Ask::Variables(id, ..)
            | Ask::Evaluate(id) = ask
            {
                self.refuse(&id, "the program ended");
            }
        }
        let bye = json!({
            "seq": s.next, "type": "request", "command": "disconnect",
            "arguments": { "restart": false, "terminateDebuggee": true },
        });
        s.speaker.end(vec![bye]);
        self.state("ended", v);
    }
}

impl Session {
    /// Whether there is a program that could have printed something. GDB is
    /// told to start it last, and says a word on each line before that; it
    /// may come after its answers.
    fn has_begun(&self) -> bool {
        self.launch.is_none()
            && (!self.launch_last || self.begun || self.launched || self.configured)
    }

    /// Whether `text` is not the program's but GDB's word on a line that it
    /// was told. That comes once for each, before or after the answer that
    /// has its number, and even after the program went on.
    fn own_word(&mut self, text: &str) -> bool {
        if self.launch_last {
            let file = text.trim_end().strip_prefix("No source file named ");
            let file = file.and_then(|f| f.strip_suffix('.'));
            if words_before(text) || file.is_some_and(|f| self.told_of.contains(f)) {
                return true;
            }
        }
        let Some(n) = word_of_gdb(text) else {
            return false;
        };
        let asked = |a: &Ask| matches!(a, Ask::Lines(_));
        let asked = self.pending.values().any(|(a, _)| asked(a));
        match self.words.get_mut(&n) {
            Some(said) => !std::mem::replace(said, true),
            None if asked => {
                self.early.push(n);
                self.words.insert(n, true).is_none()
            }
            None if self.refused > 0 => {
                self.refused -= 1;
                self.words.insert(n, true).is_none()
            }
            None => false,
        }
    }

    fn new(speaker: Speaker, hide: Arc<Hide>) -> Session {
        Session {
            speaker,
            pending: HashMap::new(),
            next: 1,
            launch: None,
            launch_last: false,
            begun: false,
            functions: vec![],
            can: Value::Null,
            open: false,
            asking: false,
            configured: false,
            launched: false,
            running: false,
            pausing: false,
            stop: None,
            over: None,
            passing: None,
            words: BTreeMap::new(),
            refused: 0,
            early: vec![],
            told_of: BTreeSet::new(),
            again: BTreeSet::new(),
            entry: false,
            seeks: false,
            begins: None,
            threads: vec![],
            frames: BTreeSet::new(),
            refs: HashMap::new(),
            code: None,
            ended: None,
            out: [Stream::new(hide.clone()), Stream::new(hide.clone())],
            hide,
            said: vec![],
            since: Instant::now(),
            sees: Box::new(|_| true),
            prints: None,
        }
    }

    /// What the program printed, on its output or with its errors.
    fn prints(&mut self, kind: usize, raw: &[u8]) {
        let raw = self.out[kind].feed(raw);
        self.gather(["stdout", "stderr"][kind], &String::from_utf8_lossy(&raw));
    }

    /// Keeps output that is to be told.
    fn gather(&mut self, kind: &'static str, text: &str) {
        let text = jobs::plain(text);
        if text.is_empty() {
            return;
        }
        if self.said.is_empty() {
            self.since = Instant::now();
        }
        match self.said.last_mut() {
            Some((k, t)) if *k == kind => t.push_str(&text),
            _ => self.said.push((kind, text)),
        }
    }
}

/// Folders of Python's own that are there for every value.
fn nothing(x: &Value) -> bool {
    x["value"] == ""
        && matches!(
            text_of(&x["name"]),
            "special variables" | "function variables"
        )
}

fn text_id(v: &Value) -> Option<i64> {
    v.as_i64()
}

/// What a debugger says of a line to stop at.
fn learn(l: &mut Break, v: &Value) {
    l.id = v["id"].as_i64().or(l.id);
    l.ok = v["verified"] == true;
    l.at = v["line"].as_u64().filter(|n| *n > 0).or(l.at);
    l.why = (!l.ok)
        .then(|| text_of(&v["message"]))
        .filter(|m| !m.is_empty())
        .map(String::from);
}

/// A value as it is told.
fn value(s: &mut Session, x: &Value, key: &str) -> Value {
    let of = x["variablesReference"].as_i64().unwrap_or_default();
    let elements = x["indexedVariables"].as_u64().unwrap_or(0);
    if of != 0 && s.refs.len() < 200_000 {
        s.refs.insert(of, elements);
    }
    let text = |v: &Value, max| words(&s.hide.text(text_of(v)), max);
    json!({
        "name": text(&x["name"], NAME_MAX),
        "value": text(&x[key], VALUE_MAX),
        "type": text(&x["type"], NAME_MAX),
        "ref": of,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn why_a_debugger_is_silent() {
        // As Windows' own number comes in Rust.
        assert!(cause(Some(-1_073_741_515)).contains("DLL"));
        for c in [Some(3), None] {
            assert!(!cause(c).contains("DLL"));
        }
    }

    #[test]
    fn what_gdb_says_of_a_line() {
        let word = "Breakpoint 5 at 0x12: file a.c, line 3.\n";
        assert_eq!(word_of_gdb(word), Some(5));
        for other in ["", "Breakpoint 5\n", "Breakpoint x at 0x12: a\n"] {
            assert_eq!(word_of_gdb(other), None, "{other}");
        }
        assert_eq!(word_of_gdb(&format!("{word}mine\n")), None);
        let late = "Breakpoint 2 (-function rust_panic) pending.\nNo symbol table is loaded.  Use the \"file\" command.\n";
        assert!(words_before(late));
        for other in ["", "Breakpoint 2 pending.\n", "Breakpoint x (a) pending.\n"] {
            assert!(!words_before(other), "{other}");
        }
        assert!(!words_before(&format!("{late}mine\n")));
    }
    use proptest::prelude::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn any_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            (0i64..4).prop_map(Value::from),
            "(a\\.c|main|entry|exit|step|exception|/etc/passwd|\\PC{0,12})".prop_map(Value::from),
        ];
        let key = "(id|name|line|path|source|reason|text|threadId|threads|stackFrames|\
                    scopes|variables|variablesReference|indexedVariables|value|result|\
                    breakpoints|breakpoint|verified|output|category|capabilities|exitCode|\
                    totalFrames|exceptionId|description|error|format|adapterData)";
        leaf.prop_recursive(4, 40, 6, move |v| {
            prop_oneof![
                proptest::collection::vec(v.clone(), 0..6).prop_map(Value::from),
                proptest::collection::hash_map(key, v, 0..6)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    fn any_message() -> impl Strategy<Value = Value> {
        let event = "(initialized|stopped|stopped|continued|output|breakpoint|capabilities|\
                      thread|exited|x)";
        prop_oneof![
            30 => (event, any_value())
                .prop_map(|(e, b)| json!({ "type": "event", "event": e, "body": b })),
            1 => Just(json!({ "type": "event", "event": "terminated" })),
            // To whatever was asked last, whether it fits or not.
            40 => (0i64..6, prop::bool::weighted(0.8), any_value(), "(notStopped|\\PC{0,5})")
                .prop_map(|(n, ok, b, m)| json!({ "type": "response", "back": n,
                    "success": ok, "body": b, "message": m })),
            2 => any_value().prop_map(|v| json!({ "type": "request", "seq": v, "command": v })),
            1 => any_value(),
        ]
    }

    fn any_request() -> impl Strategy<Value = Value> {
        let what = "(go|over|pause|stack|scopes|variables|evaluate|breakpoints|read|x)";
        (what, any_value(), 0i64..4, "(a\\.c|\\.\\./x|/etc/passwd)").prop_map(|(what, v, n, p)| {
            json!({ "id": 1, "do": what, "frame": n, "ref": n, "thread": n, "from": v,
                "path": p, "text": "n", "lines": [{ "line": n, "if": v }] })
        })
    }

    thread_local! {
        /// Cases go on where the one before stood: starting a program for
        /// each would take most of the time.
        static ONE: RefCell<Option<(tempfile::TempDir, Debug<'static>)>> =
            const { RefCell::new(None) };
        static TOLD: Rc<RefCell<Vec<Value>>> = Rc::default();
    }

    proptest! {
        /// Whatever a debugger says, and whenever: nothing breaks, each
        /// question gets one answer at most, and no file is opened that is
        /// none of its business.
        #[test]
        fn t476_any_message_at_any_time(
            all in proptest::collection::vec(
                prop_oneof![4 => any_message().prop_map(Ok), 1 => any_request().prop_map(Err)],
                0..24,
            ),
        ) {
            ONE.with_borrow_mut(|one| {
                let told = TOLD.with(Rc::clone);
                let (_, d) = one.get_or_insert_with(|| {
                    let dir = tempfile::tempdir().unwrap();
                    let spec = Spec {
                        root: dir.path().into(),
                        work: dir.path().into(),
                        ..Spec::default()
                    };
                    let to = told.clone();
                    let d = Debug::new(spec, move |v| to.borrow_mut().push(v)).unwrap();
                    (dir, d)
                });
                if d.session.is_none() {
                    let hide = Hide::new([("KEY", "/etc/passwd")].into_iter());
                    let mut s = Session::new(Speaker::silent().unwrap(), Arc::new(hide));
                    s.functions = vec!["rust_panic"];
                    d.starts += 1;
                    d.session = Some(s);
                    d.send("initialize", json!({}), Ask::Hello);
                }
                for m in all {
                    let asks = m.is_err();
                    match m {
                        Ok(mut m) => {
                            if let (Some(n), Some(s)) = (m["back"].as_i64(), &d.session) {
                                m["request_seq"] = (s.next - 1 - n).into();
                            }
                            d.said(&m);
                        }
                        Err(q) => d.asked(&q),
                    }
                    d.tick();
                    let new = std::mem::take(&mut *told.borrow_mut());
                    for v in &new {
                        prop_assert!(!v["text"].as_str().is_some_and(|t| t.contains("root:")));
                        // The secret of this project.
                        prop_assert!(asks || !v.to_string().contains("/etc/passwd"), "{}", v);
                    }
                    if let Some(s) = &d.session {
                        prop_assert!(s.pending.len() < 5000);
                    }
                }
                Ok(())
            })?;
        }
    }
}
