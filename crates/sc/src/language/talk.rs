//! The servers of one project, and what is asked of them.

use super::servers::{self, Start};
use super::{At, LanguageError, Result, Way, usage, wire};
use crate::access::{clean_line, secret_in};
use crate::boxed::{self, Boxed};
use crate::env::{self, Local};
use crate::hide::Hide;
use crate::running::{Guard, Running};
use crate::{agent, files, jobs, repo, started};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// Marks the programs of a server.
pub const MARK: &str = "SC_LANGUAGE";
/// Largest file that gets help.
const TEXT_MAX: usize = 1 << 20;
/// Messages of a server that wait to be read here; it waits then.
const UNREAD: usize = 8;
/// Messages that wait for a server to read them.
const UNSENT: usize = 256;
const START_LIMIT: Duration = Duration::from_secs(60);
const ASK_LIMIT: Duration = Duration::from_secs(20);
/// Ended after this long without a question or a change.
const IDLE: Duration = Duration::from_secs(600);
/// Failed starts in a row before it is left alone.
const TRIES: u32 = 3;
/// A server that says nothing about a file for this long has nothing to say.
const QUIET: Duration = Duration::from_secs(8);
/// A file rests this long before its errors are asked for.
const REST: Duration = Duration::from_millis(250);
/// How often what the person allows is looked up while something runs.
const LOOK: Duration = Duration::from_secs(2);
const ERRORS_MAX: usize = 500;
const FILES_MAX: usize = 2000;
const PLACES_MAX: usize = 100;
const ITEMS_MAX: usize = 200;
/// Of a completion list, looked at.
const ITEMS_READ: usize = 20_000;
const HOVER_MAX: usize = 20_000;
const SAID_MAX: usize = 4000;

/// What reaches [`Help`].
pub enum Heard {
    /// A request.
    Asked(Value),
    /// Whoever asks is gone.
    Gone,
    /// From a server, which start of it, and what: `None` at its end.
    Said(String, u64, io::Result<Option<Value>>),
}

struct Doc {
    text: String,
    /// When it last changed.
    at: Instant,
    version: i64,
    server: String,
    language: String,
    /// What whoever writes calls this state of the text.
    tag: Value,
}

enum Ask {
    Start,
    Hover,
    Definition,
    /// The file, the line and column asked at, and where the word begins.
    Complete(String, u64, u64, u64),
    Resolve(Box<Value>),
    /// The errors in a file, of this version of it.
    Errors(String, i64),
}

struct Pending {
    /// Whom to answer.
    id: Value,
    ask: Ask,
    until: Instant,
}

struct Session {
    start: u64,
    to: SyncSender<Value>,
    /// Dropped before the box: it ends the programs.
    running: Running,
    held: Option<Boxed>,
    /// Which files it can see: all without a sandbox.
    sees: Box<dyn Fn(&Path) -> bool>,
    stderr: Arc<Mutex<Vec<u8>>>,
    settings: Value,
    pending: HashMap<i64, Pending>,
    next: i64,
    ready: bool,
    /// Waits until it is ready.
    queue: Vec<Value>,
    /// What it works on: token, words.
    progress: BTreeMap<String, String>,
    /// rust-analyzer says when it has read everything.
    quiescent: Option<bool>,
    heard: Instant,
    used: Instant,
    since: Instant,
    resolves: bool,
    /// Letters after which it knows what could come.
    triggers: Vec<String>,
    /// The last list of completions, as it came.
    list: Vec<Value>,
    /// Files it said something of.
    told: BTreeSet<String>,
    /// Files it said something of since they changed.
    fresh: BTreeSet<String>,
    /// It tells errors when asked, and then when to ask next.
    asks: bool,
    ask_at: Option<Instant>,
    /// The errors it sent by itself and those it was asked for, by file.
    sent: BTreeMap<String, Vec<Value>>,
    given: BTreeMap<String, Vec<Value>>,
    /// What it is told at the start.
    options: Value,
    /// The state that was said last.
    shown: Value,
}

/// The servers of one project.
pub struct Help<'a> {
    at: At,
    real: PathBuf,
    docs: BTreeMap<String, Doc>,
    sessions: BTreeMap<String, Session>,
    /// Failed starts, and why the last one did.
    failed: BTreeMap<String, (u32, String)>,
    /// Those that ended for want of questions.
    asleep: BTreeSet<String>,
    starts: u64,
    /// Files outside the project that a server led to.
    led: BTreeSet<PathBuf>,
    /// The errors as they stand now, by file.
    errors: BTreeMap<String, Value>,
    /// Files whose text changed since their errors were said last: whoever
    /// writes may have moved them otherwise.
    unsaid: BTreeSet<String>,
    tx: SyncSender<Heard>,
    rx: Receiver<Heard>,
    out: Box<dyn FnMut(Value) + 'a>,
    looked: Instant,
    /// Who waits until all is said about a file, and until when.
    waits: Vec<(Value, String, Instant)>,
    /// The files on the disk as they were when a server last heard of them.
    disk: Option<BTreeMap<String, (u64, Option<SystemTime>)>>,
}

fn text_of(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

/// Text of a server's, line by line without what cannot be seen, and not
/// longer than `max` letters.
fn words(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut n = 0;
    for l in s.lines() {
        if !out.is_empty() {
            out.push('\n');
        }
        for c in clean_line(&l.replace('\t', "    ")).chars() {
            n += 1;
            if n > max {
                out.push('…');
                return out;
            }
            out.push(c);
        }
        // An empty line counts as well.
        n += 1;
    }
    out.trim_end().into()
}

impl<'a> Help<'a> {
    /// For the project `at`; `out` gets every answer and event.
    pub fn new(at: At, out: impl FnMut(Value) + 'a) -> Result<Help<'a>> {
        let (tx, rx) = sync_channel(UNREAD);
        Ok(Help {
            real: repo::for_git(&at.work.canonicalize()?),
            at,
            docs: BTreeMap::new(),
            sessions: BTreeMap::new(),
            failed: BTreeMap::new(),
            asleep: BTreeSet::new(),
            starts: 0,
            led: BTreeSet::new(),
            errors: BTreeMap::new(),
            unsaid: BTreeSet::new(),
            tx,
            rx,
            out: Box::new(out),
            looked: Instant::now(),
            waits: vec![],
            disk: None,
        })
    }

    /// Where requests go in.
    pub fn door(&self) -> SyncSender<Heard> {
        self.tx.clone()
    }

    /// Works until whoever asks is gone.
    pub fn serve(&mut self) {
        while self.step(Duration::from_millis(200)) {}
        self.end();
    }

    /// Works until `done`, or `limit` is over. True when it was done.
    pub fn until(&mut self, limit: Duration, done: impl Fn(&Self) -> bool) -> bool {
        let until = Instant::now() + limit;
        while !done(self) {
            if Instant::now() > until || !self.step(Duration::from_millis(50)) {
                return false;
            }
        }
        true
    }

    /// Takes in what comes within `wait`. False: whoever asks is gone.
    fn step(&mut self, wait: Duration) -> bool {
        match self.rx.recv_timeout(wait) {
            Ok(Heard::Asked(v)) => self.asked(&v),
            Ok(Heard::Gone) | Err(RecvTimeoutError::Disconnected) => return false,
            Ok(Heard::Said(name, start, v)) => {
                if self.sessions.get(&name).is_some_and(|s| s.start == start) {
                    match v {
                        Ok(Some(m)) => self.said(&name, m),
                        Ok(None) => self.over(&name, None),
                        Err(e) => self.over(&name, Some(format!("it sent {e}"))),
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        self.tick();
        true
    }

    /// Ends every server.
    pub fn end(&mut self) {
        for (_, s) in std::mem::take(&mut self.sessions) {
            s.end();
        }
    }

    /// Whether the server for the file at `path` has said all it has to say
    /// about it for now.
    pub fn settled(&self, path: &str) -> bool {
        let Some(d) = self.docs.get(path) else {
            return true;
        };
        let Some(s) = self.sessions.get(&d.server) else {
            // It could not start, or gave up.
            return true;
        };
        let still = s.heard.elapsed() > Duration::from_millis(1000);
        s.ready
            && s.progress.is_empty()
            && s.quiescent != Some(false)
            && s.ask_at.is_none()
            && !s.pending.values().any(|p| matches!(p.ask, Ask::Errors(..)))
            && still
            && d.at.elapsed() > Duration::from_millis(1000)
            && (s.fresh.contains(path) || d.at.max(s.since).elapsed() > QUIET)
    }

    /// Why the server for the file at `path` does not work, if it does not.
    pub fn trouble(&self, path: &str) -> Option<String> {
        let d = self.docs.get(path)?;
        (!self.sessions.contains_key(&d.server))
            .then(|| self.failed.get(&d.server).map(|(_, w)| w.clone()))
            .flatten()
    }

    /// The errors known now, by file.
    pub fn errors(&self) -> &BTreeMap<String, Value> {
        &self.errors
    }

    fn answer(&mut self, id: &Value, mut v: Value) {
        v["id"] = id.clone();
        (self.out)(v);
    }

    fn refuse(&mut self, id: &Value, why: &str) {
        self.answer(id, json!({ "error": words(why, SAID_MAX) }));
    }

    // ---- requests ----

    /// Takes one request: `{"id", "do", ...}`.
    pub fn asked(&mut self, v: &Value) {
        let id = v["id"].clone();
        let r = self.ask(&id, v);
        if let Err(e) = r {
            self.refuse(&id, &e.to_string());
        }
    }

    fn ask(&mut self, id: &Value, v: &Value) -> Result<()> {
        let path =
            || files::clean(text_of(&v["path"])).map_err(|e| LanguageError::Usage(e.to_string()));
        match text_of(&v["do"]) {
            "list" => {
                let all = self.at.list()?;
                self.answer(id, json!({ "servers": all }));
            }
            "on" => {
                let seen = v["seen"].as_str();
                let Some(seen) = seen else {
                    return usage("`on` needs the path that was shown, as `seen`");
                };
                let outside = v["outside"] == true;
                let f = super::allow(&self.at, text_of(&v["name"]), Some(seen), outside)?;
                self.failed.remove(&f.server.name);
                self.answer(id, json!({ "on": f.server.name }));
                self.wake(&f.server.name)?;
            }
            // It gave up on one, and a person wants to see it tried again.
            "again" => {
                let name = text_of(&v["name"]).to_string();
                self.failed.remove(&name);
                self.asleep.remove(&name);
                self.answer(id, json!({}));
                self.wake(&name)?;
            }
            "off" => {
                let name = text_of(&v["name"]);
                super::forbid(&self.at, name)?;
                self.answer(id, json!({ "off": name }));
                self.look();
            }
            "open" | "change" => {
                let p = path()?;
                let Some(text) = v["text"].as_str() else {
                    return usage("this needs the file's text");
                };
                let answer = self.write(&p, text, &v["tag"])?;
                self.answer(id, answer);
            }
            "disk" => {
                self.answer(id, json!({}));
                self.look_at_disk()?;
            }
            "settle" => {
                let p = path()?;
                if !self.docs.contains_key(&p) {
                    return usage("that file is not open");
                }
                let limit = v["seconds"].as_u64().unwrap_or(60).clamp(1, 3600);
                let until = Instant::now() + Duration::from_secs(limit);
                self.waits.push((id.clone(), p, until));
            }
            "saved" => {
                let p = path()?;
                if let Some(d) = self.docs.get(&p) {
                    let (server, uri) = (d.server.clone(), self.uri(&p));
                    let to = json!({ "textDocument": { "uri": uri } });
                    self.tell(&server, "textDocument/didSave", to);
                }
                self.answer(id, json!({}));
            }
            "close" => {
                let p = path()?;
                self.shut(&p);
                self.answer(id, json!({}));
            }
            what @ ("hover" | "definition" | "complete") => {
                let p = path()?;
                let (line, column) = (v["line"].as_u64(), v["column"].as_u64());
                let (Some(line @ 1..), Some(column @ 1..)) = (line, column) else {
                    return usage("this needs a line and a column, counted from 1");
                };
                self.question(id, what, &p, line - 1, column - 1)?;
            }
            "pick" => self.pick(id, v)?,
            "read" => {
                let (path, text) = self.read_led(Path::new(text_of(&v["path"])))?;
                self.answer(id, json!({ "path": path, "text": text }));
            }
            what => return usage(format!("{:?} is nothing to do here", clean_line(what))),
        }
        Ok(())
    }

    /// The text of a file as it is being written.
    fn write(&mut self, path: &str, text: &str, tag: &Value) -> Result<Value> {
        let Some((s, language)) = servers::for_file(path)? else {
            return Ok(json!({ "server": null }));
        };
        if text.len() > TEXT_MAX {
            // What it has of it would be wrong from now on.
            self.shut(path);
            return Ok(json!({ "server": null, "why": "Files over 1 MB get no language help." }));
        }
        let name = s.name.clone();
        let uri = self.uri(path);
        if let Some(d) = self.docs.get_mut(path) {
            d.tag = tag.clone();
            if d.text != text {
                if let Some(s) = self.sessions.get_mut(&name) {
                    // A compiler looks again only when the file is saved:
                    // until then its errors go along with the text.
                    let to = Moved::between(&d.text, text);
                    for of in [&mut s.sent, &mut s.given] {
                        if let Some(v) = of.get_mut(path) {
                            v.retain_mut(|e| to.moves(e));
                        }
                    }
                    let now = s.errors_in(path);
                    let was = self.errors.insert(path.into(), now);
                    if was.is_some_and(|v| v != json!([])) {
                        self.unsaid.insert(path.into());
                    }
                }
                d.text = text.into();
                d.at = Instant::now();
                d.version += 1;
                if let Some(s) = self.sessions.get_mut(&name) {
                    s.fresh.remove(path);
                }
                // Without a range it is the whole text.
                let to = json!({
                    "textDocument": { "uri": uri, "version": d.version },
                    "contentChanges": [{ "text": text }],
                });
                self.tell(&name, "textDocument/didChange", to);
            }
        } else {
            self.docs.insert(
                path.into(),
                Doc {
                    text: text.into(),
                    at: Instant::now(),
                    version: 1,
                    server: name.clone(),
                    language,
                    tag: tag.clone(),
                },
            );
            if self.sessions.contains_key(&name) {
                let to = self.opened(path);
                self.tell(&name, "textDocument/didOpen", to);
            }
            // Those from before it was open, with the text they are about.
            if let Some(v) = self.errors.get(path).filter(|v| **v != json!([])) {
                (self.out)(json!({ "event": "errors", "path": path, "errors": v, "tag": tag }));
            }
        }
        self.ask_errors(&name, REST);
        // It starts when it may; the state says why it does not.
        self.wake(&name)?;
        Ok(json!({ "server": name }))
    }

    /// `path` is not open any more.
    fn shut(&mut self, path: &str) {
        let Some(d) = self.docs.remove(path) else {
            return;
        };
        let to = json!({ "textDocument": { "uri": self.uri(path) } });
        self.tell(&d.server, "textDocument/didClose", to);
        // Nobody asks for them again.
        let given = self
            .sessions
            .get_mut(&d.server)
            .and_then(|s| s.given.remove(path));
        if given.is_some() {
            self.show_errors(&d.server, path);
        }
    }

    /// Errors of the open files are to be asked for in a moment.
    fn ask_errors(&mut self, name: &str, wait: Duration) {
        if let Some(s) = self.sessions.get_mut(name)
            && s.asks
        {
            s.ask_at = Some(Instant::now() + wait);
        }
    }

    fn opened(&self, path: &str) -> Value {
        let d = &self.docs[path];
        json!({ "textDocument": {
            "uri": self.uri(path),
            "languageId": d.language,
            "version": d.version,
            "text": d.text,
        }})
    }

    fn question(
        &mut self,
        id: &Value,
        what: &str,
        path: &str,
        line: u64,
        column: u64,
    ) -> Result<()> {
        let Some(d) = self.docs.get(path) else {
            return usage("that file is not open");
        };
        let name = d.server.clone();
        let text = d.text.split('\n').nth(line as usize).unwrap_or_default();
        let from = word_start(text, column);
        self.asleep.remove(&name);
        self.wake(&name)?;
        if !self.sessions.contains_key(&name) {
            return usage(match self.failed.get(&name) {
                Some((_, why)) => why.clone(),
                None => format!("{name} is not running here"),
            });
        }
        let mut to = json!({
            "textDocument": { "uri": self.uri(path) },
            "position": { "line": line, "character": column },
        });
        let (method, ask) = match what {
            "hover" => ("textDocument/hover", Ask::Hover),
            "definition" => ("textDocument/definition", Ask::Definition),
            _ => {
                to["context"] = json!({ "triggerKind": 1 });
                let ask = Ask::Complete(path.into(), line, column, from);
                ("textDocument/completion", ask)
            }
        };
        self.request(&name, id, ask, method, to);
        Ok(())
    }

    /// Takes the completion that was chosen: what to change for it.
    fn pick(&mut self, id: &Value, v: &Value) -> Result<()> {
        let name = text_of(&v["server"]).to_string();
        let item = v["item"].as_u64().and_then(|n| {
            let s = self.sessions.get(&name)?;
            Some((s.list.get(n as usize)?.clone(), s.resolves))
        });
        let Some((item, resolves)) = item else {
            return usage("that list is not there any more");
        };
        if resolves && item["additionalTextEdits"].is_null() {
            let ask = Ask::Resolve(Box::new(item.clone()));
            self.request(&name, id, ask, "completionItem/resolve", item);
        } else {
            self.answer(id, json!({ "also": edits(&item["additionalTextEdits"]) }));
        }
        Ok(())
    }

    /// A file outside the project that a server led to, for a person.
    fn read_led(&self, p: &Path) -> Result<(String, String)> {
        if self.at.agent() {
            return usage("only files of this project are read here for an agent");
        }
        if !self.led.contains(p) {
            return usage("no definition led to that file");
        }
        let mut raw = vec![];
        let m = std::fs::metadata(p)?;
        if !m.is_file() || m.len() > files::TEXT_MAX {
            return usage("that is not a text file, or a very large one");
        }
        std::fs::File::open(p)?
            .take(files::TEXT_MAX + 1)
            .read_to_end(&mut raw)?;
        match String::from_utf8(raw) {
            Ok(t) if t.len() as u64 <= files::TEXT_MAX && !t.contains('\0') => {
                Ok((p.display().to_string(), t))
            }
            _ => usage("that is not a text file"),
        }
    }

    /// Tells the servers which files others changed on the disk. Not every
    /// server looks by itself.
    fn look_at_disk(&mut self) -> Result<()> {
        if self.sessions.is_empty() {
            self.disk = None;
            return Ok(());
        }
        let now = files::stamps(&self.at.work).map_err(|e| LanguageError::Usage(e.to_string()))?;
        let Some(was) = self.disk.replace(now) else {
            return Ok(());
        };
        let now = self.disk.as_ref().expect("just set");
        let mut v = vec![];
        for (p, s) in now {
            match was.get(p) {
                None => v.push((p, 1)),
                Some(old) if old != s => v.push((p, 2)),
                _ => {}
            }
        }
        v.extend(was.keys().filter(|p| !now.contains_key(*p)).map(|p| (p, 3)));
        if v.is_empty() {
            return Ok(());
        }
        let v: Vec<Value> = v
            .into_iter()
            .map(|(p, how)| json!({ "uri": self.uri(p), "type": how }))
            .collect();
        for name in self.sessions.keys().cloned().collect::<Vec<_>>() {
            let to = json!({ "changes": v });
            self.tell(&name, "workspace/didChangeWatchedFiles", to);
            self.ask_errors(&name, REST);
        }
        Ok(())
    }

    // ---- places ----

    /// The file at `path` as a server names it.
    fn uri(&self, path: &str) -> String {
        uri_of(&path.split('/').fold(self.real.clone(), |p, x| p.join(x)))
    }

    /// The place of a server's `uri`: a path in the project, or one outside
    /// it. `None`: neither is a file on this computer.
    fn place(&self, uri: &str) -> Option<std::result::Result<String, PathBuf>> {
        let p = path_of(uri)?;
        let real = |p: &Path| p.canonicalize().map(|p| repo::for_git(&p)).ok();
        for (root, at) in [(&self.real, Some(p.clone())), (&self.real, real(&p))] {
            let Some(at) = at else { continue };
            if let Some(rel) = below(root, &at) {
                // Links are followed, and version control's own is none.
                return files::clean(&rel).ok().map(Ok);
            }
        }
        Some(Err(real(&p)?))
    }

    // ---- servers ----

    /// Starts `name` when a file needs it and it may.
    fn wake(&mut self, name: &str) -> Result<()> {
        let needed = self.docs.values().any(|d| d.server == name);
        let tried = self.failed.get(name).is_some_and(|(n, _)| *n >= TRIES);
        if !needed || tried || self.sessions.contains_key(name) || self.asleep.contains(name) {
            return Ok(());
        }
        let r = self.start(name);
        match r {
            Ok(None) => {}
            Ok(Some(why)) => self.state(name, "off", Some(&why)),
            Err(e) => {
                let e = e.to_string();
                self.failed.insert(name.into(), (TRIES, e.clone()));
                self.state(name, "ended", Some(&e));
            }
        }
        Ok(())
    }

    /// Starts `name`; the words say why it may not.
    fn start(&mut self, name: &str) -> Result<Option<String>> {
        let f = self.at.named(name)?;
        let l = Local::load(&self.at.root)?;
        let Some(found) = f.path.clone() else {
            return Ok(Some(format!("{name} is not installed.")));
        };
        let way = match self.at.way(&l, &f) {
            Ok(w) => w,
            Err(LanguageError::Usage(why)) => return Ok(Some(why)),
            Err(e) => return Err(e),
        };
        let dirs = self.at.dirs();
        let keep = match self.at.run {
            Some(_) => None,
            None => Some(self.at.own_folder()?.join(agent::HELP_KEEPS)),
        };
        if self.disk.is_none() {
            // What it reads from now on is as it is now.
            self.disk = files::stamps(&self.at.work).ok();
        }
        let how = servers::start(&f.server, &found, &self.at.work, &dirs, keep.as_deref())?;
        for s in &how.said {
            let s = json!({ "event": "said", "server": name, "text": s });
            (self.out)(s);
        }
        let s = self.spawn(name, &l, way, how)?;
        self.sessions.insert(name.into(), s);
        self.state(name, "starting", None);
        let uri = uri_of(&self.real);
        let folder = self.real.file_name().unwrap_or_default().to_string_lossy();
        let options = std::mem::take(&mut self.sessions.get_mut(name).expect("new").options);
        let hello = json!({
            // Its parent, which it cannot see from a sandbox.
            "processId": null,
            "clientInfo": { "name": "SourceControl" },
            "rootUri": uri,
            "workspaceFolders": [{ "uri": uri, "name": folder }],
            "initializationOptions": options,
            "capabilities": capabilities(),
        });
        self.greet(name, hello);
        Ok(None)
    }

    fn greet(&mut self, name: &str, hello: Value) {
        let Some(s) = self.sessions.get_mut(name) else {
            return;
        };
        s.pending.insert(
            0,
            Pending {
                id: Value::Null,
                ask: Ask::Start,
                until: Instant::now() + START_LIMIT,
            },
        );
        let m = json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize", "params": hello });
        let _ = s.to.try_send(m);
    }

    /// The program itself, in its box when it is to have one.
    fn spawn(&mut self, name: &str, l: &Local, way: Way, how: Start) -> Result<Session> {
        self.starts += 1;
        let start = self.starts;
        let dir = self.at.own_folder()?;
        // In a run its limits say where it may write.
        let folder = match &self.at.run {
            Some(_) => self.at.work.clone(),
            None => dir.join("empty"),
        };
        let mode = match l.setting("inherit") {
            "basic" => "basic",
            _ => "most",
        };
        // Neither the project's variables nor those an agent may have set:
        // one of them can name a program to load.
        let (mut vars, _) = env::inherited(mode, std::env::vars_os());
        for (k, v) in how.env {
            vars.retain(|(n, _)| !same(n, &k));
            if let Some(v) = v {
                vars.push((k.into(), v));
            }
        }
        let mut argv = vec![how.program.clone().into_os_string()];
        argv.extend(how.args.iter().map(OsString::from));
        let mut held = None;
        let mut sees: Box<dyn Fn(&Path) -> bool> = Box::new(|_| true);
        let mut c = match way {
            Way::Boxed(limits) => {
                let plain = |s: OsString| {
                    s.into_string().map_err(|s| {
                        LanguageError::Usage(format!("{s:?} is not text, so it cannot be told on"))
                    })
                };
                let argv = argv.into_iter().map(plain).collect::<Result<Vec<_>>>()?;
                let vars = vars
                    .into_iter()
                    .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                    .collect();
                let whose = boxed::For {
                    by: self.at.whose.by.clone(),
                    run: self.at.whose.run.clone(),
                    dir: &dir,
                };
                sees = Box::new(limits.sees());
                let mut b = limits.program(argv, &self.at.work, &folder, vars, whose)?;
                let c = std::mem::replace(&mut b.command, started::program(""));
                held = Some(b);
                c
            }
            Way::Open => {
                let mut c = started::program(&argv[0]);
                c.args(&argv[1..])
                    .current_dir(&folder)
                    .env_clear()
                    .envs(vars)
                    .stdin(Stdio::piped());
                started::tell(&mut c, self.at.whose.by.agent.as_deref());
                c
            }
        };
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut salt = [0u8; 12];
        getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
        let mark = crate::crypto::hex(&salt);
        let mut g = started::program(std::env::current_exe()?);
        g.args(["language", "guard", &mark]).current_dir(&dir);
        let guard = Some(Guard::start(&mut g)?);
        let mut running = Running::marked(&mut c, MARK, &mark, guard).map_err(|e| {
            LanguageError::Usage(format!("{} does not start: {e}", how.program.display()))
        })?;
        drop(c);

        let (order, mut to): (Vec<u8>, Box<dyn Write + Send>) = match &mut held {
            #[cfg(unix)]
            Some(b) => b.talk()?,
            _ => (
                vec![],
                Box::new(running.child.stdin.take().expect("its input")),
            ),
        };
        let (send, from_us) = sync_channel::<Value>(UNSENT);
        std::thread::spawn(move || {
            if to.write_all(&order).is_err() {
                return;
            }
            while let Ok(m) = from_us.recv() {
                if wire::write(&mut to, &m).is_err() {
                    return;
                }
            }
        });
        let mut from = BufReader::new(running.child.stdout.take().expect("its output"));
        let (tx, who) = (self.tx.clone(), name.to_string());
        std::thread::spawn(move || {
            loop {
                let m = wire::read(&mut from);
                let go_on = matches!(m, Ok(Some(_)));
                if tx.send(Heard::Said(who.clone(), start, m)).is_err() || !go_on {
                    return;
                }
            }
        });
        let stderr = Arc::new(Mutex::new(vec![]));
        let mut err = running.child.stderr.take().expect("its errors");
        let kept = stderr.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = err.read(&mut buf) {
                let Ok(mut k) = kept.lock() else { return };
                k.extend_from_slice(&buf[..n]);
                let more = k.len().saturating_sub(4096);
                k.drain(..more);
            }
        });
        let now = Instant::now();
        Ok(Session {
            start,
            to: send,
            running,
            held,
            sees,
            stderr,
            settings: how.settings,
            pending: HashMap::new(),
            next: 1,
            ready: false,
            queue: vec![],
            progress: BTreeMap::new(),
            quiescent: None,
            heard: now,
            used: now,
            since: now,
            resolves: false,
            triggers: vec![],
            list: vec![],
            told: BTreeSet::new(),
            fresh: BTreeSet::new(),
            asks: false,
            ask_at: None,
            sent: BTreeMap::new(),
            given: BTreeMap::new(),
            options: how.options,
            shown: Value::Null,
        })
    }

    fn state(&mut self, name: &str, state: &str, why: Option<&str>) {
        let mut v = json!({
            "event": "server",
            "server": name,
            "state": state,
            "why": why.map(|w| words(w, SAID_MAX)),
        });
        if let Some(s) = self.sessions.get_mut(name) {
            v["triggers"] = json!(s.triggers);
            if s.shown == v {
                return;
            }
            s.shown = v.clone();
        }
        (self.out)(v);
    }

    /// Says how it stands with a server that runs.
    fn stand(&mut self, name: &str) {
        let Some(s) = self.sessions.get(name) else {
            return;
        };
        if !s.ready {
            return;
        }
        let busy = s.progress.values().next().cloned();
        match busy {
            Some(w) => self.state(name, "working", Some(&w)),
            None if s.quiescent == Some(false) => self.state(name, "working", None),
            None => self.state(name, "ready", None),
        }
    }

    /// Something for a server to hear, now or when it is ready.
    fn send(&mut self, name: &str, m: Value) {
        let Some(s) = self.sessions.get_mut(name) else {
            return;
        };
        s.used = Instant::now();
        if !s.ready {
            // The documents are told as they are by then.
            if m.get("id").is_some() {
                s.queue.push(m);
            }
            return;
        }
        if s.to.try_send(m).is_err() {
            self.over(name, Some("it does not read what it is asked".into()));
        }
    }

    fn tell(&mut self, name: &str, method: &str, params: Value) {
        self.send(
            name,
            json!({ "jsonrpc": "2.0", "method": method, "params": params }),
        );
    }

    fn request(&mut self, name: &str, id: &Value, ask: Ask, method: &str, params: Value) {
        let Some(s) = self.sessions.get_mut(name) else {
            return;
        };
        let n = s.next;
        s.next += 1;
        s.pending.insert(
            n,
            Pending {
                id: id.clone(),
                ask,
                until: Instant::now() + ASK_LIMIT,
            },
        );
        self.send(
            name,
            json!({ "jsonrpc": "2.0", "id": n, "method": method, "params": params }),
        );
    }

    /// A server is gone, by itself or because of `why`.
    fn over(&mut self, name: &str, why: Option<String>) {
        let Some(mut s) = self.sessions.remove(name) else {
            return;
        };
        let well = s
            .running
            .child
            .try_wait()
            .ok()
            .flatten()
            .is_some_and(|x| x.success());
        s.running.end();
        let mut last =
            String::from_utf8_lossy(&s.stderr.lock().map(|k| k.clone()).unwrap_or_default())
                .into_owned();
        if let Some(w) = s.held.as_mut().and_then(|b| b.not_started(well)) {
            last = w;
        }
        let last = words(&jobs::plain(&last), 1000);
        let mut said = why.unwrap_or_else(|| "it stopped".into());
        said = format!("{name} does not work: {said}.");
        if !last.is_empty() {
            said = format!("{said} It printed: {last}");
        }
        let said = self.hidden(&said);
        // One that worked for a while gets another try.
        let long = s.ready && s.since.elapsed() > Duration::from_secs(120);
        let n = match self.failed.get(name) {
            Some((n, _)) if !long => n + 1,
            _ => 1,
        };
        self.failed.insert(name.into(), (n, said.clone()));
        for p in std::mem::take(&mut s.pending).into_values() {
            if !p.id.is_null() {
                self.refuse(&p.id, &said);
            }
        }
        self.forget_errors(&s.told);
        self.state(name, "ended", Some(&said));
        if n < TRIES {
            let _ = self.wake(name);
        }
    }

    fn forget_errors(&mut self, of: &BTreeSet<String>) {
        for p in of {
            self.unsaid.remove(p);
            if self.errors.remove(p).is_some() {
                (self.out)(json!({ "event": "errors", "path": p, "errors": [] }));
            }
        }
    }

    /// `s` without this project's secrets.
    fn hidden(&self, s: &str) -> String {
        let l = Local::load(&self.at.root).unwrap_or_default();
        let v = env::hidden(&l, &[]);
        Hide::new(v.iter().map(|(k, x)| (k.as_str(), x.as_str()))).text(s)
    }

    /// What has to happen without anybody saying anything.
    fn tick(&mut self) {
        let now = Instant::now();
        for (id, p, until) in std::mem::take(&mut self.waits) {
            let done = self.settled(&p);
            if !done && until > now {
                self.waits.push((id, p, until));
                continue;
            }
            let errors = self.errors.get(&p).cloned().unwrap_or(json!([]));
            let v = json!({ "complete": done, "errors": errors, "why": self.trouble(&p) });
            self.answer(&id, v);
        }
        let mut late = vec![];
        let mut stuck = vec![];
        for (name, s) in &mut self.sessions {
            let old: Vec<i64> = s
                .pending
                .iter()
                .filter(|(_, p)| p.until < now)
                .map(|(n, _)| *n)
                .collect();
            for n in old {
                let p = s.pending.remove(&n).expect("just seen");
                if matches!(p.ask, Ask::Start) {
                    stuck.push(name.clone());
                    continue;
                }
                let m =
                    json!({ "jsonrpc": "2.0", "method": "$/cancelRequest", "params": { "id": n } });
                let _ = s.to.try_send(m);
                if matches!(p.ask, Ask::Errors(..)) {
                    continue;
                }
                late.push((p.id, name.clone(), !s.progress.is_empty()));
            }
        }
        for (id, name, busy) in late {
            let why = if busy {
                format!("{name} is still reading the project; ask again in a moment")
            } else {
                format!("{name} did not answer")
            };
            self.refuse(&id, &why);
        }
        for name in stuck {
            self.over(&name, Some("it did not answer when it was started".into()));
        }
        let due: Vec<String> = self
            .sessions
            .iter_mut()
            .filter(|(_, s)| s.ask_at.is_some_and(|t| t <= now))
            .map(|(n, s)| {
                s.ask_at = None;
                // Older ones are about a text from before.
                s.pending.retain(|_, p| !matches!(p.ask, Ask::Errors(..)));
                n.clone()
            })
            .collect();
        for name in due {
            let files: Vec<(String, i64)> = self
                .docs
                .iter()
                .filter(|(_, d)| d.server == name)
                .map(|(p, d)| (p.clone(), d.version))
                .collect();
            for (p, version) in files {
                let to = json!({ "textDocument": { "uri": self.uri(&p) } });
                let ask = Ask::Errors(p, version);
                self.request(&name, &Value::Null, ask, "textDocument/diagnostic", to);
            }
        }
        let idle: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.used.elapsed() > IDLE && s.pending.is_empty())
            .map(|(n, _)| n.clone())
            .collect();
        for name in idle {
            if let Some(s) = self.sessions.remove(&name) {
                s.end();
                self.asleep.insert(name.clone());
                self.state(&name, "asleep", None);
            }
        }
        if !self.sessions.is_empty() && self.looked.elapsed() > LOOK {
            self.look();
        }
    }

    /// Ends what is not allowed any more.
    fn look(&mut self) {
        self.looked = Instant::now();
        let Ok(l) = Local::load(&self.at.root) else {
            return;
        };
        let names: Vec<String> = self.sessions.keys().cloned().collect();
        for name in names {
            let f = self.at.named(&name);
            let why = f.and_then(|f| self.at.way(&l, &f)).err();
            if let Some(why) = why
                && let Some(s) = self.sessions.remove(&name)
            {
                let told = s.told.clone();
                s.end();
                self.forget_errors(&told);
                self.state(&name, "off", Some(&why.to_string()));
            }
        }
    }

    // ---- what servers say ----

    fn said(&mut self, name: &str, m: Value) {
        if let Some(s) = self.sessions.get_mut(name) {
            s.heard = Instant::now();
        }
        let method = m["method"].as_str().map(String::from);
        match (method, m.get("id")) {
            (Some(method), Some(id)) => {
                let a = self.asks(name, &method, &m["params"]);
                let mut r = json!({ "jsonrpc": "2.0", "id": id });
                match a {
                    Some(v) => r["result"] = v,
                    None => {
                        r["error"] = json!({ "code": -32601, "message": "not done here" });
                    }
                }
                if let Some(s) = self.sessions.get_mut(name)
                    && s.to.try_send(r).is_err()
                {
                    self.over(name, Some("it does not read what it asked for".into()));
                }
            }
            (Some(method), None) => self.hears(name, &method, &m["params"]),
            (None, Some(id)) => {
                let p = id
                    .as_i64()
                    .and_then(|n| self.sessions.get_mut(name)?.pending.remove(&n));
                if let Some(p) = p {
                    self.answered(name, p, &m);
                }
            }
            (None, None) => {}
        }
    }

    /// What a server asks. It gets settings, and nothing done: no change to
    /// a file, no window, link, command or terminal (T446).
    fn asks(&mut self, name: &str, method: &str, params: &Value) -> Option<Value> {
        match method {
            "workspace/configuration" => {
                let all = &self.sessions.get(name)?.settings;
                let one = |i: &Value| {
                    text_of(&i["section"])
                        .split('.')
                        .filter(|k| !k.is_empty())
                        .fold(all, |v, k| &v[k])
                        .clone()
                };
                let items = params["items"].as_array()?;
                Some(items.iter().take(1000).map(one).collect())
            }
            "workspace/workspaceFolders" => {
                let name = self.real.file_name().unwrap_or_default().to_string_lossy();
                Some(json!([{ "uri": uri_of(&self.real), "name": name }]))
            }
            // Another file changed what is wrong in these.
            "workspace/diagnostic/refresh" => {
                self.ask_errors(name, REST);
                Some(Value::Null)
            }
            "window/workDoneProgress/create"
            | "client/registerCapability"
            | "client/unregisterCapability"
            | "window/showMessageRequest" => Some(Value::Null),
            "workspace/applyEdit" => {
                Some(json!({ "applied": false, "failureReason": "not done here" }))
            }
            "window/showDocument" => Some(json!({ "success": false })),
            _ => None,
        }
    }

    fn hears(&mut self, name: &str, method: &str, params: &Value) {
        match method {
            "textDocument/publishDiagnostics" => self.errors_of(name, params),
            "$/progress" => {
                let token = params["token"].to_string();
                let v = &params["value"];
                let Some(s) = self.sessions.get_mut(name) else {
                    return;
                };
                match text_of(&v["kind"]) {
                    "end" => {
                        s.progress.remove(&token);
                    }
                    kind @ ("begin" | "report") => {
                        let title = words(text_of(&v["title"]), 100);
                        let more = words(text_of(&v["message"]), 100);
                        let was = s.progress.get(&token);
                        let title = if kind == "begin" {
                            title
                        } else {
                            let Some(was) = was else { return };
                            was.split(": ").next().unwrap_or_default().into()
                        };
                        let now = if more.is_empty() {
                            title
                        } else {
                            format!("{title}: {more}")
                        };
                        if s.progress.len() < 100 {
                            s.progress.insert(token, now);
                        }
                    }
                    _ => {}
                }
                self.stand(name);
            }
            "experimental/serverStatus" => {
                let Some(s) = self.sessions.get_mut(name) else {
                    return;
                };
                s.quiescent = params["quiescent"].as_bool();
                if text_of(&params["health"]) != "ok"
                    && let Some(m) = params["message"].as_str()
                {
                    self.message(name, m);
                }
                self.stand(name);
            }
            // 1: an error, 2: a warning.
            "window/showMessage" if params["type"].as_u64().is_some_and(|t| t <= 2) => {
                self.message(name, text_of(&params["message"]));
            }
            _ => {}
        }
    }

    fn message(&mut self, name: &str, m: &str) {
        let text = self.hidden(&words(m, SAID_MAX));
        (self.out)(json!({ "event": "said", "server": name, "text": text }));
    }

    fn errors_of(&mut self, name: &str, params: &Value) {
        let Some(Ok(path)) = self.place(text_of(&params["uri"])) else {
            return;
        };
        // About a text from before: newer ones follow.
        if let Some(v) = params["version"].as_i64()
            && self.docs.get(&path).is_some_and(|d| d.version != v)
        {
            return;
        }
        self.take_errors(name, &path, &params["diagnostics"], true);
    }

    /// Takes the errors in `path`, which it `sent` by itself or was asked for.
    fn take_errors(&mut self, name: &str, path: &str, all: &Value, sent: bool) {
        let one = |d: &Value| {
            json!({
                "from": spot(&d["range"]["start"]),
                "to": spot(&d["range"]["end"]),
                "kind": match d["severity"].as_u64() {
                    Some(2) => "warning",
                    Some(3) => "note",
                    Some(4) => "hint",
                    _ => "error",
                },
                "text": words(text_of(&d["message"]), SAID_MAX),
                "source": words(text_of(&d["source"]), 100),
                "code": words(&match &d["code"] {
                    Value::Number(n) => n.to_string(),
                    c => text_of(c).into(),
                }, 100),
            })
        };
        let all = all.as_array();
        let v: Vec<Value> = all
            .into_iter()
            .flatten()
            .take(ERRORS_MAX)
            .map(one)
            .collect();
        // Few hold a secret, so few are looked through for one.
        let text = Value::from(v.clone()).to_string();
        let v = match secret_in(&text) {
            None => v,
            Some(_) => serde_json::from_str(&self.hidden(&text)).unwrap_or_default(),
        };
        let Some(s) = self.sessions.get_mut(name) else {
            return;
        };
        if s.told.len() >= FILES_MAX && !s.told.contains(path) {
            return;
        }
        s.told.insert(path.into());
        s.fresh.insert(path.into());
        let to = if sent { &mut s.sent } else { &mut s.given };
        to.insert(path.into(), v);
        self.show_errors(name, path);
    }

    /// Says which errors `path` has now, when that is new.
    fn show_errors(&mut self, name: &str, path: &str) {
        let Some(s) = self.sessions.get(name) else {
            return;
        };
        let v = s.errors_in(path);
        let was = self.errors.get(path);
        let same = was == Some(&v) || was.is_none() && v == json!([]);
        if !self.unsaid.remove(path) && same {
            return;
        }
        self.errors.insert(path.into(), v.clone());
        let tag = self.docs.get(path).map(|d| d.tag.clone());
        (self.out)(json!({ "event": "errors", "path": path, "errors": v, "tag": tag }));
    }

    fn answered(&mut self, name: &str, p: Pending, m: &Value) {
        if let Some(e) = m.get("error").filter(|e| !e.is_null()) {
            let why = words(text_of(&e["message"]), 1000);
            if matches!(p.ask, Ask::Start) {
                return self.over(name, Some(format!("it refused to start: {why}")));
            }
            if matches!(p.ask, Ask::Errors(..)) {
                // It gave up for something else and wants to be asked again.
                if e["code"] == -32802 && e["data"]["retriggerRequest"] != false {
                    self.ask_errors(name, REST);
                }
                return;
            }
            // -32801, -32802: the text changed meanwhile; there is nothing.
            if matches!(e["code"].as_i64(), Some(-32802..=-32800)) {
                return self.answer(&p.id, json!({ "again": true }));
            }
            return self.refuse(&p.id, &format!("{name}: {why}"));
        }
        let r = &m["result"];
        match p.ask {
            Ask::Start => self.greeted(name, r),
            Ask::Hover => {
                let parts = hover_of(&r["contents"]);
                self.answer(&p.id, json!({ "parts": parts }));
            }
            Ask::Definition => {
                let one = std::slice::from_ref(r);
                let all = r.as_array().map_or(one, Vec::as_slice);
                let mut v: Vec<Value> = vec![];
                for l in all.iter().take(PLACES_MAX) {
                    let link = l["targetUri"].as_str();
                    let uri = link.unwrap_or(text_of(&l["uri"]));
                    let range = match link {
                        Some(_) => &l["targetSelectionRange"],
                        None => &l["range"],
                    };
                    let (path, outside) = match self.place(uri) {
                        Some(Ok(p)) => (p, false),
                        // It cannot have read that one, so it is no definition:
                        // the project would have the person open it.
                        Some(Err(p)) if !self.sessions.get(name).is_some_and(|s| (s.sees)(&p)) => {
                            continue;
                        }
                        Some(Err(p)) => {
                            let s = p.display().to_string();
                            self.led.insert(p);
                            (s, true)
                        }
                        None => continue,
                    };
                    let to = json!({
                        "path": path, "outside": outside,
                        "from": spot(&range["start"]), "to": spot(&range["end"]),
                    });
                    if !v.contains(&to) {
                        v.push(to);
                    }
                }
                self.answer(&p.id, json!({ "places": v }));
            }
            Ask::Complete(path, line, column, from) => {
                let items = r["items"].as_array().or(r.as_array());
                let items: Vec<Value> = items
                    .into_iter()
                    .flatten()
                    .take(ITEMS_READ)
                    .cloned()
                    .collect();
                let word = self
                    .docs
                    .get(&path)
                    .and_then(|d| d.text.split('\n').nth(line as usize))
                    .map(|l| between(l, from, column))
                    .unwrap_or_default();
                let v = choose(&items, &word, line, column, from);
                let all = r["isIncomplete"] != true && v.len() < ITEMS_MAX;
                if let Some(s) = self.sessions.get_mut(name) {
                    s.list = items;
                }
                self.answer(
                    &p.id,
                    json!({ "server": name, "items": v, "all": all, "word": from + 1 }),
                );
            }
            Ask::Errors(path, version) => {
                // Newer ones are on their way, or it says "as before".
                if self.docs.get(&path).is_some_and(|d| d.version == version)
                    && r["kind"] != "unchanged"
                {
                    self.take_errors(name, &path, &r["items"], false);
                }
            }
            Ask::Resolve(item) => {
                let more = match &r["additionalTextEdits"] {
                    Value::Null => &item["additionalTextEdits"],
                    v => v,
                };
                let about = hover_of(&r["documentation"]);
                self.answer(&p.id, json!({ "also": edits(more), "about": about }));
            }
        }
    }

    /// It said hello: now it hears of the files that are open.
    fn greeted(&mut self, name: &str, r: &Value) {
        let c = &r["capabilities"];
        if c["positionEncoding"]
            .as_str()
            .is_some_and(|e| e != "utf-16")
        {
            return self.over(name, Some("it counts letters in another way".into()));
        }
        let files: Vec<String> = self
            .docs
            .iter()
            .filter(|(_, d)| d.server == name)
            .map(|(p, _)| p.clone())
            .collect();
        let opened: Vec<Value> = files.iter().map(|p| self.opened(p)).collect();
        let Some(s) = self.sessions.get_mut(name) else {
            return;
        };
        s.ready = true;
        s.since = Instant::now();
        s.asks = c["diagnosticProvider"].is_object();
        let after = c["completionProvider"]["triggerCharacters"].as_array();
        s.triggers = after
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|t| t.chars().count() == 1 && *t != " ")
            .take(50)
            .map(String::from)
            .collect();
        s.resolves = c["completionProvider"]["resolveProvider"] == true;
        let settings = json!({ "settings": s.settings });
        let queue = std::mem::take(&mut s.queue);
        self.tell(name, "initialized", json!({}));
        self.tell(name, "workspace/didChangeConfiguration", settings);
        for o in opened {
            self.tell(name, "textDocument/didOpen", o);
        }
        self.ask_errors(name, Duration::ZERO);
        for m in queue {
            self.send(name, m);
        }
        self.stand(name);
    }
}

/// Where lines and letters of a text are in the next one.
struct Moved {
    /// Lines that are the same at the start, and at the end.
    head: usize,
    tail: usize,
    was: usize,
    now: usize,
    /// When one line became another: letters that are the same at its start
    /// and at its end, and how long it was and is, in UTF-16.
    line: Option<[usize; 4]>,
}

impl Moved {
    fn between(a: &str, b: &str) -> Moved {
        let (a, b): (Vec<&str>, Vec<&str>) = (a.split('\n').collect(), b.split('\n').collect());
        let same = |x: &(&&str, &&str)| x.0 == x.1;
        let head = a.iter().zip(&b).take_while(same).count();
        let most = a.len().min(b.len()) - head;
        let ends = a.iter().rev().zip(b.iter().rev());
        let tail = ends.take(most).take_while(same).count();
        let line = (a.len() - head - tail == 1 && b.len() - head - tail == 1).then(|| {
            let x: Vec<u16> = a[head].encode_utf16().collect();
            let y: Vec<u16> = b[head].encode_utf16().collect();
            let h = x.iter().zip(&y).take_while(|(p, q)| p == q).count();
            let most = x.len().min(y.len()) - h;
            let ends = x.iter().rev().zip(y.iter().rev());
            let t = ends.take(most).take_while(|(p, q)| p == q).count();
            [h, t, x.len(), y.len()]
        });
        Moved {
            head,
            tail,
            was: a.len(),
            now: b.len(),
            line,
        }
    }

    /// The same for a place, counted from 1; `None`: it is gone.
    fn place(&self, v: &Value) -> Option<Value> {
        let (line, at) = (v[0].as_u64()? as usize - 1, v[1].as_u64()? as usize - 1);
        if line < self.head {
            return Some(json!([line + 1, at + 1]));
        }
        if line >= self.was - self.tail {
            return Some(json!([line + 1 + self.now - self.was, at + 1]));
        }
        let [h, t, was, now] = self.line?;
        let at = match at {
            _ if at <= h => at,
            _ if at >= was - t => at + now - was,
            _ => return None,
        };
        Some(json!([line + 1, at + 1]))
    }

    /// Moves an error along; false: it is gone.
    fn moves(&self, e: &mut Value) -> bool {
        let (Some(from), Some(to)) = (self.place(&e["from"]), self.place(&e["to"])) else {
            return false;
        };
        e["from"] = from;
        e["to"] = to;
        true
    }
}

impl Session {
    /// The errors in `path`, from the top.
    fn errors_in(&self, path: &str) -> Value {
        let of = |m: &BTreeMap<String, Vec<Value>>| m.get(path).cloned().unwrap_or_default();
        let mut v = of(&self.sent);
        // The compiler and the server itself may both see the same.
        let mut given = of(&self.given);
        given.retain(|g| {
            !v.iter()
                .any(|e| e["from"] == g["from"] && e["kind"] == g["kind"])
        });
        v.extend(given);
        v.truncate(ERRORS_MAX);
        v.sort_by_key(|e| (e["from"][0].as_u64(), e["from"][1].as_u64()));
        json!(v)
    }

    /// Asks it to stop, and ends it.
    fn end(mut self) {
        let bye = |m: &str| json!({ "jsonrpc": "2.0", "method": m });
        let mut last = bye("shutdown");
        last["id"] = json!(self.next);
        let _ = self.to.try_send(last);
        let _ = self.to.try_send(bye("exit"));
        let until = Instant::now() + Duration::from_millis(500);
        while Instant::now() < until {
            if !matches!(self.running.child.try_wait(), Ok(None)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.running.end();
    }
}

/// What is asked for of a server: text only, no change it makes by itself.
fn capabilities() -> Value {
    json!({
        "general": { "positionEncodings": ["utf-16"] },
        "workspace": {
            "applyEdit": false,
            "configuration": true,
            "didChangeConfiguration": {},
            "diagnostics": { "refreshSupport": true },
            "workspaceFolders": true,
        },
        "window": { "workDoneProgress": true, "showDocument": { "support": false } },
        "textDocument": {
            "synchronization": { "didSave": true },
            "diagnostic": { "dynamicRegistration": false, "relatedDocumentSupport": false },
            "publishDiagnostics": { "versionSupport": true },
            "hover": { "contentFormat": ["markdown", "plaintext"] },
            "definition": { "linkSupport": true },
            "completion": {
                "completionItem": {
                    "snippetSupport": false,
                    "documentationFormat": ["markdown", "plaintext"],
                    "resolveSupport": { "properties": ["documentation", "additionalTextEdits"] },
                },
                "contextSupport": true,
            },
        },
        "experimental": { "serverStatusNotification": true },
    })
}

fn same(a: &OsString, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// A position of the protocol's, counted from 1.
fn spot(v: &Value) -> Value {
    let n = |k: &str| v[k].as_u64().unwrap_or(0).min(u32::MAX.into()) + 1;
    json!([n("line"), n("character")])
}

/// Changes of a server's: in order, from the top, without two that meet.
fn edits(v: &Value) -> Vec<Value> {
    let mut all: Vec<Value> = v
        .as_array()
        .into_iter()
        .flatten()
        .take(1000)
        .map(|e| {
            json!({
                "from": spot(&e["range"]["start"]),
                "to": spot(&e["range"]["end"]),
                "text": text_of(&e["newText"]).replace("\r\n", "\n"),
            })
        })
        .collect();
    let at = |v: &Value| (v[0].as_u64(), v[1].as_u64());
    all.sort_by_key(|e| at(&e["from"]));
    let meet = all.windows(2).any(|w| at(&w[0]["to"]) > at(&w[1]["from"]))
        || all.iter().any(|e| at(&e["from"]) > at(&e["to"]));
    if meet { vec![] } else { all }
}

/// Where the word that ends at `column` begins, in UTF-16.
fn word_start(line: &str, column: u64) -> u64 {
    let u: Vec<u16> = line.encode_utf16().take(column as usize).collect();
    let part = |u: &u16| *u >= 0x80 || (*u as u8).is_ascii_alphanumeric() || *u == u16::from(b'_');
    let n = u.iter().rev().take_while(|u| part(u)).count();
    (u.len() - n) as u64
}

fn between(line: &str, from: u64, to: u64) -> String {
    let u: Vec<u16> = line.encode_utf16().take(to as usize).collect();
    String::from_utf16_lossy(&u[(from as usize).min(u.len())..])
}

/// How well `name` fits what is typed: lower is better.
fn fits(name: &str, word: &str) -> Option<u8> {
    if name.starts_with(word) {
        return Some(0);
    }
    let (n, w) = (name.to_lowercase(), word.to_lowercase());
    if n.starts_with(&w) {
        return Some(1);
    }
    if n.contains(&w) {
        return Some(2);
    }
    let mut left = n.chars();
    w.chars().all(|c| left.any(|x| x == c)).then_some(3)
}

/// The completions of `all` that fit `word`, best first, each with its place
/// in the list.
fn choose(all: &[Value], word: &str, line: u64, column: u64, from: u64) -> Vec<Value> {
    let mut v: Vec<(u8, &str, usize)> = all
        .iter()
        .enumerate()
        .filter_map(|(n, i)| {
            let label = i["label"].as_str()?;
            let name = i["filterText"].as_str().unwrap_or(label);
            let fit = fits(name.trim_start(), word)?;
            Some((fit, i["sortText"].as_str().unwrap_or(label), n))
        })
        .collect();
    v.sort();
    v.into_iter()
        .take(ITEMS_MAX)
        .map(|(_, _, n)| {
            let i = &all[n];
            let label = text_of(&i["label"]);
            let edit = &i["textEdit"];
            let mut text = edit["newText"]
                .as_str()
                .or(i["insertText"].as_str())
                .unwrap_or(label)
                .replace("\r\n", "\n");
            if i["insertTextFormat"] == 2 {
                text = without_gaps(&text);
            }
            // In the line of the cursor and around it, or only the word.
            let range = Some(&edit["range"]).filter(|r| !r.is_null());
            let range = range.unwrap_or(&edit["replace"]);
            let at =
                |k: &str| (range[k]["line"] == line).then(|| range[k]["character"].as_u64())?;
            let (a, b) = match (at("start"), at("end")) {
                (Some(a), Some(b)) if a <= column && column <= b => (a, b),
                _ => (from, column),
            };
            json!({
                "item": n,
                "label": words(label, 200),
                "detail": words(
                    i["labelDetails"]["detail"].as_str()
                        .or(i["detail"].as_str())
                        .unwrap_or_default(),
                    200,
                ),
                "kind": kind(i["kind"].as_u64()),
                "text": text,
                "from": a + 1,
                // Letters behind the cursor that go too.
                "after": b - column,
            })
        })
        .collect()
}

/// The word for what a completion is.
fn kind(k: Option<u64>) -> &'static str {
    const ALL: [&str; 26] = [
        "",
        "text",
        "method",
        "function",
        "constructor",
        "field",
        "variable",
        "class",
        "interface",
        "module",
        "property",
        "unit",
        "value",
        "enum",
        "keyword",
        "snippet",
        "color",
        "file",
        "reference",
        "folder",
        "member",
        "constant",
        "struct",
        "event",
        "operator",
        "type",
    ];
    k.and_then(|k| ALL.get(k as usize)).copied().unwrap_or("")
}

/// A snippet's text without its places to fill in: `f(${1:x})$0` is `f(x)`.
fn without_gaps(s: &str) -> String {
    let mut out = String::new();
    let mut open = 0usize;
    let mut c = s.chars().peekable();
    while let Some(x) = c.next() {
        match x {
            '\\' => out.extend(c.next()),
            '$' if c.peek().is_some_and(char::is_ascii_digit) => {
                while c.next_if(char::is_ascii_digit).is_some() {}
            }
            '$' if c.peek() == Some(&'{') => {
                c.next();
                while c
                    .next_if(|x| x.is_ascii_alphanumeric() || *x == '_')
                    .is_some()
                {}
                match c.peek() {
                    Some(':') => {
                        c.next();
                        open += 1;
                    }
                    // `$0` in braces, or a choice, of which none is taken.
                    _ => while c.next().is_some_and(|x| x != '}') {},
                }
            }
            '}' if open > 0 => open -= 1,
            x => out.push(x),
        }
    }
    out
}

/// What a server says about a thing, in parts: code, or words. Its Markdown
/// is read as text: nothing in it is a link or a picture here.
fn hover_of(v: &Value) -> Vec<Value> {
    let mut parts = vec![];
    let mut left = HOVER_MAX;
    let mut add = |code: bool, s: &str, parts: &mut Vec<Value>| {
        let s = words(s.trim_matches('\n'), left);
        left = left.saturating_sub(s.chars().count());
        if !s.trim().is_empty() {
            parts.push(json!({ "code": code, "text": s }));
        }
    };
    let one = std::slice::from_ref(v);
    for v in v.as_array().map_or(one, Vec::as_slice).iter().take(100) {
        if let (Some(_), Some(code)) = (v["language"].as_str(), v["value"].as_str()) {
            add(true, code, &mut parts);
            continue;
        }
        let text = v.as_str().unwrap_or(text_of(&v["value"]));
        if v["kind"] == "plaintext" {
            add(false, text, &mut parts);
            continue;
        }
        let mut now = String::new();
        let mut fence: Option<String> = None;
        for l in text.lines() {
            let t = l.trim_start();
            let mark: String = t.chars().take_while(|c| matches!(c, '`' | '~')).collect();
            let ends = fence.as_ref().is_some_and(|f| mark.starts_with(f.as_str()));
            if ends || fence.is_none() && mark.len() >= 3 {
                add(fence.is_some(), &now, &mut parts);
                now.clear();
                fence = if ends { None } else { Some(mark) };
            } else if fence.is_some() || !matches!(t.trim_end(), "---" | "***" | "___") {
                let l = if fence.is_some() {
                    l.into()
                } else {
                    unmarked(l)
                };
                now.push_str(&l);
                now.push('\n');
            } else {
                now.push('\n');
            }
        }
        add(fence.is_some(), &now, &mut parts);
    }
    parts
}

/// A line of Markdown as a person reads it: `[words](address)` is its words.
fn unmarked(l: &str) -> String {
    let mut s = l.to_string();
    let mut from = 0;
    while let Some(m) = s[from..].find("](").map(|i| i + from) {
        let open = s[..m].rfind('[').filter(|o| *o >= from.saturating_sub(1));
        let close = s[m..].find(')').map(|i| i + m);
        match (open, close) {
            (Some(o), Some(c)) => {
                let o2 = if s[..o].ends_with('!') { o - 1 } else { o };
                let words = s[o + 1..m].to_string();
                s.replace_range(o2..=c, &words);
                from = o2 + words.len();
            }
            _ => break,
        }
    }
    let t = s.trim_start_matches('#');
    let s = if t.len() < s.len() && t.starts_with(' ') {
        t.trim_start().to_string()
    } else {
        s
    };
    s.replace("**", "")
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

/// `p` as an address.
fn uri_of(p: &Path) -> String {
    let s = p.to_string_lossy();
    let s = if cfg!(windows) {
        s.replace('\\', "/")
    } else {
        s.into_owned()
    };
    let mut out = String::from(if s.starts_with('/') {
        "file://"
    } else {
        "file:///"
    });
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) || (cfg!(windows) && b == b':') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The path of an address: only a file on this computer has one. With a host
/// in it, Windows would sign in to that host to look (T445).
fn path_of(uri: &str) -> Option<PathBuf> {
    if uri.len() > 8192 {
        return None;
    }
    let rest = uri.get(..7).filter(|s| s.eq_ignore_ascii_case("file://"))?;
    let rest = &uri[rest.len()..];
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    if !rest.starts_with('/') || rest.contains(['?', '#']) {
        return None;
    }
    let mut raw = vec![];
    let mut b = rest.bytes();
    while let Some(x) = b.next() {
        if x == b'%' {
            let h = [b.next()?, b.next()?];
            let h = std::str::from_utf8(&h).ok()?;
            raw.push(u8::from_str_radix(h, 16).ok()?);
        } else {
            raw.push(x);
        }
    }
    let s = String::from_utf8(raw).ok()?;
    if s.contains('\0') || s.split(['/', '\\']).any(|x| x == "..") {
        return None;
    }
    if !cfg!(windows) {
        return (!s.starts_with("//")).then(|| s.into());
    }
    // `/C:/x`: a drive and nothing else, so no share and no device.
    let s = s.trim_start_matches('/').replace('/', "\\");
    let d = s.as_bytes();
    let drive = d.len() > 2 && d[0].is_ascii_alphabetic() && d[1] == b':' && d[2] == b'\\';
    (drive && !s[2..].contains(':')).then(|| s.into())
}

/// `p` below `root`, with `/`. Windows knows no small and large letters.
fn below(root: &Path, p: &Path) -> Option<String> {
    let (mut r, mut c) = (root.components(), p.components());
    for a in r.by_ref() {
        let b = c.next()?;
        let same = if cfg!(windows) {
            a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
        } else {
            a == b
        };
        if !same {
            return None;
        }
    }
    let v: Option<Vec<_>> = c.map(|x| x.as_os_str().to_str()).collect();
    v.filter(|v| !v.is_empty()).map(|v| v.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn words_begin_and_fit() {
        assert_eq!(word_start("let ab_1c", 9), 4);
        assert_eq!(word_start("a.", 2), 2);
        assert_eq!(word_start("😀né", 4), 0);
        assert_eq!(word_start("ab", 99), 0);
        assert_eq!(between("a😀bc", 3, 5), "bc");
        let order = ["fox", "Fox", "a_fox", "f_o_x"];
        for (n, name) in order.iter().enumerate() {
            assert_eq!(fits(name, "fox"), Some(n as u8), "{name}");
        }
        assert_eq!(fits("fax", "fox"), None);
    }

    #[test]
    fn a_completion_is_put_where_the_word_is() {
        let range = |a: u64, b: u64, line: u64| json!({ "start": { "line": line, "character": a }, "end": { "line": line, "character": b } });
        let all = [
            json!({ "label": "one", "textEdit": { "newText": "one()", "range": range(2, 7, 3) } }),
            json!({ "label": "on", "textEdit": { "newText": "on", "replace": range(4, 6, 3) } }),
            // Another line, and one that the cursor is not in.
            json!({ "label": "onto", "textEdit": { "newText": "onto", "range": range(4, 6, 2) } }),
            json!({ "label": "only", "textEdit": { "newText": "only", "range": range(7, 9, 3) } }),
            json!({ "label": "other", "filterText": "zzz" }),
            json!({ "no": "label" }),
        ];
        let v = choose(&all, "on", 3, 6, 4);
        let v: Vec<_> = v
            .iter()
            .map(|i| (text_of(&i["text"]), i["from"].as_u64(), i["after"].as_u64()))
            .collect();
        let word = |t: &'static str| (t, Some(5), Some(0));
        assert_eq!(
            v,
            [
                word("on"),
                ("one()", Some(3), Some(1)),
                word("only"),
                word("onto")
            ]
        );
    }

    #[test]
    fn errors_go_along_with_the_text() {
        let to = |a: &str, b: &str, line: u64, at: u64| {
            let v = Moved::between(a, b).place(&json!([line, at]))?;
            Some((v[0].as_u64()?, v[1].as_u64()?))
        };
        let a = "one\ntwo 😀 x\nthree";
        assert_eq!(to(a, a, 2, 5), Some((2, 5)));
        assert_eq!(to(a, "new\n\none\ntwo 😀 x\nthree", 2, 5), Some((4, 5)));
        assert_eq!(to(a, "one\nthree", 3, 2), Some((2, 2)));
        assert_eq!(to(a, "one\nthree", 2, 2), None);
        // In the line itself: before, behind and in what changed.
        let b = "one\ntwo or 😀 x\nthree";
        assert_eq!(to(a, b, 2, 4), Some((2, 4)));
        assert_eq!(to(a, b, 2, 8), Some((2, 11)));
        assert_eq!(to(b, a, 2, 6), None);
        assert_eq!(to(b, a, 2, 11), Some((2, 8)));
        assert_eq!(to("", "x", 1, 1), Some((1, 1)));
        assert_eq!(to("aa", "a", 1, 3), Some((1, 2)));
        // Places that are in no line come out of it as well.
        assert_eq!(to("a", "b\nc", 9, 9), Some((10, 9)));
    }

    #[test]
    fn a_snippet_is_plain_text() {
        for (s, is) in [
            ("f(${1:x}, $2)$0", "f(x, )"),
            ("${1:a${2:b}}", "ab"),
            ("${1|a,b|}!", "!"),
            (r"\$x \} $TM", "$x } $TM"),
            ("{ $0 }", "{  }"),
            ("${", ""),
        ] {
            assert_eq!(without_gaps(s), is, "{s}");
        }
    }

    #[test]
    fn what_is_said_of_a_name_is_in_parts() {
        let v = json!({ "kind": "markdown", "value":
            "```rust\nfn f()\n```\n---\n# Head\n**Bold** [a](b) ![pic](https://x.example/p.png) &lt;T&gt;\n~~~\n```\n~~~" });
        assert_eq!(
            Value::from(hover_of(&v)),
            json!([
                { "code": true, "text": "fn f()" },
                { "code": false, "text": "Head\nBold a pic <T>" },
                { "code": true, "text": "```" },
            ])
        );
        let v = json!([{ "language": "x", "value": "f" }, "plain", null, 7]);
        assert_eq!(hover_of(&v).len(), 2);
        let long = json!("x".repeat(HOVER_MAX * 3));
        assert!(text_of(&hover_of(&long)[0]["text"]).chars().count() <= HOVER_MAX + 1);
    }

    #[test]
    fn t445_changes_that_meet_are_none() {
        let e = |a: u64, b: u64| json!({ "newText": "x", "range": { "start": { "line": 0, "character": a }, "end": { "line": 0, "character": b } } });
        assert_eq!(edits(&json!([e(5, 6), e(1, 5)])).len(), 2);
        assert_eq!(edits(&json!([e(1, 5), e(4, 6)])).len(), 0);
        assert_eq!(edits(&json!([e(5, 1)])).len(), 0);
        assert_eq!(edits(&json!({ "not": "a list" })).len(), 0);
    }

    #[test]
    fn t445_an_address_is_a_file_on_this_computer_or_nothing() {
        let here = if cfg!(windows) {
            r"C:\a b\ü#%.rs"
        } else {
            "/a b/ü#%.rs"
        };
        let there = uri_of(Path::new(here));
        assert!(!there[7..].contains([' ', '#', 'ü']), "{there}");
        assert_eq!(path_of(&there).as_deref(), Some(Path::new(here)));
        let one = if cfg!(windows) { "/c%3A/x" } else { "/x" };
        assert!(path_of(&format!("file://{one}")).is_some());
        assert!(path_of(&format!("FILE://localhost{one}")).is_some());
        for no in [
            "",
            "file:",
            "file://",
            "file://x",
            "https://x/y",
            "file://host/share/x",
            "file:////host/share/x",
            "file:///x/../y",
            "file:///x/%2e%2e/y",
            "file:///x%00",
            "file:///x?y",
            "file:///x#y",
            "file:///%zz",
            "file:///%",
            "file:///x%5C..%5Cy",
            "file:///%ff",
            "untitled:x",
            "é",
        ] {
            assert_eq!(path_of(no), None, "{no}");
        }
        for no in [
            "file:///C:x",
            "file:///C:/x:stream",
            "file:///%5C%5Chost/x",
            "file:////?/C:/x",
        ] {
            assert!(!cfg!(windows) || path_of(no).is_none(), "{no}");
        }
    }

    #[test]
    fn t445_a_place_below_a_folder() {
        let p = Path::new;
        assert_eq!(below(p("/a/b"), p("/a/b/c/d")).as_deref(), Some("c/d"));
        for no in ["/a/bc/d", "/a/b", "/a", "/x/b/c"] {
            assert_eq!(below(p("/a/b"), p(no)), None, "{no}");
        }
        let small = below(p("/A/b"), p("/a/B/c"));
        assert_eq!(small.is_some(), cfg!(windows));
    }

    proptest! {
        /// T444: whatever a server says, it is read to an end.
        #[test]
        fn t444_nothing_a_server_says_breaks_this(
            s in "[\\$\\{\\}\\\\:|a1`~#*\\[\\]()!\n é😀-]{0,60}",
            a in 0u64..80, b in 0u64..80,
        ) {
            without_gaps(&s);
            unmarked(&s);
            hover_of(&json!(s));
            path_of(&format!("file:///{s}"));
            between(&s, word_start(&s, a), b);
            words(&s, 10);
            let item = json!({ "label": s, "insertTextFormat": 2, "textEdit": { "newText": s, "range": {
                "start": { "line": 0, "character": a }, "end": { "line": 0, "character": b } } } });
            choose(&[item], &s, 0, 40, word_start(&s, 40).min(40));
        }
    }
}
