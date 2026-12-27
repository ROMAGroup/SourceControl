//! `sc language`: errors, what a name is, where it is defined and what could
//! come next, from language servers on this computer (docs/language.md).

use crate::cli_env::Place;
use crate::cli_repo::Who;
use clap::Subcommand;
use sc::access::clean_line;
use sc::env::Whose;
use sc::files;
use sc::language::{self, At, Heard, Help, MARK};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, channel};
use std::thread::JoinHandle;
use std::time::Duration;

type Res<T = ExitCode> = Result<T, Box<dyn std::error::Error>>;

/// Longest request `serve` takes: a whole file, as JSON.
const REQUEST_MAX: u64 = 16 << 20;

#[derive(Subcommand)]
pub enum LanguageCmd {
    /// Which language servers there are, installed here and on for this
    /// project. Starts none.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Let a language server work in this project. It runs parts of the
    /// project, so only a person turns it on.
    On {
        name: String,
        /// Start it without the sandbox, where it does not work in it.
        #[arg(long)]
        outside: bool,
        /// Do not ask: you know what it means.
        #[arg(long)]
        yes: bool,
    },
    /// Turn it off again. One that runs ends.
    Off { name: String },
    /// Errors and warnings in files, as their languages' servers see them.
    /// Exits with 1 when there is an error.
    Errors {
        #[arg(required = true)]
        files: Vec<String>,
        /// Longest to wait for a server that reads the whole project first.
        #[arg(long, default_value_t = 120)]
        seconds: u64,
        #[arg(long)]
        json: bool,
    },
    /// What a name is: its type, and what is written about it.
    Hover {
        #[command(flatten)]
        spot: Spot,
    },
    /// Where a name is defined.
    Definition {
        #[command(flatten)]
        spot: Spot,
    },
    /// What could come at a place.
    Complete {
        #[command(flatten)]
        spot: Spot,
    },
    /// Work for an editor: one JSON request a line in, answers and events
    /// out (docs/language.md).
    Serve,
    /// Ends what a server left when `sc` was stopped by force. `sc` starts
    /// this itself.
    #[command(hide = true)]
    Guard { mark: String },
}

#[derive(clap::Args)]
pub struct Spot {
    /// FILE:LINE:COLUMN, counted from 1, or FILE:LINE with --at.
    place: String,
    /// The first place on the line that holds this.
    #[arg(long)]
    at: Option<String>,
    /// Longest to wait for a server that reads the whole project first.
    #[arg(long, default_value_t = 120)]
    seconds: u64,
    #[arg(long)]
    json: bool,
}

fn here(who: &Who) -> Res<At> {
    let p = Place::here()?;
    let whose = p.whose(who);
    at(&p, whose)
}

/// Where servers work for `p`.
pub fn at(p: &Place, whose: Whose) -> Res<At> {
    Ok(At {
        root: p.root.clone(),
        work: p.work.clone(),
        whose,
        run: match &p.run {
            Some(r) => Some(r.limits()?),
            None => None,
        },
        only: None,
    })
}

pub fn run(cmd: LanguageCmd, who: &Who) -> Res {
    match cmd {
        LanguageCmd::List { json } => {
            let all = here(who)?.list()?;
            if json {
                println!("{}", json!({ "servers": all }));
                return Ok(ExitCode::SUCCESS);
            }
            for s in &all {
                let word = |k: &str| clean_line(s[k].as_str().unwrap_or_default());
                let state = match (s["path"].is_null(), s["on"] == true) {
                    (true, _) => format!("not installed; {}", word("get")),
                    (false, true) if s["sandbox"] == true => "on, in the sandbox".into(),
                    (false, true) => "on".into(),
                    (false, false) => format!("off; `sc language on {}`", word("name")),
                };
                println!("{:<14} {:<26} {state}", word("name"), word("about"));
            }
        }
        LanguageCmd::On { name, outside, yes } => {
            let at = here(who)?;
            let all = at.list()?;
            let s = all.iter().find(|s| s["name"] == name.as_str());
            let seen = s.and_then(|s| s["path"].as_str()).map(String::from);
            let q = s.and_then(|s| {
                let without = s["outside"].as_array().filter(|_| outside);
                without.or(s["question"].as_array())
            });
            for l in q.into_iter().flatten() {
                println!("{}", l.as_str().unwrap_or_default());
            }
            // An agent is refused whatever it says.
            if seen.is_some() && !yes && at.whose.by.agent.is_none() && at.run.is_none() {
                if !std::io::stdin().is_terminal() {
                    return Err("nobody is here to say yes: add --yes when you mean it".into());
                }
                print!("Type yes to start it: ");
                std::io::stdout().flush()?;
                let mut said = String::new();
                std::io::stdin().lock().take(100).read_line(&mut said)?;
                if !said.trim().eq_ignore_ascii_case("yes") {
                    println!("It stays off.");
                    return Ok(ExitCode::from(1));
                }
            }
            language::allow(&at, &name, seen.as_deref(), outside)?;
            println!("{name} is on for this project. `sc language off {name}` turns it off.");
        }
        LanguageCmd::Off { name } => {
            let was = language::forbid(&here(who)?, &name)?;
            println!("{name} is off{}.", if was { "" } else { " already" });
        }
        LanguageCmd::Errors {
            files,
            seconds,
            json,
        } => return errors(here(who)?, &files, seconds, json),
        LanguageCmd::Hover { spot } => return ask(here(who)?, "hover", &spot),
        LanguageCmd::Definition { spot } => return ask(here(who)?, "definition", &spot),
        LanguageCmd::Complete { spot } => return ask(here(who)?, "complete", &spot),
        LanguageCmd::Serve => serve(here(who)?)?,
        LanguageCmd::Guard { mark } => {
            sc::running::stand_guard(MARK, &mark, std::io::stdin());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn serve(at: At) -> Res<()> {
    let out = std::io::stdout();
    let mut help = Help::new(at, move |v: Value| {
        let mut out = out.lock();
        // Whoever reads it is gone: its input ends too, which ends this.
        let _ = writeln!(out, "{v}").and_then(|()| out.flush());
    })?;
    sc::started::stand_aside()?;
    let door = help.door();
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
            // One that does not parse is answered as nothing to do.
            let v = serde_json::from_slice(&line).unwrap_or(json!({}));
            if door.send(Heard::Asked(v)).is_err() {
                return;
            }
        }
    });
    help.serve();
    Ok(())
}

/// Servers that stay while a program asks one thing after another.
pub struct Asker {
    door: SyncSender<Heard>,
    from: Receiver<Value>,
    works: Option<JoinHandle<()>>,
    n: u64,
    /// Whoever asks does not wait any more.
    ending: Arc<AtomicBool>,
}

impl Asker {
    pub fn new(at: At, ending: Arc<AtomicBool>) -> Res<Asker> {
        let (tx, from) = channel();
        let (ready, door) = channel();
        let works = std::thread::spawn(move || {
            let out = move |v: Value| {
                if !v["id"].is_null() {
                    let _ = tx.send(v);
                }
            };
            match Help::new(at, out) {
                Err(e) => drop(ready.send(Err(e.to_string()))),
                Ok(mut h) => {
                    let _ = ready.send(Ok(h.door()));
                    h.serve();
                }
            }
        });
        Ok(Asker {
            door: door.recv()??,
            from,
            works: Some(works),
            n: 0,
            ending,
        })
    }

    pub fn ask(&mut self, what: &str, mut v: Value) -> Res<Value> {
        self.n += 1;
        v["id"] = json!(self.n);
        v["do"] = what.into();
        self.door.send(Heard::Asked(v))?;
        loop {
            // Every question gets an answer: each has a limit of its own.
            let a = match self.from.recv_timeout(Duration::from_millis(200)) {
                Ok(a) => a,
                Err(RecvTimeoutError::Timeout) if !self.ending.load(SeqCst) => continue,
                Err(e) => return Err(e.into()),
            };
            if a["id"] == self.n {
                return match a["error"].as_str() {
                    Some(e) => Err(e.into()),
                    None => Ok(a),
                };
            }
        }
    }

    /// Opens a file as it is on the disk, and waits until its server knows
    /// it. Gives its errors, and whether that is all of them.
    pub fn look(&mut self, root: &Path, path: &str, seconds: u64) -> Res<(files::Text, Value)> {
        let t = files::read(root, path, 1, usize::MAX)?;
        self.ask("disk", json!({}))?;
        let a = self.ask("open", json!({ "path": t.path, "text": t.text }))?;
        if a["server"].is_null() {
            return Err(no_server(&t.path, &a).into());
        }
        self.ask("saved", json!({ "path": t.path }))?;
        let v = self.ask("settle", json!({ "path": t.path, "seconds": seconds }))?;
        match v["why"].as_str() {
            Some(why) => Err(why.into()),
            None => Ok((t, v)),
        }
    }
}

impl Drop for Asker {
    fn drop(&mut self) {
        let _ = self.door.send(Heard::Gone);
        if let Some(w) = self.works.take() {
            let _ = w.join();
        }
    }
}

fn no_server(path: &str, a: &Value) -> String {
    a["why"].as_str().map_or_else(
        || format!("no language server is known for {}", clean_line(path)),
        String::from,
    )
}

/// One error a line, as compilers write them.
pub fn error_lines(path: &str, errors: &Value) -> Vec<String> {
    let mut v = vec![];
    for e in errors.as_array().into_iter().flatten() {
        let word = |k: &str| e[k].as_str().unwrap_or_default();
        let more = format!("{} {}", word("source"), word("code"));
        let more = more.trim();
        v.push(format!(
            "{}:{}:{}: {}: {}{}",
            clean_line(path),
            e["from"][0],
            e["from"][1],
            word("kind"),
            word("text").replace('\n', "\n    "),
            if more.is_empty() {
                String::new()
            } else {
                format!(" [{more}]")
            }
        ));
    }
    v
}

/// An answer about a place, for reading. Empty: there is nothing.
pub fn answer_text(a: &Value) -> String {
    let list = |k: &str| a[k].as_array().cloned().unwrap_or_default();
    let mut s = String::new();
    for p in list("parts") {
        s += p["text"].as_str().unwrap_or_default();
        s += "\n\n";
    }
    for p in list("places") {
        let path = clean_line(p["path"].as_str().unwrap_or_default());
        s += &format!("{path}:{}:{}\n", p["from"][0], p["from"][1]);
    }
    for i in list("items") {
        let word = |k: &str| i[k].as_str().unwrap_or_default();
        let line = format!(
            "{:<30} {:<12} {}",
            word("label"),
            word("kind"),
            word("detail")
        );
        s += line.trim_end();
        s.push('\n');
    }
    s
}

/// The column where `name` is in line `line` of `text`, or where it ends.
pub fn column_of(text: &str, line: u64, name: &str, end: bool) -> Res<u64> {
    let l = text.split('\n').nth((line as usize).wrapping_sub(1));
    let l = l.ok_or_else(|| format!("there is no line {line}"))?;
    let i = l
        .find(name)
        .ok_or_else(|| format!("line {line} does not hold {:?}", clean_line(name)))?;
    let i = if end { i + name.len() } else { i };
    Ok(l[..i].encode_utf16().count() as u64 + 1)
}

type Said = Rc<RefCell<Vec<Value>>>;

/// Help for a command that asks once: what is said is kept.
fn once(at: At) -> Res<(Help<'static>, Said)> {
    let said = Said::default();
    let to = said.clone();
    let help = Help::new(at, move |v| {
        // Errors are asked for at the end; a list of states is enough here.
        if v["event"] != "errors" {
            to.borrow_mut().push(v);
        }
    })?;
    Ok((help, said))
}

/// Opens `path` as it is on the disk. The answer says which server it has.
fn open(help: &mut Help, said: &Said, at: &At, path: &str) -> Res<String> {
    let t = files::read(&at.work, path, 1, usize::MAX)?;
    help.asked(&json!({ "id": "open", "do": "open", "path": t.path, "text": t.text }));
    let said = said.borrow();
    let a = said.iter().rev().find(|v| v["id"] == "open");
    let a = a.ok_or("no answer")?;
    if let Some(e) = a["error"].as_str() {
        return Err(e.into());
    }
    if a["server"].is_null() {
        return Err(no_server(&t.path, a).into());
    }
    // It may not start, for a reason that a person can do something about.
    let off = said
        .iter()
        .rev()
        .find(|v| v["event"] == "server" && matches!(v["state"].as_str(), Some("off" | "ended")));
    if let Some(why) = off.and_then(|v| v["why"].as_str()) {
        return Err(why.into());
    }
    Ok(t.path)
}

fn errors(at: At, files: &[String], seconds: u64, json: bool) -> Res {
    let (mut help, said) = once(at.clone())?;
    let mut paths = vec![];
    for f in files {
        paths.push(open(&mut help, &said, &at, f)?);
    }
    let all = paths.clone();
    let limit = Duration::from_secs(seconds.clamp(1, 3600));
    let done = help.until(limit, |h| all.iter().all(|p| h.settled(p)));
    let trouble = paths.iter().find_map(|p| help.trouble(p));
    let found: Vec<(String, Vec<Value>)> = paths
        .iter()
        .map(|p| {
            let v = help.errors().get(p).and_then(Value::as_array).cloned();
            (p.clone(), v.unwrap_or_default())
        })
        .collect();
    help.end();
    if let Some(t) = trouble {
        return Err(t.into());
    }
    let wrong = found
        .iter()
        .any(|(_, v)| v.iter().any(|e| e["kind"] == "error"));
    if json {
        let files: Vec<Value> = found
            .iter()
            .map(|(p, v)| json!({ "path": p, "errors": v }))
            .collect();
        println!("{}", json!({ "files": files, "complete": done }));
    } else {
        for (p, v) in &found {
            for l in error_lines(p, &json!(v)) {
                println!("{l}");
            }
        }
        if found.iter().all(|(_, v)| v.is_empty()) {
            println!("nothing found");
        }
    }
    if !done {
        eprintln!(
            "sc: the server was still working after {seconds} seconds, so there may be more (--seconds)"
        );
        return Ok(ExitCode::from(2));
    }
    Ok(ExitCode::from(u8::from(wrong)))
}

/// `FILE:LINE:COLUMN` as a file, and a line and a column if they are there.
fn parts(place: &str) -> Res<(String, u64, Option<u64>)> {
    let bad = || format!("{:?} is not FILE:LINE:COLUMN", clean_line(place));
    let (rest, last) = place.rsplit_once(':').ok_or_else(bad)?;
    let last: u64 = last.parse().map_err(|_| bad())?;
    if let Some((file, line)) = rest.rsplit_once(':')
        && let Ok(line) = line.parse::<u64>()
    {
        return Ok((file.into(), line, Some(last)));
    }
    Ok((rest.into(), last, None))
}

fn ask(at: At, what: &str, spot: &Spot) -> Res {
    let (file, line, column) = parts(&spot.place)?;
    let text = files::read(&at.work, &file, 1, usize::MAX)?.text;
    if line == 0 || text.split('\n').nth(line as usize - 1).is_none() {
        return Err(format!("{} has no line {line}", clean_line(&file)).into());
    }
    let column = match (&spot.at, column) {
        // Behind it, where something is to be completed.
        (Some(s), _) => column_of(&text, line, s, what == "complete")?,
        (None, Some(c)) => c,
        (None, None) => return Err("say the column too, or --at with the name".into()),
    };
    let (mut help, said) = once(at.clone())?;
    let path = open(&mut help, &said, &at, &file)?;
    let limit = Duration::from_secs(spot.seconds.clamp(1, 3600));
    // One that has not read the project yet knows nothing of it.
    help.until(limit, |h| h.settled(&path));
    if let Some(t) = help.trouble(&path) {
        return Err(t.into());
    }
    let mut answer = Value::Null;
    for _ in 0..3 {
        help.asked(&json!({ "id": "q", "do": what, "path": path, "line": line, "column": column }));
        let s = said.clone();
        help.until(limit, |_| s.borrow().iter().any(|v| v["id"] == "q"));
        let mut all = said.borrow_mut();
        let i = all.iter().position(|v| v["id"] == "q");
        answer = i.map_or(Value::Null, |i| all.remove(i));
        if answer["again"] != true {
            break;
        }
    }
    help.end();
    if let Some(e) = answer["error"].as_str() {
        return Err(e.into());
    }
    if spot.json {
        answer.as_object_mut().map(|o| o.remove("id"));
        println!("{answer}");
        return Ok(ExitCode::SUCCESS);
    }
    let s = answer_text(&answer);
    if s.is_empty() {
        println!("nothing found");
        return Ok(ExitCode::from(1));
    }
    print!("{s}");
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::parts;

    #[test]
    fn a_place_is_a_file_a_line_and_maybe_a_column() {
        let of = |s: &str| parts(s).ok();
        assert_eq!(of("a.rs:3:7"), Some(("a.rs".into(), 3, Some(7))));
        assert_eq!(of("a.rs:3"), Some(("a.rs".into(), 3, None)));
        assert_eq!(of("a.rs"), None);
        assert_eq!(of("a.rs:x"), None);
    }
}
