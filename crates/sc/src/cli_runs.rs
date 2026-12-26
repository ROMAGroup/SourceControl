//! `sc agent ... --on HOST`: runs on a runner of a host, over its sign-in
//! (docs/runs.md). The agent's harness is here, its tools are there.

use crate::cli_agent::{Res, note};
use crate::mcp::{Far, Shape};
use sc::access::clean_line;
use sc::host::HostError;
use sc::remote::{RemoteError, SCHEME};
use sc::repo::{Repo, utc_time};
use sc::runner::{self, Line};
use sc::sync::{Ask, FaultKind, NOTED, RunIs, RunNotes, RunSaid, RunWish, SAID};
use sc::web;
use serde_json::{Value, json};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

type Of<T> = Result<T, Box<dyn std::error::Error>>;

/// How long the host may be away before a harness hears of it. The run goes on
/// there meanwhile.
const AWAY: Duration = Duration::from_secs(600);

/// `HOST`, or `HOST/REPOSITORY`. Without the second: the one that this
/// working copy came from.
fn place(on: &str) -> Of<(String, String)> {
    if let Some((h, r)) = on.split_once('/') {
        return Ok((h.into(), r.into()));
    }
    let here = std::env::current_dir()
        .ok()
        .and_then(|d| Repo::discover(&d).ok()?.host_remote());
    let start = format!("{SCHEME}{on}/");
    match here.as_deref().and_then(|u| u.strip_prefix(&start)) {
        Some(r) => Ok((on.into(), r.into())),
        None => Err(format!(
            "which repository on {on}? Name it (--on {on}/NAME), or start this in a copy of it"
        )
        .into()),
    }
}

fn number(run: &str) -> Of<i64> {
    let n = run.parse().ok().filter(|n| *n > 0);
    n.ok_or_else(|| format!("{run:?} is not the number of a run on a host").into())
}

/// Asks, for as long as [`AWAY`] while the host cannot be reached.
fn ask<T: sc::heard::Answer>(l: &mut Line, a: &Ask) -> Result<T, RemoteError> {
    let until = Instant::now() + AWAY;
    l.ask_on(a, || Instant::now() < until)
}

fn only_host(on: &str) -> &str {
    on.split_once('/').map_or(on, |(h, _)| h)
}

fn shown(r: &RunIs) -> String {
    let mut s = format!(
        "run {} in {}: {}",
        r.run,
        clean_line(&r.repository),
        clean_line(&r.state)
    );
    if let Some(w) = &r.runner {
        s += &format!(" on {}", clean_line(w));
    }
    s += &format!("\n  asked for  {}", utc_time(ms(r.asked)));
    if let Some(u) = r.until.filter(|_| r.state != "over") {
        s += &format!("\n  until      {} at the latest", utc_time(ms(u)));
    }
    s += &format!("\n  its work   goes to {}", clean_line(&r.branch));
    if let Some(w) = &r.why {
        s += &format!("\n  why        {}", clean_line(w));
    }
    if let Some(e) = &r.end {
        s += &format!("\n\n{}. {}", clean_line(&e.outcome), e.words);
    }
    s
}

fn ms(t: i64) -> u64 {
    u64::try_from(t / 1000).unwrap_or(0)
}

/// Starts a run, and waits until its tools are there.
pub fn open(on: &str, wish: RunWish, json: bool) -> Res {
    let (host, repository) = place(on)?;
    let mut l = Line::to(&host)?;
    let start = Ask::RunStart {
        repository,
        attempt: runner::attempt()?,
        wish: wish.clone(),
    };
    let mut r: RunIs = ask(&mut l, &start)?;
    let mut said = String::new();
    while r.facts.is_none() && r.state != "over" {
        if r.state != said {
            note(&format!("  run {}: {}", r.run, clean_line(&r.state)));
            said = r.state.clone();
        }
        std::thread::sleep(Duration::from_millis(500));
        r = ask(&mut l, &Ask::RunLook { run: r.run })?;
    }
    // In our words and the person's: nobody there says what this agent is told.
    let facts = r.facts.as_deref().unwrap_or("");
    let b = sc::agent::briefing_there(&wish.task, &clean_line(&r.branch), wish.confined, facts);
    if json {
        let mut v = serde_json::to_value(&r)?;
        if r.state != "over" {
            v["briefing"] = b.into();
        }
        println!("{v}");
    } else if r.state != "over" {
        println!(
            "opened run {n} on {host}\nTools for your harness:  sc agent mcp --on {host} --run {n}\nOr one at a time:        sc agent tool --on {host} --run {n} NAME '{{...}}'\nEnd it yourself:         sc agent stop --on {host} {n}\n\nWhat to tell the agent:\n{}",
            b,
            n = r.run,
        );
    }
    if r.state == "over" {
        if !json {
            println!("{}", shown(&r));
        }
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

pub fn list(on: &str, json: bool) -> Res {
    let v: Vec<RunIs> = ask(&mut Line::to(only_host(on))?, &Ask::Runs {})?;
    if json {
        println!("{}", serde_json::to_string(&v)?);
    } else if v.is_empty() {
        println!("you have no runs there (`sc agent open --on {on} \"...\"`)");
    }
    for r in v.iter().filter(|_| !json) {
        println!(
            "{:<6} {}  {:<9} {:<24} {}",
            r.run,
            utc_time(ms(r.asked)),
            clean_line(&r.state),
            clean_line(&r.repository),
            clean_line(r.why.as_deref().unwrap_or(""))
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn show_one(r: &RunIs, json: bool) -> Res {
    match json {
        true => println!("{}", serde_json::to_string(r)?),
        false => println!("{}", shown(r)),
    }
    Ok(ExitCode::SUCCESS)
}

pub fn show(on: &str, run: &str, json: bool) -> Res {
    let run = number(run)?;
    let r = ask(&mut Line::to(only_host(on))?, &Ask::RunLook { run })?;
    show_one(&r, json)
}

/// All of a run's transcript that there is now.
fn read(l: &mut Line, run: i64) -> Result<String, RemoteError> {
    let mut all = String::new();
    let mut again = 0;
    loop {
        let from = all.len() as u64;
        match ask::<RunNotes>(l, &Ask::RunRead { run, from }) {
            Ok(n) => {
                all += &n.text;
                let done = all.len() as u64 >= n.total || all.len() > NOTED;
                if done || n.text.is_empty() {
                    return Ok(all);
                }
            }
            // Something in it was hidden since the piece before.
            Err(RemoteError::Host(HostError::Fault(f)))
                if f.kind == FaultKind::Refused && from > 0 && again < 10 =>
            {
                (again, all) = (again + 1, String::new());
            }
            Err(e) => return Err(e),
        }
    }
}

/// Takes what acts on a terminal out of every text in `v`.
fn clean(v: &mut Value) {
    match v {
        Value::String(s) => *s = web::clean_text(s),
        Value::Array(a) => a.iter_mut().for_each(clean),
        Value::Object(o) => {
            let all = std::mem::take(o).into_iter();
            *o = all
                .map(|(k, mut x)| {
                    clean(&mut x);
                    (clean_line(&k), x)
                })
                .collect();
        }
        _ => {}
    }
}

/// One line of a transcript for reading: when, which tool, what it was asked
/// and what it answered.
fn noted(v: &Value) -> String {
    if v["cut"] == true {
        return "[it is longer: the rest was not kept]\n".into();
    }
    let word = |k: &str| clean_line(v[k].as_str().unwrap_or_default());
    let in_ = |t: &str| t.trim_end().replace('\n', "\n    ");
    let mut s = format!(
        "{}  {}{}\n",
        utc_time(v["time"].as_u64().unwrap_or(0)),
        word("tool"),
        if v["ok"] == false { "  FAILED" } else { "" }
    );
    match &v["asked"] {
        Value::Object(o) => {
            for (k, x) in o {
                let x = x.as_str().map_or_else(|| x.to_string(), String::from);
                s += &format!("  {}: {}\n", k, in_(&x));
            }
        }
        Value::Null => {}
        x => s += &format!("  {}\n", in_(x.as_str().unwrap_or(&x.to_string()))),
    }
    s + &format!("  ->  {}\n", in_(v["answer"].as_str().unwrap_or_default()))
}

/// Prints the transcript of a run: what others wrote, as its tools' answers
/// are (T469).
pub fn transcript(on: &str, run: &str, json: bool) -> Res {
    let run = number(run)?;
    let all = read(&mut Line::to(only_host(on))?, run)?;
    let lines = all.lines().filter_map(|l| serde_json::from_str(l).ok());
    let mut lines: Vec<Value> = lines.filter(Value::is_object).collect();
    lines.iter_mut().for_each(clean);
    if json {
        lines.iter().for_each(|v| println!("{v}"));
        return Ok(ExitCode::SUCCESS);
    }
    let text = match lines.is_empty() {
        true => "nothing was asked of its tools, or it is no longer kept\n".into(),
        false => lines.iter().map(noted).collect::<Vec<_>>().join("\n"),
    };
    match std::io::stdout().is_terminal() {
        true => print!("{text}"),
        // Whoever reads this may be an agent.
        false => println!(
            "{}",
            web::for_agent("the computer that this run is on", &text)
        ),
    }
    Ok(ExitCode::SUCCESS)
}

/// Ends a run, and waits until its work is home.
pub fn stop(on: &str, run: &str, discard: bool, json: bool) -> Res {
    let run = number(run)?;
    let mut l = Line::to(only_host(on))?;
    let mut r: RunIs = ask(&mut l, &Ask::RunStop { run, discard })?;
    while r.state != "over" {
        std::thread::sleep(Duration::from_millis(500));
        r = ask(&mut l, &Ask::RunLook { run })?;
    }
    show_one(&r, json)
}

/// The way to the tools of one run there, for one harness.
struct Tools {
    line: Line,
    run: i64,
}

impl Tools {
    /// With what the host says of the run.
    fn of(on: &str, run: Option<&str>) -> Of<(Tools, RunIs)> {
        let run = number(run.ok_or("with --on, --run names the run")?)?;
        let mut line = Line::to(only_host(on))?;
        let until = Instant::now() + AWAY;
        loop {
            let r: RunIs = ask(&mut line, &Ask::RunLook { run })?;
            if r.state == "over" || Instant::now() > until {
                return Err(shown(&r).into());
            }
            if r.said.is_some() {
                return Ok((Tools { line, run }, r));
            }
            // It begins, or the host was away and its runner will be back.
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    /// The answer to message `n`.
    fn say(&mut self, n: u64, text: String) -> Of<String> {
        let run = self.run;
        let a = Ask::RunAsk { run, n, text };
        let mut until = Instant::now() + AWAY;
        loop {
            let r = self.line.ask_on::<RunSaid>(&a, || Instant::now() < until);
            match r {
                Ok(RunSaid { text: Some(t) }) => return Ok(t),
                // It works on it.
                Ok(RunSaid { text: None }) => until = Instant::now() + AWAY,
                Err(RemoteError::Host(HostError::Fault(f))) if f.kind == FaultKind::Refused => {
                    // `finish` ends the run: what came of it is its answer.
                    let r: RunIs = ask(&mut self.line, &Ask::RunLook { run })?;
                    return match (r.state.as_str(), &r.end) {
                        ("over", Some(e)) => {
                            let well = matches!(e.outcome.as_str(), "done" | "no changes");
                            Ok(answer(n, &e.words, !well))
                        }
                        ("over", None) => Ok(answer(n, &shown(&r), true)),
                        _ => Err(f.message.into()),
                    };
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// The answer of a tool to message `n`, saying `text`.
fn answer(n: u64, text: &str, bad: bool) -> String {
    json!({
        "jsonrpc": "2.0", "id": n,
        "result": { "content": [{ "type": "text", "text": text }], "isError": bad },
    })
    .to_string()
}

/// Does `f` with the tools of run `run` on `on`.
fn with_tools<T>(
    on: &str,
    run: Option<&str>,
    mark: bool,
    f: impl FnOnce(&mut Far, i64) -> Of<T>,
) -> Of<T> {
    let (mut t, r) = Tools::of(on, run)?;
    let run = t.run;
    let mut far = Far {
        shape: Shape::there(r.confined, r.web.as_deref(), r.github.as_deref(), &r.more),
        said: r.said.unwrap_or(0),
        mark,
        call: &mut |n, text| t.say(n, text),
    };
    f(&mut far, run)
}

/// [`crate::mcp::serve`] for a run there.
pub fn serve(on: &str, run: Option<&str>) -> Res {
    with_tools(on, run, true, |far, run| {
        // A run ends when its harness is gone; one that thinks for an hour is
        // not, and this program is there as long as it is.
        let host = only_host(on).to_string();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(60));
                let here = Line::to(&host).and_then(|mut l| l.ask::<RunIs>(&Ask::RunLook { run }));
                if here.is_ok_and(|r| r.state == "over") {
                    return;
                }
            }
        });
        let mut from = std::io::stdin().lock();
        let mut to = std::io::stdout().lock();
        loop {
            let mut line = Vec::new();
            if (&mut from).take(LINE).read_until(b'\n', &mut line)? == 0 {
                return Ok(ExitCode::SUCCESS);
            }
            if line.trim_ascii().is_empty() {
                continue;
            }
            let a = if line.len() as u64 == LINE {
                // The rest of it, too.
                while !line.ends_with(b"\n") {
                    line.clear();
                    if (&mut from).take(LINE).read_until(b'\n', &mut line)? == 0 {
                        break;
                    }
                }
                Some(json!({"jsonrpc": "2.0", "id": null, "error":
                    {"code": -32600, "message": "this message is too long"}}))
            } else {
                far.line(&line)?
            };
            if let Some(a) = a {
                writeln!(to, "{a}")?;
                to.flush()?;
            }
        }
    })
}

/// Longest line of the harness: some calls of tools at once.
const LINE: u64 = 4 << 20;

/// [`crate::mcp::one`] for a run there.
pub fn one(on: &str, run: Option<&str>, name: Option<&str>, args: &str) -> Res {
    let args: Value = match args {
        "-" => {
            let mut s = String::new();
            std::io::stdin().take(SAID as u64).read_to_string(&mut s)?;
            serde_json::from_str(&s)?
        }
        a => serde_json::from_str(a)?,
    };
    // Whoever looks at a terminal is a person. All others may be an agent.
    let mark = !std::io::stdout().is_terminal();
    with_tools(on, run, mark, |far, _| {
        let Some(name) = name else {
            crate::mcp::print_tools(&far.tools());
            return Ok(ExitCode::SUCCESS);
        };
        let (text, bad) = far.tool(name, &args)?;
        println!("{text}");
        Ok(ExitCode::from(u8::from(bad)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T613: a transcript is what a stranger's computer says: nothing in it acts
    /// on a terminal or makes a line that looks like ours, whatever its fields.
    #[test]
    fn t613_a_transcript_shows_text_and_nothing_else() {
        let evil = "a\u{1b}[2Jb\u{9b}1m\u{202e}\n2026-01-01 00:00 UTC  run\nx";
        let v = json!({
            "time": 1, "tool": evil, "ok": true, "answer": evil,
            "asked": { "command": evil, evil: [evil] },
        });
        for v in [v, json!({ "asked": evil }), json!({ "asked": [evil] })] {
            let mut v = v;
            clean(&mut v);
            let (text, json) = (noted(&v), v.to_string());
            for bad in ['\u{1b}', '\u{9b}', '\u{202e}'] {
                assert!(!text.contains(bad) && !json.contains(bad), "{text:?}");
            }
            let own = text.lines().filter(|l| !l.starts_with(' ')).count();
            assert_eq!(own, 1, "{text}");
        }
        assert!(noted(&json!({ "cut": true })).contains("not kept"));
        // Not what it should be, and still no reason to stop.
        noted(&json!({ "time": "x", "tool": 1, "asked": 1, "answer": [] }));
    }
}
