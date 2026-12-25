//! `sc env`, `sc settings`, and the commands that build and test a project
//! (docs/environment.md). Exit codes: 0 fine, 1 the command failed, 2 usage
//! or setup; `sc exec` ends with the command's own code.

use crate::cli_repo::Who;
use clap::Subcommand;
use sc::access::clean_line;
use sc::agent;
use sc::env::{self, Change, Kind, Local, Project, Whose};
use sc::hide::Hide;
use sc::jobs::{self, Job, Spec, State};
use sc::repo::{By, Repo, utc_time};
use serde_json::{Value, json};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

type Res<T = ExitCode> = Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum EnvCmd {
    /// Show it: commands, variables, which secrets are set, settings.
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Write what was worked out from the files here into `.sc-env`, to
    /// change it.
    Init,
    /// Set a variable: for everyone (in `.sc-env`), or with --here on this
    /// computer only.
    Set {
        /// NAME=VALUE.
        #[arg(required = true)]
        vars: Vec<String>,
        #[arg(long)]
        here: bool,
    },
    /// Take a variable away.
    Unset {
        name: String,
        #[arg(long)]
        here: bool,
    },
    /// Keep the value of a secret on this computer, read from standard
    /// input. Commands get it as a variable; it is hidden in what they print
    /// and refused in commits.
    Secret {
        name: String,
        /// Delete it instead.
        #[arg(long)]
        remove: bool,
    },
    /// Put a line into `.sc-env`, in place of the one it changes: `test
    /// cargo test`, `task lint cargo clippy`, `setup npm ci`, `path bin`,
    /// `secret API_KEY`, `cache build`.
    Put {
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        line: Vec<String>,
    },
    /// Take a line out of `.sc-env`: `test`, `task lint`, `setup npm ci`.
    Drop {
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        line: Vec<String>,
    },
    /// What was changed on this computer, by whom, newest first.
    Changes {
        #[arg(long)]
        json: bool,
    },
    /// Take back a change made on this computer (default: the newest).
    Undo { id: Option<u64> },
}

#[derive(Subcommand)]
pub enum SettingsCmd {
    /// Every setting, and what it is.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Change one, on this computer, for this project.
    Set { name: String, value: String },
    /// Back to how it comes.
    Reset { name: String },
}

#[derive(Subcommand)]
pub enum JobsCmd {
    /// The newest commands of this project and its agents.
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// One of them, with what it printed.
    Show {
        id: String,
        /// Go on showing it until it ends.
        #[arg(long)]
        follow: bool,
        /// From this byte of its log on (default: its end).
        #[arg(long)]
        from: Option<u64>,
        /// At most this many bytes of its log.
        #[arg(long, default_value_t = 64 << 10)]
        max: usize,
        #[arg(long)]
        json: bool,
    },
    /// End one.
    Stop {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Watches over a job in the background. `sc` starts this itself.
    #[command(hide = true)]
    WatchOver { id: String },
    /// Waits for the `sc` that runs a command, to end the command should
    /// that one be stopped. `sc` starts this itself.
    #[command(hide = true)]
    Guard { id: String },
    /// Starts an agent's command inside its sandbox. `sc` starts this
    /// itself.
    #[command(hide = true)]
    Inside,
}

#[derive(clap::Args)]
pub struct RunArgs {
    /// Start it in the background and return at once.
    #[arg(long)]
    pub detach: bool,
    /// Print the job's record at the end, and not what it prints.
    #[arg(long)]
    pub json: bool,
    /// Stop it after this many seconds.
    #[arg(long)]
    pub seconds: Option<f64>,
}

/// Which project's environment counts here, and where work is done: in an
/// agent's copy it is the one of the project the copy was made of.
pub struct Place {
    pub root: PathBuf,
    pub work: PathBuf,
    pub run: Option<agent::Run>,
}

impl Place {
    pub fn at(work: &Path) -> Res<Place> {
        let (run, whole) = agent::run_at(work).map_or((None, false), |(r, w)| (Some(r), w));
        if run.as_ref().is_some_and(|r| !r.shell) {
            return Err(
                "this agent's run is confined: it runs no commands and changes no settings".into(),
            );
        }
        Ok(Place {
            root: run
                .as_ref()
                .filter(|_| whole)
                .map_or_else(|| work.to_path_buf(), |r| r.repo.clone()),
            work: work.to_path_buf(),
            run,
        })
    }

    pub fn here() -> Res<Place> {
        Place::at(Repo::discover(&std::env::current_dir()?)?.root())
    }

    pub fn whose(&self, who: &Who) -> Whose {
        Whose {
            by: who.by(),
            run: self.run.as_ref().map(|r| r.id.clone()),
        }
    }

    /// `command` as a job here.
    pub fn spec(&self, who: &Who, name: &str, command: String, limit: Option<f64>) -> Res<Spec> {
        self.spec_by(&who.by(), name, command, limit)
    }

    pub fn spec_by(&self, by: &By, name: &str, command: String, limit: Option<f64>) -> Res<Spec> {
        let base = match &self.run {
            Some(r) => Some(agent::base_of(&r.id)?).filter(|p| p.exists()),
            None => None,
        };
        let limit = match limit {
            Some(s) if s > 0.0 && s < 1e9 => Some(Duration::from_secs_f64(s)),
            Some(_) => return Err("--seconds takes a number above 0".into()),
            None => None,
        };
        Ok(Spec {
            name: name.into(),
            command,
            root: self.root.clone(),
            work: self.work.clone(),
            by: by.clone(),
            run: self.run.as_ref().map(|r| r.id.clone()),
            base,
            limits: match &self.run {
                Some(r) => r.limits()?,
                None => None,
            },
            limit,
            // Used where a person sits, never by the tools of an agent.
            typed: true,
            ..Spec::default()
        })
    }
}

/// Everything about an environment but the values of secrets.
pub fn env_json(at: &Place) -> Res<Value> {
    let p = Project::load(&at.work)?;
    let l = Local::load(&at.root)?;
    let v = env::vars(&p, &l, &at.work, std::env::vars_os().collect());
    let agents = l.agents(None);
    let secrets: Vec<Value> = p
        .secrets
        .iter()
        .chain(l.secrets.keys().filter(|k| !p.secrets.contains(k)))
        .map(|n| {
            json!({ "name": n, "set": l.secrets.contains_key(n), "needed": p.secrets.contains(n) })
        })
        .collect();
    Ok(json!({
        "file": at.work.join(env::ENV_FILE).is_file(),
        "setup": p.setup, "tasks": p.tasks, "off": p.off, "guessed": p.guessed,
        "paths": p.paths, "cache": p.cache,
        "vars": p.vars.iter().map(|(k, v)| json!({"name": k, "value": v})).collect::<Vec<_>>(),
        "here": l.vars.iter().map(|(k, v)| json!({
            "name": k, "value": v, "by_agent": agents.contains(&(env::Kind::Var, k.clone())),
        })).collect::<Vec<_>>(),
        "secrets": secrets, "missing": v.missing, "cores": l.cores(),
        "settings": settings_json(&l),
    }))
}

pub fn settings_json(l: &Local) -> Value {
    env::SETTINGS
        .iter()
        .map(|s| {
            json!({
                "name": s.name, "value": l.setting(s.name), "default": s.default,
                "changed": l.settings.contains_key(s.name), "about": s.about,
                "choices": s.choices,
            })
        })
        .collect()
}

/// The same in words.
pub fn env_text(at: &Place) -> Res<String> {
    let p = Project::load(&at.work)?;
    let l = Local::load(&at.root)?;
    let mut s = String::new();
    let agents = l.agents(None);
    let by_agent = |k: env::Kind, n: &str| {
        if agents.iter().any(|(a, b)| *a == k && b == n) {
            ", by an agent: your own commands do not get it until you set it too"
        } else {
            ""
        }
    };
    let guessed = |n: &str| {
        if p.guessed.iter().any(|g| g == n) {
            "   (worked out from the files here)"
        } else {
            ""
        }
    };
    for c in &p.setup {
        s.push_str(&format!("setup    {}{}\n", clean_line(c), guessed("setup")));
    }
    for (n, c) in &p.tasks {
        s.push_str(&format!("{n:<8} {}{}\n", clean_line(c), guessed(n)));
    }
    for n in &p.off {
        s.push_str(&format!("{n:<8} off\n"));
    }
    if p.tasks.is_empty() {
        s.push_str("There is no build or test command yet: `sc env put test COMMAND`\n");
    }
    for d in &p.paths {
        s.push_str(&format!("path     {d}\n"));
    }
    for (k, v) in &p.vars {
        s.push_str(&format!("var      {k}={}\n", clean_line(v)));
    }
    for (k, v) in &l.vars {
        s.push_str(&format!(
            "var      {k}={}   (on this computer{})\n",
            clean_line(v),
            by_agent(env::Kind::Var, k)
        ));
    }
    for n in &p.secrets {
        s.push_str(&format!(
            "secret   {n}   ({})\n",
            if l.secrets.contains_key(n) {
                "set"
            } else {
                "NOT SET here: `sc env secret` keeps it"
            }
        ));
    }
    for n in l.secrets.keys().filter(|n| !p.secrets.contains(n)) {
        s.push_str(&format!(
            "secret   {n}   (set{})\n",
            by_agent(env::Kind::Secret, n)
        ));
    }
    s.push_str(&format!("cores    {}\n", l.cores()));
    for (k, v) in &l.settings {
        s.push_str(&format!("setting  {k} {v}\n"));
    }
    Ok(s)
}

/// Refuses a commit whose public files, or message, hold a secret kept for
/// this project.
pub fn no_leaks(r: &Repo, message: &str) -> Res<()> {
    // A run that is confined has no secrets, and its copy commits nothing.
    let Ok(at) = Place::at(r.root()) else {
        return Ok(());
    };
    let l = Local::load(&at.root)?;
    if l.secrets.is_empty() {
        return Ok(());
    }
    let hide = Hide::new(l.secrets.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    if let Some(n) = hide.find_in(message.as_bytes())? {
        return Err(format!("nothing was committed: the message holds the value of {n}").into());
    }
    env::no_leaks(r.root(), &r.status()?, &l.secrets)?;
    Ok(())
}

fn who_did(c: &Change) -> String {
    let person = clean_line(c.person.as_deref().unwrap_or("someone"));
    match (&c.agent, &c.run) {
        (Some(a), Some(r)) => format!("{} for {person} ({r})", clean_line(a)),
        (Some(a), None) => format!("{} for {person}", clean_line(a)),
        _ => person,
    }
}

/// One change in words, without a secret's value.
pub fn change_text(c: &Change) -> String {
    let c = c.shown();
    let v = |v: &Option<String>| v.as_deref().map_or("(not set)".into(), clean_line);
    let what = if c.kind == Kind::Secret {
        match (&c.after, c.before.is_some() || c.gone) {
            (None, _) => "removed".into(),
            (_, true) => "replaced".into(),
            _ => "set".into(),
        }
    } else {
        format!("{} -> {}", v(&c.before), v(&c.after))
    };
    format!(
        "{:>4}  {}  {} {} {what}{}  by {}",
        c.id,
        utc_time(c.time),
        c.kind.word(),
        c.name,
        c.undid
            .map(|n| format!(" (took back {n})"))
            .unwrap_or_default(),
        who_did(&c)
    )
}

/// Splits a line for `.sc-env` into what `env::edit_file` takes.
pub fn entry(line: &str, whole: bool) -> Result<(String, String, Option<String>), String> {
    let line = line.trim();
    let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    let rest = rest.trim();
    let (name, value) = match word {
        "var" => {
            let (n, v) = rest.split_once('=').unwrap_or((rest, ""));
            (n.trim(), v.trim())
        }
        "task" => {
            let (n, c) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            (n, c.trim())
        }
        "build" | "test" => ("", rest),
        "setup" if whole => ("", rest),
        "setup" | "secret" | "path" | "cache" => (rest, rest),
        _ => {
            return Err(format!(
                "{:?} is not known. A line starts with var, secret, path, setup, build, test, task or cache",
                clean_line(word)
            ));
        }
    };
    Ok((word.into(), name.into(), whole.then(|| value.to_string())))
}

pub fn env_cmd(cmd: Option<EnvCmd>, who: &Who) -> Res {
    let at = Place::here()?;
    match cmd.unwrap_or(EnvCmd::Show { json: false }) {
        EnvCmd::Show { json: true } => println!("{}", env_json(&at)?),
        EnvCmd::Show { json: false } => print!("{}", env_text(&at)?),
        EnvCmd::Init => {
            let f = at.work.join(env::ENV_FILE);
            if std::fs::symlink_metadata(&f).is_ok() {
                return Err(format!("{} is there already", env::ENV_FILE).into());
            }
            let p = Project::load(&at.work)?;
            let mut s = String::from(
                "# How this project is set up, built and tested (docs/environment.md in SourceControl).\n# One entry a line: setup, build, test, task NAME, var NAME=value, secret NAME, path DIR, cache DIR.\n",
            );
            for c in &p.setup {
                s.push_str(&format!("setup {c}\n"));
            }
            for (n, c) in &p.tasks {
                if matches!(n.as_str(), "build" | "test") {
                    s.push_str(&format!("{n} {c}\n"));
                } else {
                    s.push_str(&format!("task {n} {c}\n"));
                }
            }
            for c in &p.cache {
                s.push_str(&format!("cache {c}\n"));
            }
            env::write_new(&at.work, &s)?;
            println!("wrote {}", env::ENV_FILE);
        }
        EnvCmd::Set { vars, here } => {
            let v: Vec<(&str, &str)> = vars
                .iter()
                .map(|v| v.split_once('=').ok_or(format!("{v:?} is not NAME=VALUE")))
                .collect::<Result<_, _>>()?;
            for (n, x) in v {
                if here {
                    env::set(&at.root, &at.whose(who), Kind::Var, n, Some(x))?;
                } else {
                    env::edit_file(&at.work, "var", n, Some(x))?;
                }
                println!(
                    "set {n} {}",
                    if here {
                        "on this computer"
                    } else {
                        "in .sc-env; commit it to share it"
                    }
                );
            }
        }
        EnvCmd::Unset { name, here } => {
            if here {
                env::set(&at.root, &at.whose(who), Kind::Var, &name, None)?;
            } else {
                env::edit_file(&at.work, "var", &name, None)?;
            }
            println!("{name} is not set any more");
        }
        EnvCmd::Secret { name, remove } => {
            if remove {
                env::set(&at.root, &at.whose(who), Kind::Secret, &name, None)?;
                println!("deleted {name}");
                return Ok(ExitCode::SUCCESS);
            }
            let mut v = String::new();
            if std::io::stdin().is_terminal() {
                eprintln!(
                    "Paste the value of {name} and press Enter (it shows here; `sc env secret {name} < file` does not)"
                );
                std::io::stdin().read_line(&mut v)?;
            } else {
                std::io::stdin().take(1 << 20).read_to_string(&mut v)?;
            }
            let v = v.trim_end_matches(['\n', '\r']);
            env::set(&at.root, &at.whose(who), Kind::Secret, &name, Some(v))?;
            println!("kept {name} on this computer; commands get it as a variable");
            if !Project::load(&at.work)?.secrets.contains(&name) {
                println!("`sc env put secret {name}` tells others that the project needs it");
            }
        }
        EnvCmd::Put { line } => {
            let (w, n, v) = entry(&line.join(" "), true)?;
            env::edit_file(&at.work, &w, &n, v.as_deref())?;
            println!("changed .sc-env; commit it to share it");
        }
        EnvCmd::Drop { line } => {
            let (w, n, _) = entry(&line.join(" "), false)?;
            env::edit_file(&at.work, &w, &n, None)?;
            println!("changed .sc-env; commit it to share it");
        }
        EnvCmd::Changes { json } => {
            let v: Vec<Change> = Local::load(&at.root)?
                .changes
                .iter()
                .rev()
                .map(Change::shown)
                .collect();
            if json {
                println!("{}", serde_json::to_string(&v)?);
            } else if v.is_empty() {
                println!("nothing was changed on this computer");
            } else {
                for c in &v {
                    println!("{}", change_text(c));
                }
            }
        }
        EnvCmd::Undo { id } => {
            let c = env::undo(&at.root, &at.whose(who), id)?;
            println!("{}", change_text(&c).trim_start());
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub fn settings_cmd(cmd: Option<SettingsCmd>, who: &Who) -> Res {
    let at = Place::here()?;
    match cmd.unwrap_or(SettingsCmd::List { json: false }) {
        SettingsCmd::List { json } => {
            let l = Local::load(&at.root)?;
            if json {
                println!("{}", settings_json(&l));
            } else {
                for s in env::SETTINGS {
                    let v = l.setting(s.name);
                    println!(
                        "{:<18} {:<10} {}",
                        s.name,
                        if v.is_empty() { "-" } else { v },
                        s.about
                    );
                }
            }
        }
        SettingsCmd::Set { name, value } => {
            env::set(&at.root, &at.whose(who), Kind::Setting, &name, Some(&value))?;
            println!("{name} is {value} now");
        }
        SettingsCmd::Reset { name } => {
            env::set(&at.root, &at.whose(who), Kind::Setting, &name, None)?;
            println!(
                "{name} is back to {:?}",
                Local::load(&at.root)?.setting(&name)
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// How a job ended, in a line.
pub fn ended_text(j: &Job) -> String {
    let t = j.took().as_secs_f64();
    let how = match (j.state, j.exit) {
        (State::Running, _) => format!("running for {t:.1} s"),
        (State::Passed, _) => format!("passed in {t:.1} s"),
        (State::Failed, Some(n)) => format!("FAILED in {t:.1} s (exit {n})"),
        (State::Failed, None) => "FAILED to start".into(),
        (State::Stopped, _) => "stopped".into(),
        (State::TimedOut, _) => format!("took too long: stopped after {t:.1} s"),
    };
    let why = j
        .why
        .as_deref()
        .map(|w| format!(": {}", clean_line(w)))
        .unwrap_or_default();
    format!("{} {how}{why}", j.name)
}

/// What its sandbox did not give it, on lines of their own.
fn missing(j: &Job) -> String {
    let all = j.missing.iter();
    all.map(|m| format!("\n  {}", clean_line(m))).collect()
}

fn exit_of(j: &Job, own: bool) -> ExitCode {
    match (j.state, j.exit) {
        (State::Passed | State::Running, _) => ExitCode::SUCCESS,
        (_, Some(n)) if own => ExitCode::from(u8::try_from(n).ok().filter(|n| *n > 0).unwrap_or(1)),
        _ => ExitCode::from(1),
    }
}

/// Runs `s` for whoever sits at the terminal, or in the background.
fn do_job(s: &Spec, a: &RunArgs) -> Res<Job> {
    if a.detach {
        let j = jobs::start(s)?;
        if a.json {
            println!("{}", serde_json::to_string(&j)?);
        } else {
            println!(
                "started {}\nSee it:  sc jobs show {} --follow",
                ended_text(&j),
                j.id
            );
        }
        return Ok(j);
    }
    let colour = !a.json && std::io::stdout().is_terminal();
    let j = jobs::run(s, colour, &mut |b| {
        if !a.json {
            let mut o = std::io::stdout().lock();
            let _ = o.write_all(b).and_then(|()| o.flush());
        }
    })?;
    if a.json {
        println!("{}", serde_json::to_string(&j)?);
    } else {
        let _ = writeln!(std::io::stderr(), "sc: {}{}", ended_text(&j), missing(&j));
    }
    Ok(j)
}

/// `sc setup`: every setup step, up to the first that fails.
pub fn setup(a: &RunArgs, who: &Who) -> Res {
    let at = Place::here()?;
    let p = Project::load(&at.work)?;
    if p.setup.is_empty() {
        println!("this project needs no setup (`sc env put setup COMMAND` adds a step)");
        return Ok(ExitCode::SUCCESS);
    }
    if a.detach {
        // As one job, so that there is one to look at and to stop.
        let all = p.setup.join(" && ");
        return Ok(exit_of(
            &do_job(&at.spec(who, "setup", all, a.seconds)?, a)?,
            false,
        ));
    }
    for c in &p.setup {
        let j = do_job(&at.spec(who, "setup", c.clone(), a.seconds)?, a)?;
        if j.state != State::Passed {
            return Ok(ExitCode::from(1));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// `sc build`, `sc test`, `sc task NAME`, with more arguments for it.
pub fn task(name: &str, more: &[String], a: &RunArgs, who: &Who) -> Res {
    let at = Place::here()?;
    let c = task_command(&at.work, name, more)?;
    Ok(exit_of(
        &do_job(&at.spec(who, name, c, a.seconds)?, a)?,
        false,
    ))
}

/// The command of the task `name`, with `more` arguments.
pub fn task_command(work: &Path, name: &str, more: &[String]) -> Res<String> {
    let p = Project::load(work)?;
    let mut c = p.tasks.get(name).cloned().ok_or_else(|| {
        format!(
            "there is no {name} command here{}. `sc env put {}COMMAND` adds one",
            if p.tasks.is_empty() {
                String::new()
            } else {
                format!(
                    " (there are {})",
                    p.tasks.keys().cloned().collect::<Vec<_>>().join(", ")
                )
            },
            if matches!(name, "build" | "test") {
                format!("{name} ")
            } else {
                format!("task {} ", clean_line(name))
            }
        )
    })?;
    for m in more {
        c.push(' ');
        c.push_str(&quoted(m));
    }
    Ok(c)
}

/// `s` as one argument for the system's shell.
fn quoted(s: &str) -> String {
    let safe = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@,+".contains(&b));
    if safe || (cfg!(windows) && !s.contains([' ', '"', '&', '|', '<', '>', '^', '(', ')'])) {
        s.into()
    } else if cfg!(windows) {
        format!("\"{}\"", s.replace('"', "\\\""))
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// `sc exec -- COMMAND`: one argument is a line for the shell, several are
/// a program and its arguments.
pub fn exec(cmd: &[String], a: &RunArgs, who: &Who) -> Res {
    let at = Place::here()?;
    let c = match cmd {
        [one] => one.clone(),
        v => v.iter().map(|x| quoted(x)).collect::<Vec<_>>().join(" "),
    };
    let mut s = at.spec(who, "run", c, a.seconds)?;
    let cwd = std::fs::canonicalize(std::env::current_dir()?)?;
    if let Ok(d) = cwd.strip_prefix(std::fs::canonicalize(&at.work)?) {
        s.folder = d.to_string_lossy().into_owned();
    }
    Ok(exit_of(&do_job(&s, a)?, true))
}

fn job_line(j: &Job) -> String {
    format!(
        "{}  {:<40} {}{}",
        utc_time(j.started / 1000),
        j.id,
        ended_text(j),
        j.agent
            .as_deref()
            .map(|a| format!("  by {}", clean_line(a)))
            .unwrap_or_default()
    )
}

pub fn jobs_cmd(cmd: Option<JobsCmd>) -> Res {
    match cmd.unwrap_or(JobsCmd::List {
        limit: 20,
        all: false,
        json: false,
    }) {
        JobsCmd::List { limit, all, json } => {
            let root = if all {
                None
            } else {
                Some(std::fs::canonicalize(Place::here()?.root)?)
            };
            let v = jobs::list(root.as_deref(), limit)?;
            if json {
                println!("{}", serde_json::to_string(&v)?);
            } else if v.is_empty() {
                println!("nothing was run here yet (`sc build`, `sc test`, `sc exec -- COMMAND`)");
            } else {
                for j in &v {
                    println!("{}", job_line(j));
                }
            }
        }
        JobsCmd::Show {
            id,
            follow,
            from,
            max,
            json,
        } => {
            let mut j = jobs::read(&id)?;
            let mut p = jobs::log(&id, from, max.clamp(1, 8 << 20))?;
            if json {
                println!("{}", json!({ "job": j, "log": p }));
                return Ok(ExitCode::SUCCESS);
            }
            println!("{}\n$ {}\n", job_line(&j), clean_line(&j.command));
            print!("{}", p.text);
            if !follow {
                print!("{}", missing(&j));
                return Ok(ExitCode::SUCCESS);
            }
            loop {
                std::io::stdout().flush()?;
                // The state first: what came after it is read below.
                j = jobs::wait(&id, Duration::from_millis(200))?;
                loop {
                    p = jobs::log(&id, Some(p.next), 1 << 20)?;
                    if p.text.is_empty() {
                        break;
                    }
                    print!("{}", p.text);
                }
                if j.state != State::Running {
                    println!("\n{}{}", ended_text(&j), missing(&j));
                    return Ok(exit_of(&j, false));
                }
            }
        }
        JobsCmd::Stop { id, json } => {
            let j = jobs::stop(&id)?;
            if json {
                println!("{}", serde_json::to_string(&j)?);
            } else {
                println!("{}", ended_text(&j));
            }
        }
        JobsCmd::WatchOver { id } => jobs::watch_over(&id)?,
        JobsCmd::Guard { id } => jobs::stand_guard(&id),
        JobsCmd::Inside => return Ok(sc::jobs::inside()?),
    }
    Ok(ExitCode::SUCCESS)
}
