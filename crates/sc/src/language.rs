//! Language help (docs/language.md, threats T440 to T449): errors, what a
//! name is, where it is defined, and what could come next, from the language
//! servers the person already has.
//!
//! A server is a program of the person's that reads the opened project and,
//! for most languages, runs parts of it. So:
//!
//! - nothing starts before a person said yes to that server in that project
//!   ([`allow`]); looking which are installed starts nothing;
//! - [`servers`] says which program starts and closes the ways in which a
//!   project's files would choose another;
//! - it works in the sandbox where there is one (`boxed`), without a
//!   network, and an agent's never without;
//! - what it says is the project's word: sizes have limits, places are
//!   checked, text is cleaned, and it can ask for nothing but settings.
//!
//! [`Help`] holds the servers of one project. It is handed requests as JSON
//! and answers the same way, for `sc language serve` (the desktop app) and
//! for the commands that ask once (agents, scripts).

pub mod servers;
pub(crate) mod talk;
pub mod wire;

pub use talk::{Heard, Help, MARK};

use crate::access::clean_line;
use crate::env::{self, EnvError, Local, Whose};
use crate::{agent, boxed};
use serde_json::{Value, json};
use servers::Server;
use std::path::{Path, PathBuf};

/// What is wrong.
#[derive(Debug, thiserror::Error)]
pub enum LanguageError {
    /// Something to fix.
    #[error("{0}")]
    Usage(String),
    /// The project's environment on this computer.
    #[error(transparent)]
    Env(#[from] EnvError),
    /// The person's own folder.
    #[error(transparent)]
    Access(#[from] crate::access::AccessError),
    /// What an agent may reach.
    #[error(transparent)]
    Agent(#[from] agent::AgentError),
    /// Files and programs.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

type Result<T> = std::result::Result<T, LanguageError>;

fn usage<T>(m: impl Into<String>) -> Result<T> {
    Err(LanguageError::Usage(m.into()))
}

/// What the yes to a server without a sandbox is kept under.
const OUTSIDE: &str = ".outside";

/// Where servers work, and for whom.
#[derive(Debug, Clone)]
pub struct At {
    /// The project whose settings count.
    pub root: PathBuf,
    /// The folder with the files: the project, or an agent's copy of it.
    pub work: PathBuf,
    /// Who asks.
    pub whose: Whose,
    /// In an agent's run: its limits, or `None` when a person opened the
    /// whole computer to it.
    pub run: Option<Option<PathBuf>>,
    /// Only those of these names start, whatever else is allowed: nobody is
    /// there to ask (docs/runs.md, T614).
    pub only: Option<Vec<String>>,
}

/// How a server may be started here.
enum Way {
    /// In a sandbox.
    Boxed(Box<boxed::Limits>),
    /// As any program of the person's.
    Open,
}

/// A server on this computer.
pub struct Found {
    /// Which.
    pub server: Server,
    /// Where it is, when it is installed.
    pub path: Option<PathBuf>,
}

impl At {
    /// PATH without the project's folders.
    fn dirs(&self) -> Vec<PathBuf> {
        servers::dirs_apart(&self.root, &self.work)
    }

    /// Where `s` is. Starts nothing.
    pub fn find(&self, server: Server) -> Found {
        let dirs = self.dirs();
        let path = servers::program_of(&server, &self.work, &dirs);
        Found { server, path }
    }

    /// The server named `name`.
    pub fn named(&self, name: &str) -> Result<Found> {
        match servers::all()?.into_iter().find(|s| s.name == name) {
            Some(s) => Ok(self.find(s)),
            None => usage(format!(
                "there is no language server {:?}: `sc language list` shows those there are",
                clean_line(name)
            )),
        }
    }

    /// Whether the person said yes to `f`, for the place where it now is.
    fn allowed(&self, l: &Local, f: &Found, outside: bool) -> bool {
        let name = key(&f.server.name, outside);
        let path = f.path.as_ref().map(|p| p.display().to_string());
        path.is_some() && l.programs.get(&name) == path.as_ref()
    }

    /// Whether there is an agent at it.
    fn agent(&self) -> bool {
        self.whose.by.agent.is_some() || self.run.is_some()
    }

    /// How `f` may start here, or why it may not.
    fn way(&self, l: &Local, f: &Found) -> Result<Way> {
        let name = &f.server.name;
        let program = f.path.clone().unwrap_or_default();
        if self.only.as_ref().is_some_and(|o| !o.contains(name)) {
            return usage(format!(
                "{name} is not on for the runs of this computer. Its owner turns it on, with the line `language {name}` in ~/.sc/{}",
                crate::runner::FILE
            ));
        }
        if let Some(limits) = &self.run {
            return Ok(match limits {
                Some(p) => Way::Boxed(Box::new(boxed::limits(p)?.offline(&program))),
                None => Way::Open,
            });
        }
        let no_box = boxed::cannot();
        if self.allowed(l, f, true) && !self.agent() {
            return Ok(Way::Open);
        }
        if !self.allowed(l, f, false) {
            return usage(format!(
                "{name} is not on for this project. A person turns it on: `sc language on {name}`"
            ));
        }
        match no_box {
            None => {
                let dir = self.own_folder()?;
                let to = agent::limits_of_help(&self.root, &dir, &program)?;
                Ok(Way::Boxed(Box::new(boxed::Limits::new(to, &dir)?)))
            }
            Some(why) if self.agent() => usage(format!(
                "{name} is not started for an agent here, because it could reach all that this account can: {why}"
            )),
            Some(why) => usage(format!(
                "{name} is on for this project in the sandbox, and there is none any more: {why}. To start it without one: `sc language on {name}`"
            )),
        }
    }

    /// A folder for what servers keep about this project.
    fn own_folder(&self) -> Result<PathBuf> {
        let d = env::dir_of(&self.root)?.join("language");
        env::private_dir(&d)?;
        // Where servers start: nothing in it is taken for a program or a
        // module.
        env::private_dir(&d.join("empty"))?;
        env::private_dir(&d.join(agent::HELP_KEEPS))?;
        Ok(d)
    }

    /// Every server: which files it is for, whether it is installed and on,
    /// and what a person should know before saying yes. Starts nothing.
    pub fn list(&self) -> Result<Vec<Value>> {
        let l = Local::load(&self.root)?;
        servers::all()?
            .into_iter()
            .map(|s| Ok(self.describe(&l, &self.find(s))))
            .collect()
    }

    fn describe(&self, l: &Local, f: &Found) -> Value {
        let s = &f.server;
        let outside = boxed::cannot().is_some();
        json!({
            "name": s.name,
            "about": s.about,
            "files": s.files.keys().collect::<Vec<_>>(),
            "path": f.path,
            "on": self.run.is_some() || self.allowed(l, f, outside) || self.allowed(l, f, true),
            "sandbox": !outside && !self.allowed(l, f, true),
            "question": f.path.as_ref().map(|p| self.question(s, p, outside)),
            // The same, to start it without the sandbox that there is.
            "outside": f.path.as_ref().filter(|_| !outside).map(|p| self.question(s, p, true)),
            "get": s.get,
        })
    }

    /// What to say before a person turns `s` on.
    fn question(&self, s: &Server, path: &Path, outside: bool) -> Vec<String> {
        let mut v = vec![format!(
            "Start {} for this project? It is the program {}.",
            s.name,
            clean_line(&path.display().to_string())
        )];
        v.extend(servers::tells(s, &self.work));
        v.push(if outside {
            "It can run parts of this project, such as build scripts, and programs that came with it. They run with your account, with no sandbox around them. Say yes only to a project whose code you would run yourself.".into()
        } else {
            "It can run parts of this project, such as build scripts. It works in a sandbox: it writes only in this project, sees none of your keys, and has no network.".into()
        });
        v
    }
}

fn key(name: &str, outside: bool) -> String {
    format!("{name}{}", if outside { OUTSIDE } else { "" })
}

/// A person's yes to the server `name` in this project. `seen`: the path
/// that the person was shown, when they were shown one. `outside`: without
/// the sandbox, though there is one.
pub fn allow(at: &At, name: &str, seen: Option<&str>, outside: bool) -> Result<Found> {
    if at.agent() {
        return usage(format!(
            "only a person turns this on, because it runs this project's code: `sc language on {}`",
            clean_line(name)
        ));
    }
    let f = at.named(name)?;
    let Some(path) = &f.path else {
        return usage(format!(
            "{name} is not installed, or only inside this project, where it does not count. Its makers say how to get it: {}",
            f.server.get
        ));
    };
    let path = path.display().to_string();
    if seen.is_some_and(|s| s != path) {
        return usage(format!(
            "{name} is another program by now: {}. Look again before you turn it on",
            clean_line(&path)
        ));
    }
    let outside = outside || boxed::cannot().is_some();
    let l = Local::load(&at.root)?;
    let k = key(&f.server.name, outside);
    if l.programs.get(&k) != Some(&path) {
        env::set(&at.root, &at.whose, env::Kind::Program, &k, Some(&path))?;
    }
    let other = key(&f.server.name, !outside);
    if l.programs.contains_key(&other) {
        env::set(&at.root, &at.whose, env::Kind::Program, &other, None)?;
    }
    Ok(f)
}

/// Turns the server `name` off here. True when it was on.
pub fn forbid(at: &At, name: &str) -> Result<bool> {
    let name = at.named(name)?.server.name;
    let l = Local::load(&at.root)?;
    let mut was = false;
    for outside in [false, true] {
        let k = key(&name, outside);
        if l.programs.contains_key(&k) {
            env::set(&at.root, &at.whose, env::Kind::Program, &k, None)?;
            was = true;
        }
    }
    Ok(was)
}
