//! The environment a project is built, tested and worked on in
//! (docs/environment.md, threats T190 to T199).
//!
//! It has two halves:
//!
//! - **`.sc-env`, in the repository.** What everyone needs: commands to set
//!   up, build and test, variables, and the *names* of secrets. It travels
//!   and is reviewed like any other file.
//! - **This computer's half**, in the person's own folder
//!   (`~/.sc/env/<project>/state.json`, readable by them only): values of
//!   secrets, variables that differ here, settings, and a record of every
//!   change to these. An agent may change all of it; what an agent changed
//!   can be undone.
//!
//! Reading either half never runs anything.

use crate::access::{self, AccessError, clean_line, secret_in};
use crate::lockfile;
use crate::repo::By;
use crate::within::Folder;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The project's half, at the top of the repository.
pub const ENV_FILE: &str = ".sc-env";
const DIR: &str = "env";
const STATE: &str = "state.json";
/// Largest `.sc-env`, and largest state, that is read.
const FILE_MAX: u64 = 256 << 10;
const STATE_MAX: u64 = 64 << 20;
/// Longest value, and most of them.
const VALUE_MAX: usize = 64 << 10;
const NAMES_MAX: usize = 1000;
/// Most changes kept on record.
const CHANGES_MAX: usize = 1000;
/// A shorter secret cannot be hidden: it would match ordinary text.
pub const SECRET_MIN: usize = 6;

/// What is wrong with an environment.
#[derive(Debug, thiserror::Error)]
pub enum EnvError {
    /// Something to fix.
    #[error("{0}")]
    Usage(String),
    /// The person's own folder.
    #[error(transparent)]
    Access(#[from] AccessError),
    /// Files.
    #[error(transparent)]
    Io(#[from] io::Error),
}

type Result<T> = std::result::Result<T, EnvError>;

fn usage<T>(m: impl Into<String>) -> Result<T> {
    Err(EnvError::Usage(m.into()))
}

/// A project's own half, as `.sc-env` says it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Project {
    /// Variables, in the file's order.
    pub vars: Vec<(String, String)>,
    /// Names of the secrets it needs.
    pub secrets: Vec<String>,
    /// Folders put in front of PATH, from the repository's top.
    pub paths: Vec<String>,
    /// Commands that make a fresh copy ready, in order.
    pub setup: Vec<String>,
    /// Named commands; `build` and `test` are the ones others look for.
    pub tasks: BTreeMap<String, String>,
    /// Those that `.sc-env` switches off (`test off`).
    pub off: Vec<String>,
    /// Folders of build output kept between agents' runs.
    pub cache: Vec<String>,
    /// Which of these were worked out from the files, not written down:
    /// `setup`, `cache DIR`, or a task's name.
    pub guessed: Vec<String>,
}

/// Whether a line for `os` counts on this computer.
fn applies(os: &str) -> Option<bool> {
    match os {
        "windows" => Some(cfg!(windows)),
        "linux" => Some(cfg!(target_os = "linux")),
        "macos" => Some(cfg!(target_os = "macos")),
        "unix" => Some(cfg!(unix)),
        _ => None,
    }
}

/// Whether `n` can name a variable: also one that `sh` can use.
fn var_name(n: &str) -> std::result::Result<(), String> {
    let ok = n.len() <= 200
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && n.bytes().next().is_some_and(|b| !b.is_ascii_digit());
    if !ok {
        return Err(format!(
            "{:?} cannot name a variable: use letters, digits and _",
            clean_line(n)
        ));
    }
    if own_variable(n) {
        return Err(format!(
            "{n} is SourceControl's own, as is every name that starts with SC_"
        ));
    }
    Ok(())
}

/// SourceControl's own variables hold keys and say who is working. Windows
/// reads names in any case, so this does too.
pub fn own_variable(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    n.starts_with("SC_") || n == crate::started::STARTED_FOR
}

/// Whether `n` can name a task.
pub fn task_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 40
        && !n.starts_with('-')
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
}

/// A folder inside the repository, as `.sc-env` names one.
fn inside(p: &str) -> std::result::Result<String, String> {
    let p = p.trim().trim_end_matches('/');
    let bad = p.is_empty()
        || p.starts_with('/')
        || p.contains(['\\', ':'])
        || p.chars().any(char::is_control)
        || p.split('/').any(|x| {
            matches!(x, "" | "." | "..")
                || x.eq_ignore_ascii_case(".sc")
                || x.eq_ignore_ascii_case(".git")
        });
    if bad {
        return Err(format!(
            "{:?} is not a folder inside the repository",
            clean_line(p)
        ));
    }
    Ok(p.into())
}

impl Project {
    /// Reads `.sc-env`. One entry a line; a line that does not parse is an
    /// error, so a typing mistake never silently changes a build.
    pub fn parse(text: &str) -> std::result::Result<Project, String> {
        let mut p = Project::default();
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            let rest = rest.trim();
            p.line(word, rest)
                .map_err(|e| format!("{ENV_FILE} line {}: {e}", i + 1))?;
        }
        Ok(p)
    }

    fn line(&mut self, word: &str, rest: &str) -> std::result::Result<(), String> {
        let (word, here) = match word.split_once('@') {
            None => (word, true),
            Some((w, os)) => (
                w,
                applies(os).ok_or_else(|| {
                    format!("after @ comes windows, linux, macos or unix, not {os:?}")
                })?,
            ),
        };
        if rest.contains('\0') {
            return Err("it holds a NUL character".into());
        }
        let need = |what: &str| {
            if rest.is_empty() {
                Err(format!("{word} needs {what}"))
            } else {
                Ok(rest.to_string())
            }
        };
        match word {
            "var" => {
                let (n, v) = need("NAME=value")?
                    .split_once('=')
                    .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
                    .ok_or("var needs NAME=value")?;
                var_name(&n)?;
                if let Some(kind) = secret_in(&format!("{n}={v}")) {
                    return Err(format!(
                        "{n} holds what looks like a secret ({kind}), and this file goes into the history. Write `secret {n}` here and keep the value with `sc env secret {n}`"
                    ));
                }
                if here {
                    self.vars.retain(|(k, _)| *k != n);
                    self.vars.push((n, v));
                }
            }
            "secret" => {
                let n = need("a name")?;
                var_name(&n)?;
                if here && !self.secrets.contains(&n) {
                    self.secrets.push(n);
                }
            }
            "path" => {
                let p = inside(&need("a folder")?)?;
                if here && !self.paths.contains(&p) {
                    self.paths.push(p);
                }
            }
            "setup" => {
                let c = need("a command")?;
                if here {
                    self.setup.push(c);
                }
            }
            "build" | "test" => {
                let c = need("a command, or `off`")?;
                if here {
                    self.tasks.insert(word.into(), c);
                }
            }
            "task" => {
                let r = need("a name and a command")?;
                let (n, c) = r
                    .split_once(char::is_whitespace)
                    .map(|(n, c)| (n, c.trim()))
                    .ok_or("task needs a name and a command")?;
                if !task_name(n) {
                    return Err(format!(
                        "{:?} cannot name a task: use small letters, digits, - and _",
                        clean_line(n)
                    ));
                }
                if here {
                    self.tasks.insert(n.into(), c.into());
                }
            }
            "cache" => {
                let p = inside(&need("a folder")?)?;
                if here && !self.cache.contains(&p) {
                    self.cache.push(p);
                }
            }
            _ => {
                return Err(format!(
                    "{:?} is not known. There are var, secret, path, setup, build, test, task and cache",
                    clean_line(word)
                ));
            }
        }
        Ok(())
    }

    /// The environment of the repository at `root`: what `.sc-env` says, and
    /// for what it leaves out, the usual commands for the files there are.
    pub fn load(root: &Path) -> Result<Project> {
        let mut p = match read_text(&root.join(ENV_FILE), FILE_MAX)? {
            Some(t) => Project::parse(&t).map_err(EnvError::Usage)?,
            None => Project::default(),
        };
        let g = guess(root);
        for (n, c) in g.tasks {
            if !p.tasks.contains_key(&n) {
                p.guessed.push(n.clone());
                p.tasks.insert(n, c);
            }
        }
        if p.setup.is_empty() && !g.setup.is_empty() {
            p.setup = g.setup;
            p.guessed.push("setup".into());
        }
        for c in g.cache {
            if !p.cache.contains(&c) {
                p.guessed.push(format!("cache {c}"));
                p.cache.push(c);
            }
        }
        // `test off` says there is none; no guess takes its place.
        p.off = (p.tasks.iter())
            .filter(|(_, c)| *c == "off")
            .map(|(n, _)| n.clone())
            .collect();
        p.tasks.retain(|_, c| c != "off");
        Ok(p)
    }
}

/// A text file at `p`, or `None`. A link, a pipe or a huge file is an error:
/// a pipe would keep us waiting for ever.
fn read_text(p: &Path, max: u64) -> Result<Option<String>> {
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        Ok(m) if !m.is_file() => return usage(format!("{} is not a plain file", p.display())),
        Ok(_) => {}
    }
    let mut v = vec![];
    let at = p.parent().unwrap_or(Path::new("."));
    Folder::open(at)?
        .open_file(p.file_name().unwrap_or_default())?
        .take(max + 1)
        .read_to_end(&mut v)?;
    if v.len() as u64 > max {
        return usage(format!("{} is too large", p.display()));
    }
    String::from_utf8(v)
        .map(Some)
        .or_else(|_| usage(format!("{} is not text", p.display())))
}

/// The usual commands for the kinds of project whose files are at the top.
/// The first kind that has one wins.
fn guess(root: &Path) -> Project {
    let mut p = Project::default();
    let has = |f: &str| root.join(f).is_file();
    let text = |f: &str| read_text(&root.join(f), FILE_MAX).ok().flatten();
    let mut add = |setup: &[&str], tasks: &[(&str, String)], cache: &[&str]| {
        if p.setup.is_empty() {
            p.setup = setup.iter().map(|s| s.to_string()).collect();
        }
        for (n, c) in tasks {
            p.tasks.entry(n.to_string()).or_insert_with(|| c.clone());
        }
        p.cache.extend(cache.iter().map(|s| s.to_string()));
    };
    if has("Cargo.toml") {
        add(
            &[],
            &[
                ("build", "cargo build --workspace --all-targets".into()),
                ("test", "cargo test --workspace --no-fail-fast".into()),
            ],
            &["target"],
        );
    }
    if has("go.mod") {
        add(
            &[],
            &[
                ("build", "go build ./...".into()),
                ("test", "go test ./...".into()),
            ],
            &[],
        );
    }
    if let Some(t) = text("pubspec.yaml") {
        let tool = if t.contains("sdk: flutter") {
            "flutter"
        } else {
            "dart"
        };
        add(
            &[&format!("{tool} pub get")],
            &[("test", format!("{tool} test"))],
            &[],
        );
    }
    if let Some(t) = text("package.json") {
        let v: serde_json::Value = serde_json::from_str(&t).unwrap_or_default();
        let (tool, setup) = if has("pnpm-lock.yaml") {
            ("pnpm", "pnpm install --frozen-lockfile")
        } else if has("yarn.lock") {
            ("yarn", "yarn install")
        } else if has("package-lock.json") {
            ("npm", "npm ci")
        } else {
            ("npm", "npm install")
        };
        let mut tasks = vec![];
        for n in ["build", "test"] {
            // What `npm init` writes is no test.
            if v["scripts"][n]
                .as_str()
                .is_some_and(|s| !s.contains("no test specified"))
            {
                tasks.push((n, format!("{tool} run {n}")));
            }
        }
        add(&[setup], &tasks, &[]);
    }
    if has("CMakeLists.txt") {
        // Under `target`, which is never stored.
        add(
            &["cmake -S . -B target/cmake"],
            &[
                ("build", "cmake --build target/cmake --parallel".into()),
                (
                    "test",
                    "ctest --test-dir target/cmake --output-on-failure".into(),
                ),
            ],
            &["target"],
        );
    }
    if let Some(t) = text("Makefile") {
        let mut tasks = vec![("build", "make".to_string())];
        if t.lines().any(|l| l.starts_with("test:")) {
            tasks.push(("test", "make test".into()));
        }
        add(&[], &tasks, &[]);
    }
    p.cache.dedup();
    p
}

/// Changes one entry of `.sc-env` at `root`, keeping everything else in it
/// as it is. `value: None` takes it out. `word` is `var`, `secret`, `path`,
/// `setup`, `build`, `test`, `task` or `cache`; `name` is empty where the
/// word needs none.
pub fn edit_file(root: &Path, word: &str, name: &str, value: Option<&str>) -> Result<()> {
    if name.contains(['\n', '\r']) || value.is_some_and(|v| v.contains(['\n', '\r'])) {
        return usage(format!(
            "an entry of {ENV_FILE} is one line; put more in a script and name that"
        ));
    }
    let (word, name) = match (word, name) {
        ("task", "build" | "test") => (name, ""),
        _ => (word, name),
    };
    let path = root.join(ENV_FILE);
    let _held = crate::files::hold(root)?;
    let old = read_text(&path, FILE_MAX)?.unwrap_or_default();
    let new = match (word, value) {
        ("var", Some(v)) => format!("var {name}={v}"),
        ("task", Some(v)) => format!("task {name} {v}"),
        ("build" | "test" | "setup", Some(v)) => format!("{word} {v}"),
        (_, Some(_)) => format!("{word} {name}"),
        (_, None) => String::new(),
    };
    // Entries for one system only are left alone.
    let same = |l: &str| {
        let cut = |l: &str| {
            let (a, b) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
            (a.to_string(), b.trim().to_string())
        };
        let (mut w, mut rest) = cut(l.trim());
        // `task build X` is another way to write `build X`.
        if w == "task" && ["build", "test"].contains(&cut(&rest).0.as_str()) {
            (w, rest) = cut(&rest);
        }
        w == word
            && match word {
                "var" => rest.split('=').next().map(str::trim) == Some(name),
                "task" => rest.split_whitespace().next() == Some(name),
                "build" | "test" => true,
                // Several may stand beside each other.
                "setup" => {
                    rest == if name.is_empty() {
                        value.unwrap_or("")
                    } else {
                        name
                    }
                }
                _ => rest.trim_end_matches('/') == name.trim_end_matches('/'),
            }
    };
    let mut out = String::new();
    let mut done = new.is_empty();
    let mut found = false;
    for l in old.lines() {
        if same(l) {
            found = true;
            if !std::mem::replace(&mut done, true) {
                out.push_str(&new);
                out.push('\n');
            }
            continue;
        }
        out.push_str(l);
        out.push('\n');
    }
    if value.is_none() && !found {
        return usage(format!("{ENV_FILE} has no such entry"));
    }
    if !done {
        out.push_str(&new);
        out.push('\n');
    }
    // What was written must be read back as meant, or nothing is written.
    let p = Project::parse(&out).map_err(EnvError::Usage)?;
    let meant = match word {
        "build" | "test" => value.is_none_or(|v| p.tasks.get(word).is_some_and(|c| c == v.trim())),
        "task" => value.is_none_or(|v| p.tasks.get(name).is_some_and(|c| c == v.trim())),
        "var" => value.is_none_or(|v| p.vars.iter().any(|(k, x)| k == name && x == v.trim())),
        _ => true,
    };
    if !meant {
        let what = if name.is_empty() { word } else { name };
        return usage(format!(
            "nothing was changed: another line of {ENV_FILE} decides {what} on this computer, such as one that starts with {word}@. Change that one there"
        ));
    }
    if out.len() as u64 > FILE_MAX {
        return usage(format!("{ENV_FILE} would become too large"));
    }
    Ok(Folder::open(root)?.put(ENV_FILE, out.as_bytes())?)
}

/// Writes a first `.sc-env` at `root`.
pub fn write_new(root: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let mut f = Folder::open(root)?.create_new(ENV_FILE, false)?;
    Ok(f.write_all(text.as_bytes())?)
}

/// What kind of thing a change on this computer was about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A variable.
    Var,
    /// A secret's value.
    Secret,
    /// A setting.
    Setting,
    /// A program that may work in this project, such as a language server:
    /// where it is. Only a person says so.
    Program,
}

impl Kind {
    /// Its word.
    pub fn word(self) -> &'static str {
        match self {
            Kind::Var => "var",
            Kind::Secret => "secret",
            Kind::Setting => "setting",
            Kind::Program => "program",
        }
    }
}

/// One change to this computer's half.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    /// Its number, counting up.
    pub id: u64,
    /// Unix seconds.
    pub time: u64,
    /// The person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    /// The agent, when one did it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The agent's run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    /// About what.
    pub kind: Kind,
    /// Its name.
    pub name: String,
    /// The value before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// The value after.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// The value before is not kept, so this cannot be undone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gone: bool,
    /// The change this one undid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undid: Option<u64>,
}

impl Change {
    /// The same without the values of secrets, to show.
    pub fn shown(&self) -> Change {
        let mut c = self.clone();
        if c.kind == Kind::Secret {
            let hide = |v: &mut Option<String>| {
                if let Some(v) = v {
                    *v = "(secret)".into();
                }
            };
            hide(&mut c.before);
            hide(&mut c.after);
        }
        c
    }
}

/// This computer's half of a project's environment.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Local {
    /// The project's folder, for whoever looks at the file.
    #[serde(default)]
    pub root: PathBuf,
    /// Variables here only.
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    /// Values of secrets.
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
    /// Settings that are not as they come.
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
    /// Programs that a person lets work in this project, each with its path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub programs: BTreeMap<String, String>,
    /// Every change, oldest first.
    #[serde(default)]
    pub changes: Vec<Change>,
}

/// A setting: its name, what it is without one, and what it does.
pub struct Setting {
    /// Name.
    pub name: &'static str,
    /// Value when nothing is set.
    pub default: &'static str,
    /// What it does and which values it takes.
    pub about: &'static str,
    /// The values it takes, where those are few.
    pub choices: &'static [&'static str],
}

/// Every setting there is.
pub const SETTINGS: &[Setting] = &[
    Setting {
        name: "jobs",
        default: "all",
        about: "How many processor cores builds and tests use: all, or a number",
        choices: &[],
    },
    Setting {
        name: "inherit",
        default: "most",
        about: "Which of your own variables agents' commands get: most (not those that look like credentials), all, or basic (only what programs need to start). An agent can send what it gets out, secrets too",
        choices: &["most", "all", "basic"],
    },
    Setting {
        name: "debugger",
        default: "auto",
        about: "The debugger for Rust, C and C++: auto (the first that is installed), lldb-dap, codelldb or gdb",
        choices: &["auto", "lldb-dap", "codelldb", "gdb"],
    },
    Setting {
        name: "agent.permissions",
        default: "full",
        about: "What an agent may do: full (run anything, change settings), or confined (edit files only)",
        choices: &["full", "confined"],
    },
    Setting {
        name: "agent.harness",
        default: "",
        about: "The agent program to use: claude, codex, gemini or your own (default: the first installed)",
        choices: &[],
    },
    Setting {
        name: "agent.model",
        default: "",
        about: "The model to ask for (default: the program's own)",
        choices: &[],
    },
    Setting {
        name: "agent.minutes",
        default: "240",
        about: "Longest a run may take, in minutes",
        choices: &[],
    },
    Setting {
        name: "agent.rounds",
        default: "3",
        about: "How often an agent is sent back when the build, the tests or the repository's rules refuse its work (0 to 20)",
        choices: &[],
    },
    Setting {
        name: "agent.merge",
        default: "off",
        about: "on: merge an agent's work into the branch it started from once everything passes and the branch's rules allow it",
        choices: &["on", "off"],
    },
    Setting {
        name: "agent.cache",
        default: "on",
        about: "on: agents' runs start from the build output of the run before",
        choices: &["on", "off"],
    },
];

/// Whether `value` is one that `name` takes.
fn check_setting(name: &str, value: &str) -> Result<()> {
    let Some(s) = SETTINGS.iter().find(|s| s.name == name) else {
        return usage(format!(
            "there is no setting {:?}. There are {}",
            clean_line(name),
            SETTINGS
                .iter()
                .map(|s| s.name)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    };
    let number = |min: f64, max: f64| value.parse::<f64>().is_ok_and(|n| n >= min && n <= max);
    let ok = match name {
        "jobs" => {
            value == "all"
                || value
                    .parse::<usize>()
                    .is_ok_and(|n| (1..=4096).contains(&n))
        }
        _ if !s.choices.is_empty() => s.choices.contains(&value),
        "agent.minutes" => number(0.01, 10080.0),
        "agent.rounds" => value.parse::<u32>().is_ok_and(|n| n <= 20),
        // Checked where they are used, against what is installed then.
        _ => {
            !value.is_empty()
                && value.len() <= 200
                && !value.starts_with('-')
                && !value.chars().any(char::is_control)
        }
    };
    if ok {
        Ok(())
    } else {
        usage(format!(
            "{name} does not take {:?}. {}",
            clean_line(value),
            s.about
        ))
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Makes `p` and what is above it, open to its owner only.
pub(crate) fn private_dir(p: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(p)
}

/// Where this computer's half of the project at `root` is. Named by the
/// folder and not by anything in it: a repository from elsewhere cannot ask
/// for another project's secrets by calling itself that project (T191). And
/// by a mark in the project's own data that never travels: another project
/// in the folder of one that was deleted starts with nothing.
pub fn dir_of(root: &Path) -> Result<PathBuf> {
    let root = fs::canonicalize(root)?;
    let name: String = root
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "-_".contains(*c))
        .take(40)
        .collect();
    let id = blake3::hash(root.as_os_str().as_encoded_bytes()).to_hex();
    Ok(access::home()?
        .join(DIR)
        .join(format!("{name}-{}{}", &id[..16], mark(&root))))
}

fn mark_file(root: &Path) -> PathBuf {
    root.join(crate::repo::DIR).join("local").join("env-id")
}

/// The project's mark, or nothing when it has none yet.
fn mark(root: &Path) -> String {
    match read_text(&mark_file(root), 64) {
        Ok(Some(t)) if t.len() == 16 && t.bytes().all(|b| b.is_ascii_hexdigit()) => {
            format!("-{t}")
        }
        _ => String::new(),
    }
}

/// Gives the project a mark, if it has none, before anything is kept for it.
pub(crate) fn make_mark(root: &Path) -> Result<()> {
    if !mark(root).is_empty() {
        return Ok(());
    }
    let p = mark_file(root);
    let mut salt = [0u8; 8];
    getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
    let name = p.file_name().and_then(|n| n.to_str()).expect("it has one");
    let dir = Folder::open(root)?.make(Path::new(crate::repo::DIR).join("local"))?;
    // Two at once would each write their own: the file lock decides, and
    // then the first of them.
    let _held = crate::files::hold(root)?;
    if !mark(root).is_empty() {
        return Ok(());
    }
    if dir.kind(name)?.is_none() {
        dir.put_as(name, crate::crypto::hex(&salt).as_bytes(), true, false)?;
    }
    if mark(root).is_empty() {
        return usage(format!("{} is damaged; delete it", p.display()));
    }
    Ok(())
}

impl Local {
    /// This computer's half of the project at `root`.
    pub fn load(root: &Path) -> Result<Local> {
        let p = dir_of(root)?.join(STATE);
        match read_text(&p, STATE_MAX)? {
            None => Ok(Local::default()),
            Some(t) => serde_json::from_str(&t).or_else(|e| {
                usage(format!(
                    "{} cannot be read ({e}). Nothing was changed; mend it or move it away",
                    p.display()
                ))
            }),
        }
    }

    /// The value of a setting.
    pub fn setting(&self, name: &str) -> &str {
        self.settings.get(name).map_or_else(
            || {
                SETTINGS
                    .iter()
                    .find(|s| s.name == name)
                    .map_or("", |s| s.default)
            },
            String::as_str,
        )
    }

    /// What of this counts for a command of `run` (`None`: a person's own).
    /// A variable or secret that an agent set could make a program load that
    /// agent's code, so it counts in its own run and where commands are
    /// `boxed`. Everywhere else it waits until a person sets it too (T236).
    pub fn for_run(&self, run: Option<&str>, boxed: bool) -> Local {
        let mut l = self.clone();
        if !boxed {
            for (k, n) in self.agents(run) {
                l.map(k).remove(&n);
            }
        }
        l
    }

    /// Variables and secrets last set by an agent, other than in `run`.
    pub fn agents(&self, run: Option<&str>) -> Vec<(Kind, String)> {
        [(Kind::Var, &self.vars), (Kind::Secret, &self.secrets)]
            .into_iter()
            .flat_map(|(k, m)| m.keys().map(move |n| (k, n)))
            .filter(|(k, n)| {
                let of = || {
                    let all = self.changes.iter().rev();
                    all.filter(|c| c.kind == *k && c.name == **n)
                };
                let now = m_value(self, *k, n);
                // Taking back an agent's second value brings back its first.
                let last = of().next().map(|c| match c.undid {
                    Some(_) => of()
                        .find(|o| o.undid.is_none() && o.after.as_deref() == now)
                        .unwrap_or(c),
                    None => c,
                });
                last.is_some_and(|c| {
                    (c.agent.is_some() || c.run.is_some())
                        && (run.is_none() || c.run.as_deref() != run)
                })
            })
            .map(|(k, n)| (k, n.clone()))
            .collect()
    }

    /// How many cores commands use.
    pub fn cores(&self) -> usize {
        let all = std::thread::available_parallelism().map_or(1, usize::from);
        self.setting("jobs").parse().unwrap_or(all)
    }

    fn map(&mut self, k: Kind) -> &mut BTreeMap<String, String> {
        match k {
            Kind::Var => &mut self.vars,
            Kind::Secret => &mut self.secrets,
            Kind::Setting => &mut self.settings,
            Kind::Program => &mut self.programs,
        }
    }
}

fn m_value<'a>(l: &'a Local, k: Kind, name: &str) -> Option<&'a str> {
    let m = match k {
        Kind::Var => &l.vars,
        Kind::Secret => &l.secrets,
        Kind::Setting => &l.settings,
        Kind::Program => &l.programs,
    };
    m.get(name).map(String::as_str)
}

/// Changes this computer's half under its lock.
fn change<T>(root: &Path, f: impl FnOnce(&mut Local) -> Result<T>) -> Result<T> {
    make_mark(root)?;
    let d = dir_of(root)?;
    private_dir(&d)?;
    let Some(_held) = lockfile::lock(&d.join("lock"), lockfile::wait()?)? else {
        return usage("another command is changing this environment; try again");
    };
    let mut l = Local::load(root)?;
    l.root = fs::canonicalize(root)?;
    let r = f(&mut l)?;
    if l.changes.len() > CHANGES_MAX {
        let n = l.changes.len() - CHANGES_MAX;
        l.changes.drain(..n);
    }
    let raw = serde_json::to_vec_pretty(&l).map_err(io::Error::other)?;
    write_private(&d.join(STATE), &raw)?;
    Ok(r)
}

/// Writes a file only its owner can read, whole or not at all.
pub(crate) fn write_private(p: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut salt = [0u8; 8];
    getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
    let tmp = p.with_file_name(format!(".new-{}", crate::crypto::hex(&salt)));
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let r = (|| {
        let mut f = o.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        // A reader on Windows holds the old one for a moment.
        for n in 0.. {
            match fs::rename(&tmp, p) {
                Err(e) if n < 50 && e.kind() == io::ErrorKind::PermissionDenied => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                r => return r,
            }
        }
        Ok(())
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

/// Who changes something, and in which run.
#[derive(Debug, Clone, Default)]
pub struct Whose {
    /// Who.
    pub by: By,
    /// The run.
    pub run: Option<String>,
}

/// What gives agents more than a person gave them is a person's to turn on:
/// that work is merged unseen, that a run may do more than edit files, and
/// that commands get more of the person's own variables.
/// Taking something back is a change like any other.
fn for_a_person(l: &Local, who: &Whose, name: &str, value: Option<&str>) -> Result<()> {
    const MORE: &[(&str, &str)] = &[
        ("agent.merge", "on"),
        ("agent.permissions", "full"),
        ("inherit", "all"),
        ("inherit", "most"),
    ];
    let default = || Local::default().setting(name).to_string();
    let agent = who.by.agent.is_some() || who.run.is_some();
    if agent
        && MORE.iter().any(|(n, v)| {
            *n == name
                && l.setting(n) != *v
                // From `all` to `most` is less.
                && !(*v == "most" && l.setting(n) == "all")
                && value.map_or_else(default, String::from) == *v
        })
    {
        return usage(format!(
            "only a person turns this on, because it lets agents do more: `sc settings set {name} {}`",
            value.map_or_else(default, String::from)
        ));
    }
    Ok(())
}

fn put(
    l: &mut Local,
    who: &Whose,
    kind: Kind,
    name: &str,
    value: Option<String>,
) -> Result<Change> {
    if kind == Kind::Setting {
        for_a_person(l, who, name, value.as_deref())?;
    }
    // Whatever the program: it runs this project's code as the person (T440).
    if kind == Kind::Program
        && value.is_some()
        && value != l.programs.get(name).cloned()
        && (who.by.agent.is_some() || who.run.is_some())
    {
        return usage(format!(
            "only a person lets a program work in this project: `sc language on {name}`"
        ));
    }
    let m = l.map(kind);
    let before = match &value {
        Some(v) => m.insert(name.into(), v.clone()),
        None => m.remove(name),
    };
    let mut c = Change {
        id: l.changes.last().map_or(1, |c| c.id + 1),
        time: now(),
        person: who.by.person.clone(),
        agent: who.by.agent.clone(),
        run: who.run.clone(),
        kind,
        name: name.into(),
        before,
        after: value,
        gone: false,
        undid: None,
    };
    // A person who replaces or removes a secret means the old value to be
    // gone, from the record too. An agent's change can be undone.
    if kind == Kind::Secret && who.by.agent.is_none() {
        c.gone = c.before.take().is_some();
        for o in l
            .changes
            .iter_mut()
            .filter(|o| o.kind == kind && o.name == name)
        {
            o.gone |= o.before.take().is_some();
            o.after = o.after.take().map(|_| String::new());
        }
        c.after = c.after.map(|_| String::new());
    }
    l.changes.push(c.clone());
    Ok(c)
}

/// Sets (or, with `None`, takes away) a variable, a secret or a setting on
/// this computer, and puts that on record.
pub fn set(
    root: &Path,
    who: &Whose,
    kind: Kind,
    name: &str,
    value: Option<&str>,
) -> Result<Change> {
    match kind {
        Kind::Setting => match value {
            Some(v) => check_setting(name, v)?,
            None if SETTINGS.iter().any(|s| s.name == name) => {}
            None => check_setting(name, "")?,
        },
        Kind::Program => {}
        _ => var_name(name).map_err(EnvError::Usage)?,
    }
    if let Some(v) = value {
        if v.len() > VALUE_MAX {
            return usage(format!("{name} is longer than {VALUE_MAX} characters"));
        }
        if v.contains('\0') {
            return usage(format!("{name} holds a NUL character"));
        }
        if kind == Kind::Secret && v.trim().len() < SECRET_MIN {
            return usage(format!(
                "a secret needs at least {SECRET_MIN} characters: a shorter one cannot be hidden in what commands print. If it is no secret, set it as a variable"
            ));
        }
        if kind == Kind::Var
            && let Some(s) = secret_in(&format!("{name}={v}"))
        {
            return usage(format!(
                "{name} looks like a secret ({s}). Keep it as one, so it is hidden in what commands print: `sc env secret {name}`"
            ));
        }
    }
    change(root, |l| {
        if value.is_none() && !l.map(kind).contains_key(name) {
            return usage(format!("no {} {name} is set on this computer", kind.word()));
        }
        if value.is_some() && l.map(kind).len() >= NAMES_MAX {
            return usage(format!("there are {NAMES_MAX} already"));
        }
        put(l, who, kind, name, value.map(String::from))
    })
}

/// Takes back the change `id`, or the newest that was not taken back.
pub fn undo(root: &Path, who: &Whose, id: Option<u64>) -> Result<Change> {
    change(root, |l| {
        let undone: Vec<u64> = l.changes.iter().filter_map(|c| c.undid).collect();
        let open = |c: &&Change| c.undid.is_none() && !undone.contains(&c.id);
        let c = match id {
            Some(n) => match l.changes.iter().find(|c| c.id == n) {
                None => return usage(format!("there is no change {n} on record")),
                Some(c) if !open(&c) => {
                    return usage(format!("change {n} was taken back already, or is one"));
                }
                Some(c) => c.clone(),
            },
            // One whose old value is gone would stand in the way for ever.
            None => match l.changes.iter().rev().find(|c| {
                open(c)
                    && !c.gone
                    && !l
                        .changes
                        .iter()
                        .any(|o| o.id > c.id && o.kind == c.kind && o.name == c.name && open(&o))
            }) {
                None => match l.changes.iter().rev().find(open) {
                    None => return usage("there is nothing to take back"),
                    Some(c) => c.clone(),
                },
                Some(c) => c.clone(),
            },
        };
        let what = format!("{} {}", c.kind.word(), c.name);
        if c.gone {
            return usage(format!(
                "change {} cannot be taken back: the old value of {what} was not kept, because a person replaced it",
                c.id
            ));
        }
        if let Some(later) = l
            .changes
            .iter()
            .rev()
            .find(|o| o.kind == c.kind && o.name == c.name && open(o))
            .filter(|o| o.id != c.id)
        {
            return usage(format!(
                "{what} was changed again since (change {}); take that back first",
                later.id
            ));
        }
        let mut n = put(l, who, c.kind, &c.name, c.before.clone())?;
        n.undid = Some(c.id);
        *l.changes.last_mut().expect("just added") = n.clone();
        Ok(n)
    })
}

/// Variables any program needs to run, find its settings and reach the
/// internet.
pub const BASIC: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    // Windows.
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "USERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "COMMONPROGRAMFILES",
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
    "OS",
    // Proxies and certificates.
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
];

/// Words that mark a variable as holding a credential.
const CREDENTIAL: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "CREDENTIAL",
    "APIKEY",
    "API_KEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "SIGNING_KEY",
    "AUTH_KEY",
    "COOKIE",
    "SESSION_KEY",
    "CONNECTION_STRING",
    "DATABASE_URL",
];

fn looks_like_a_credential(name: &str, value: &OsStr) -> bool {
    let up = name.to_ascii_uppercase();
    CREDENTIAL.iter().any(|w| up.contains(w))
        || up.ends_with("_KEY")
        || up.ends_with("_PAT")
        || secret_in(&format!("{name}={}", value.to_string_lossy())).is_some()
}

/// Sorts a person's own variables into those an agent's commands get and
/// the names of those they do not (setting `inherit`).
pub fn inherited(
    mode: &str,
    all: impl Iterator<Item = (OsString, OsString)>,
) -> (Vec<(OsString, OsString)>, Vec<String>) {
    let (mut give, mut left) = (vec![], vec![]);
    for (k, v) in all {
        let name = k.to_string_lossy().into_owned();
        let basic = BASIC.contains(&name.to_ascii_uppercase().as_str());
        let ok = basic
            || (!own_variable(&name)
                && match mode {
                    "all" => true,
                    "basic" => false,
                    _ => !looks_like_a_credential(&name, &v),
                });
        if ok {
            give.push((k, v));
        } else if !own_variable(&name) {
            left.push(name);
        }
    }
    left.sort();
    (give, left)
}

/// The variables of one command, and the secrets among them.
#[derive(Debug, Clone, Default)]
pub struct Vars {
    /// Everything to set.
    pub all: Vec<(OsString, OsString)>,
    /// Those of the project only, without secrets: what differs from the
    /// environment it was made from.
    pub own: Vec<(String, String)>,
    /// Values to hide in what the command prints: the project's secrets, and
    /// whatever else in it looks like a credential.
    pub secrets: Vec<(String, String)>,
    /// Secrets the project names and nobody set here.
    pub missing: Vec<String>,
}

fn same_name(a: &OsStr, b: &OsStr) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn put_var(v: &mut Vec<(OsString, OsString)>, k: &str, x: impl Into<OsString>) {
    v.retain(|(n, _)| !same_name(n, OsStr::new(k)));
    v.push((k.into(), x.into()));
}

/// The environment of a command in `work`, a copy of the project: `base`,
/// then what makes tools use every core, then the project's variables, then
/// this computer's, then its secrets.
pub fn vars(p: &Project, l: &Local, work: &Path, base: Vec<(OsString, OsString)>) -> Vars {
    let mut all = base;
    // Who works and for which run; its keys stay out of builds.
    const KEEP: &[&str] = &[
        "SC_HOME",
        "SC_AGENT",
        "SC_PERSON",
        "SC_MODEL",
        "SC_AGENT_RUN",
    ];
    all.retain(|(k, _)| {
        let k = k.to_string_lossy().to_ascii_uppercase();
        !k.starts_with("SC_") || KEEP.contains(&k.as_str())
    });
    let cores = l.cores().to_string();
    let limited = l.setting("jobs") != "all";
    let mut own: Vec<(String, String)> = vec![];
    // Tools that use one core unless told otherwise. What is set already,
    // by the person or below, wins.
    let mut full = vec![
        ("CMAKE_BUILD_PARALLEL_LEVEL", cores.clone()),
        ("CTEST_PARALLEL_LEVEL", cores.clone()),
        // node-gyp, which builds native parts of npm packages.
        ("JOBS", cores.clone()),
    ];
    if !cfg!(windows) {
        // Windows' nmake reads this one too, and does not know -j.
        full.push(("MAKEFLAGS", format!("-j{cores}")));
    }
    if limited {
        // These use every core by themselves.
        full.push(("CARGO_BUILD_JOBS", cores.clone()));
        full.push(("RUST_TEST_THREADS", cores.clone()));
        full.push(("GOMAXPROCS", cores.clone()));
    }
    for (k, v) in full {
        if !all.iter().any(|(n, _)| same_name(n, OsStr::new(k))) {
            own.push((k.into(), v));
        }
    }
    let here = work.display().to_string();
    for (k, v) in &p.vars {
        own.retain(|(n, _)| n != k);
        own.push((
            k.clone(),
            v.replace("{root}", &here).replace("{cores}", &cores),
        ));
    }
    for (k, v) in &l.vars {
        own.retain(|(n, _)| n != k);
        own.push((k.clone(), v.clone()));
    }
    for (k, v) in &own {
        put_var(&mut all, k, v);
    }
    let mut dirs: Vec<PathBuf> = p.paths.iter().map(|d| work.join(d)).collect();
    // `sc` itself, last, so that it hides no other program.
    let me = std::env::current_exe()
        .ok()
        .and_then(|e| Some(e.parent()?.to_path_buf()));
    let old = all
        .iter()
        .find(|(n, _)| same_name(n, OsStr::new("PATH")))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let old: Vec<PathBuf> = std::env::split_paths(&old).collect();
    let me = me.filter(|m| !old.contains(m));
    if !dirs.is_empty() || me.is_some() {
        dirs.extend(old);
        dirs.extend(me);
        if let Ok(v) = std::env::join_paths(&dirs) {
            put_var(&mut all, "PATH", v);
        }
    }
    for (k, v) in &l.secrets {
        put_var(&mut all, k, v);
        own.retain(|(n, _)| n != k);
    }
    let secrets = hidden(l, &all);
    let missing = p
        .secrets
        .iter()
        .filter(|n| !l.secrets.contains_key(*n) && !all.iter().any(|(k, _)| k == n.as_str()))
        .cloned()
        .collect();
    Vars {
        all,
        own,
        secrets,
        missing,
    }
}

/// What to hide of `l`'s secrets and of `more`, variables that go with them.
pub fn hidden(l: &Local, more: &[(OsString, OsString)]) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = l
        .secrets
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, x) in more {
        let (k, x) = (k.to_string_lossy(), x.to_string_lossy());
        // Short ones, and places on this computer, stand in ordinary output
        // too. What only begins like a place is none.
        let place = x.starts_with(['/', '~']) || x.contains(":\\");
        let place =
            place && !x.contains('\n') && (x.starts_with('~') || Path::new(x.as_ref()).exists());
        let plain = x.trim().len() < 12 || place;
        if !l.secrets.contains_key(k.as_ref())
            && !plain
            && looks_like_a_credential(&k, OsStr::new(x.as_ref()))
        {
            v.push((k.into_owned(), x.into_owned()));
        }
    }
    v
}

/// Files among `paths` (from `root`) that hold the value of one of this
/// project's secrets, with that secret's name. The scanner knows secrets by
/// their shape; this knows these by heart (T193).
pub fn leaks<'a>(
    root: &Path,
    paths: impl Iterator<Item = &'a str>,
    secrets: &BTreeMap<String, String>,
) -> Result<Vec<(String, String)>> {
    let hide = crate::hide::Hide::new(secrets.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    let mut out = vec![];
    if hide.is_empty() {
        return Ok(out);
    }
    for p in paths {
        let f = root.join(p);
        match fs::symlink_metadata(&f) {
            Ok(m) if m.is_file() => {}
            _ => continue,
        }
        if let Some(n) = hide.find_in(io::BufReader::with_capacity(1 << 20, fs::File::open(f)?))? {
            out.push((p.to_string(), n));
        }
    }
    Ok(out)
}

/// Refuses `changes` in `root` when a public file among them holds the
/// value of a secret.
pub fn no_leaks(
    root: &Path,
    changes: &[crate::repo::Change],
    secrets: &BTreeMap<String, String>,
) -> Result<()> {
    let public = changes
        .iter()
        .filter(|c| c.class == crate::policy::Class::Public && c.change != "deleted")
        .map(|c| c.path.as_str());
    let found = leaks(root, public, secrets)?;
    if found.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = found
        .iter()
        .map(|(p, n)| format!("{} holds the value of {n}", clean_line(p)))
        .collect();
    usage(format!(
        "nothing was committed: {}. Read it from the variable instead",
        list.join("; ")
    ))
}
