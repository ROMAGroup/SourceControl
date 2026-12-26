//! Which debuggers there are, and how each is started for a command that
//! someone typed. The project chooses none of them (T471): `sc` starts only
//! what is named here, from the person's own PATH or the folder where their
//! VS Code keeps the extensions they installed.

use super::{Result, usage};
use crate::access::clean_line;
use crate::language::servers;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Of what debuggers offer to stop at by themselves, what is always asked
/// for: an error that nobody catches, and a panic.
pub const STOPS_AT: &[&str] = &["rust_panic", "uncaught", "Unhandled", "unrecovered-panic"];

/// What kind of program is to be debugged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// One for the computer itself: Rust, C, C++, Zig.
    Native,
    /// Go, which its debugger builds.
    Go,
    /// Python.
    Python,
    /// Dart.
    Dart,
}

/// A debugger that `sc` knows.
pub struct Adapter {
    /// Its name.
    pub name: &'static str,
    /// What it is for, in words.
    pub about: &'static str,
    /// For which programs.
    pub kind: Kind,
    /// Where its makers say how to get it.
    pub get: &'static str,
}

const LLDB: Adapter = Adapter {
    name: "lldb-dap",
    about: "Rust, C and C++",
    kind: Kind::Native,
    get: "https://lldb.llvm.org/resources/lldbdap.html",
};
const CODELLDB: Adapter = Adapter {
    name: "codelldb",
    about: "Rust, C and C++",
    kind: Kind::Native,
    get: "https://github.com/vadimcn/codelldb",
};
const GDB: Adapter = Adapter {
    name: "gdb",
    about: "Rust, C and C++ (version 14 or later)",
    kind: Kind::Native,
    get: "https://sourceware.org/gdb/download/",
};
const DLV: Adapter = Adapter {
    name: "dlv",
    about: "Go",
    kind: Kind::Go,
    get: "https://github.com/go-delve/delve/tree/master/Documentation/installation",
};
const DEBUGPY: Adapter = Adapter {
    name: "debugpy",
    about: "Python (its package debugpy)",
    kind: Kind::Python,
    get: "https://github.com/microsoft/debugpy",
};
const DART: Adapter = Adapter {
    name: "dart",
    about: "Dart",
    kind: Kind::Dart,
    get: "https://dart.dev/get-dart",
};

/// All of them; of one kind the first that is there is used. On Windows
/// CodeLLDB comes first: it reads what Microsoft's linker writes best.
#[cfg(windows)]
pub const ALL: &[Adapter] = &[CODELLDB, LLDB, GDB, DLV, DEBUGPY, DART];
/// All of them; of one kind the first that is there is used.
#[cfg(not(windows))]
pub const ALL: &[Adapter] = &[LLDB, CODELLDB, GDB, DLV, DEBUGPY, DART];

/// Where the person's own things are.
pub struct Look<'a> {
    /// The project, or an agent's copy of it.
    pub work: &'a Path,
    /// PATH without the project's folders.
    pub dirs: &'a [PathBuf],
}

const EXE: &str = std::env::consts::EXE_SUFFIX;

impl Look<'_> {
    /// The newest version of an extension that the person installed in VS
    /// Code.
    fn extension(&self, name: &str) -> Option<PathBuf> {
        let home = std::env::home_dir().filter(|h| h.is_absolute())?;
        let mut all: Vec<(Vec<u64>, PathBuf)> = vec![];
        for d in [".vscode/extensions", ".vscode-insiders/extensions"] {
            for e in std::fs::read_dir(home.join(d))
                .into_iter()
                .flatten()
                .flatten()
            {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Some(v) = n.strip_prefix(name).and_then(|r| r.strip_prefix('-')) {
                    let v = v.split(['.', '-']).map_while(|x| x.parse().ok()).collect();
                    all.push((v, e.path()));
                }
            }
        }
        all.sort();
        all.pop().map(|(_, p)| p)
    }

    fn on_path(&self, names: &[String]) -> Option<PathBuf> {
        names
            .iter()
            .find_map(|n| servers::find(self.work, self.dirs, n))
    }

    /// Where `a` is. Starts nothing, so what only the program itself knows
    /// (its version, a package it needs) shows when it is started.
    pub fn find(&self, a: &Adapter) -> Option<PathBuf> {
        let one = |n: &str| self.on_path(&[n.to_string()]);
        match a.name {
            "lldb-dap" => {
                let mut names = vec!["lldb-dap".to_string()];
                names.extend((18..40).rev().map(|n| format!("lldb-dap-{n}")));
                self.on_path(&names).or_else(|| {
                    let d = PathBuf::from(std::env::var_os("ProgramFiles")?);
                    let p = d.join("LLVM\\bin\\lldb-dap.exe");
                    (cfg!(windows) && d.is_absolute() && p.is_file()).then_some(p)
                })
            }
            "codelldb" => one("codelldb").or_else(|| {
                let p = self
                    .extension("vadimcn.vscode-lldb")?
                    .join("adapter")
                    .join(format!("codelldb{EXE}"));
                p.is_file().then_some(p)
            }),
            "debugpy" => self.python(),
            n => one(n),
        }
    }

    fn python(&self) -> Option<PathBuf> {
        self.on_path(&["python3".into(), "python".into()])
    }

    /// The interpreter that a Python program of the project's runs with: the
    /// one of its virtual environment, if it has one.
    fn interpreter(&self) -> Option<PathBuf> {
        [".venv", "venv"]
            .iter()
            .flat_map(|v| {
                let d = self.work.join(v);
                [d.join("bin/python"), d.join("Scripts\\python.exe")]
            })
            .find(|p| p.is_file())
            .or_else(|| self.python())
    }
}

/// Whether the interpreter at `python` has debugpy among its packages.
fn has_debugpy(python: &Path) -> bool {
    let Some(top) = python.parent().and_then(Path::parent) else {
        return false;
    };
    let mut at = vec![top.join("Lib")];
    for e in std::fs::read_dir(top.join("lib"))
        .into_iter()
        .flatten()
        .flatten()
    {
        at.push(e.path());
    }
    at.iter().any(|d| {
        d.join("site-packages/debugpy").is_dir() || d.join("dist-packages/debugpy").is_dir()
    })
}

/// What is to be debugged, as far as the command says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Its kind.
    pub kind: Kind,
    /// A command that builds it, and says as JSON what it built (Cargo's).
    pub build: Option<String>,
    /// The program, a file or a folder with a package, as it was typed; empty
    /// until it is built.
    pub program: String,
    /// `test` or `debug` for Go; `module` for Python's `-m`.
    pub how: &'static str,
    /// Its arguments.
    pub args: Vec<String>,
}

/// The words of a command, as a shell that knows only quotes would have
/// them. Nothing in them is run or filled in.
pub fn split(s: &str) -> Result<Vec<String>> {
    let mut v = vec![];
    let mut now: Option<String> = None;
    let mut quote: Option<char> = None;
    let mut c = s.chars().peekable();
    while let Some(x) = c.next() {
        match (quote, x) {
            (Some(q), x) if x == q => quote = None,
            // On Windows a `\` is what paths are made of.
            (None | Some('"'), '\\')
                if c.peek().is_some_and(|n| {
                    *n == '"' || !cfg!(windows) && (*n == '\\' || quote.is_none())
                }) =>
            {
                now.get_or_insert_default().extend(c.next());
            }
            (Some(_), x) => now.get_or_insert_default().push(x),
            (None, '"' | '\'') => {
                quote = Some(x);
                now.get_or_insert_default();
            }
            (None, x) if x.is_whitespace() => v.extend(now.take()),
            (None, x) => now.get_or_insert_default().push(x),
        }
    }
    if quote.is_some() {
        return usage("a quote in the command does not end");
    }
    v.extend(now);
    Ok(v)
}

/// Options of Cargo's that take the next word.
const WITH_VALUE: &[&str] = &[
    "-p",
    "--package",
    "--exclude",
    "--bin",
    "--example",
    "--test",
    "--bench",
    "-F",
    "--features",
    "--target",
    "--target-dir",
    "--manifest-path",
    "--profile",
    "-j",
    "--jobs",
    "--config",
    "-Z",
    "--lockfile-path",
];

fn stem(s: &str) -> String {
    let n = s.rsplit(['/', '\\']).next().unwrap_or(s);
    let n = n.to_ascii_lowercase();
    n.strip_suffix(".exe").unwrap_or(&n).to_string()
}

fn is_python(s: &str) -> bool {
    let n = stem(s);
    let v = n.strip_prefix("python").or(n.strip_prefix("py"));
    v.is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

/// What the command `words` is to debug, in the folder `work`.
pub fn plan(work: &Path, words: &[String]) -> Result<Plan> {
    let Some(first) = words.first() else {
        return usage(
            "say what to debug: a program and its arguments, or a command such as `cargo run`",
        );
    };
    let second = words.get(1).map(String::as_str).unwrap_or_default();
    let of = |kind, program: &str, how, args: &[String]| Plan {
        kind,
        build: None,
        program: program.into(),
        how,
        args: args.to_vec(),
    };
    match stem(first).as_str() {
        "cargo" => return cargo(&words[1..]),
        "go" if second == "run" || second == "test" => {
            let (program, args) = match words.get(2) {
                Some(p) if !p.starts_with('-') => (p.as_str(), &words[3..]),
                _ => (".", &words[2..]),
            };
            if second == "run" {
                return Ok(of(Kind::Go, program, "debug", args));
            }
            // `go test` names the options of the test itself without `test.`.
            let args: Vec<String> = args
                .iter()
                .map(|a| match a.trim_start_matches('-') {
                    n if a.starts_with('-') && !n.starts_with("test.") => format!("-test.{n}"),
                    _ => a.clone(),
                })
                .collect();
            return Ok(of(Kind::Go, program, "test", &args));
        }
        "dart" if second == "run" && words.len() > 2 => {
            return Ok(of(Kind::Dart, &words[2], "debug", &words[3..]));
        }
        "dart" if second.ends_with(".dart") => {
            return Ok(of(Kind::Dart, second, "debug", &words[2..]));
        }
        _ if is_python(first) && words.len() > 1 => {
            if second == "-m" && words.len() > 2 {
                return Ok(of(Kind::Python, &words[2], "module", &words[3..]));
            }
            if second.starts_with('-') {
                return usage("say the Python file, or `-m` and a module");
            }
            return Ok(of(Kind::Python, second, "debug", &words[2..]));
        }
        _ => {}
    }
    let end = first.rsplit('.').next().unwrap_or_default();
    let kind = match end.to_ascii_lowercase().as_str() {
        "py" => Kind::Python,
        "dart" => Kind::Dart,
        "go" => Kind::Go,
        "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" => {
            return usage("there is no debugger for JavaScript and TypeScript here yet");
        }
        "sh" | "bat" | "cmd" | "ps1" => {
            return usage(
                "a script of the shell cannot be debugged: say the program that it starts",
            );
        }
        _ => {
            let p = work.join(first);
            let go = p.is_dir()
                && std::fs::read_dir(&p)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .any(|e| e.path().extension().is_some_and(|x| x == "go"));
            if go { Kind::Go } else { Kind::Native }
        }
    };
    Ok(of(kind, first, "debug", &words[1..]))
}

/// `cargo run` and `cargo test` as a build that says what it made.
fn cargo(words: &[String]) -> Result<Plan> {
    let mut words = words.to_vec();
    let mut more = vec![];
    if let Some(i) = words.iter().position(|w| w == "--") {
        more = words.split_off(i + 1);
        words.pop();
    }
    // `cargo +nightly run`
    let chosen = words.first().filter(|w| w.starts_with('+')).cloned();
    let mut rest = words.into_iter().skip(usize::from(chosen.is_some()));
    let what = rest.next().unwrap_or_default();
    let mut build: Vec<String> = vec!["cargo".into()];
    build.extend(chosen);
    let mut args = vec![];
    let test = match what.as_str() {
        "run" | "r" => false,
        "test" | "t" | "bench" => true,
        w => {
            return usage(format!(
                "`cargo {}` starts no program to debug: use `cargo run` or `cargo test`",
                clean_line(w)
            ));
        }
    };
    if test {
        let what = if what == "bench" { "bench" } else { "test" };
        build.extend([what.to_string(), "--no-run".into()]);
    } else {
        build.push("build".into());
    }
    build.push("--message-format=json-render-diagnostics".into());
    let mut value = false;
    for w in rest {
        if !value && !w.starts_with('-') {
            // The names of tests are for the program, and so are the words
            // after `cargo run` without `--`.
            args.push(w);
            continue;
        }
        value = !value && WITH_VALUE.contains(&w.as_str());
        if w != "--no-run" && !w.starts_with("--message-format") {
            build.push(w);
        }
    }
    args.extend(more);
    Ok(Plan {
        kind: Kind::Native,
        build: Some(
            build
                .iter()
                .map(|w| quoted(w))
                .collect::<Vec<_>>()
                .join(" "),
        ),
        program: String::new(),
        how: "debug",
        args,
    })
}

/// `s` as one word for the system's shell.
pub fn quoted(s: &str) -> String {
    let plain = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=:,@+\\".contains(&b));
    if plain && (cfg!(windows) || !s.contains('\\')) {
        s.into()
    } else if cfg!(windows) {
        format!("\"{}\"", s.replace('"', "\\\""))
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// A program that Cargo made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// It.
    pub program: PathBuf,
    /// The folder of its package.
    pub package: PathBuf,
    /// A test: it starts in that folder.
    pub test: bool,
}

/// The program that a build of Cargo's made, from what it printed.
pub fn built(said: &str) -> Result<Built> {
    let mut all: Vec<(String, String, Built)> = vec![];
    for l in said.lines().filter(|l| l.starts_with('{')) {
        let Ok(v) = serde_json::from_str::<Value>(l) else {
            continue;
        };
        let Some(p) = v["executable"].as_str() else {
            continue;
        };
        let word = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let from = Path::new(v["manifest_path"].as_str().unwrap_or_default());
        all.push((
            word(&v["target"]["kind"][0]),
            word(&v["target"]["name"]),
            Built {
                program: p.into(),
                package: from.parent().unwrap_or(Path::new("")).into(),
                test: v["profile"]["test"] == true,
            },
        ));
    }
    match all.as_slice() {
        [] => usage("the build made no program to start"),
        [(_, _, b)] => Ok(b.clone()),
        many => {
            // As `cargo run` chooses.
            let by_name = many.iter().find(|(kind, name, b)| {
                kind == "bin"
                    && std::fs::read_to_string(b.package.join("Cargo.toml"))
                        .is_ok_and(|t| servers::value_of(&t, "default-run").as_ref() == Some(name))
            });
            if let Some((_, _, b)) = by_name.filter(|b| !b.2.test) {
                return Ok(b.clone());
            }
            let test = many.iter().any(|m| m.2.test);
            let v: Vec<String> = many
                .iter()
                .map(|(k, n, ..)| match k.as_str() {
                    "test" => format!("--test {n}"),
                    "example" => format!("--example {n}"),
                    "bin" => format!("--bin {n}"),
                    "bench" => format!("--bench {n}"),
                    _ => format!("-p {n} --lib"),
                })
                .take(20)
                .collect();
            usage(format!(
                "that builds {} programs. Say which: `cargo {}` with {}",
                many.len(),
                if test { "test" } else { "run" },
                clean_line(&v.join(", or "))
            ))
        }
    }
}

/// How a debugger is started, and what it is told to start.
pub struct Start {
    /// It and its arguments.
    pub argv: Vec<OsString>,
    /// Folders that a sandbox has to show it.
    pub show: Vec<PathBuf>,
    /// It is reached over a socket: `sc` stands between ([`super::relay`]).
    pub socket: bool,
    /// The `launch` request.
    pub launch: Value,
    /// It takes no more places to stop at once it was told to start.
    pub launch_last: bool,
    /// Functions to stop in: where Rust goes when it panics, and `main`.
    pub functions: Vec<&'static str>,
}

/// What a program starts with.
pub struct Program<'a> {
    /// The plan, with the program that was built.
    pub plan: &'a Plan,
    /// The program, whole.
    pub path: &'a Path,
    /// Where it starts.
    pub folder: &'a Path,
    /// Variables that it gets besides those of the debugger.
    pub vars: &'a [(String, String)],
    /// Stop at its beginning.
    pub entry: bool,
    /// A folder for what a debugger builds.
    pub scratch: &'a Path,
    /// Where LLDB has what it prints go, if not where LLDB would.
    pub prints: Option<&'a [String; 2]>,
}

/// Has LLDB read nothing that lies in the project, or beside the program,
/// as commands; gives the program an empty input, or it would wait for a
/// terminal that is not there; and shows it Rust's own types.
fn lldb_first(views: Option<&Path>, prints: Option<&[String; 2]>) -> Vec<String> {
    let mut v = vec![
        "settings set target.load-cwd-lldbinit false".to_string(),
        "settings set target.load-script-from-symbol-file false".into(),
        format!(
            "settings set target.input-path {}",
            if cfg!(windows) { "NUL" } else { "/dev/null" }
        ),
    ];
    if let Some([out, err]) = prints {
        v.push(format!("settings set target.output-path {out}"));
        v.push(format!("settings set target.error-path {err}"));
    }
    if let Some(d) = views {
        let d = d.display();
        // Rust's own scripts want a later LLDB for these alone.
        for (name, is) in [
            ("GetValueAsAddress", "v.GetValueAsUnsigned()"),
            (
                "GetSyntheticValue",
                "(lambda w: (w.SetPreferSyntheticValue(True), w)[1])(v.GetNonSyntheticValue())",
            ),
        ] {
            v.push(format!("script import lldb; hasattr(lldb.SBValue, '{name}') or setattr(lldb.SBValue, '{name}', lambda v: {is})"));
        }
        v.push(format!("command script import \"{d}/lldb_lookup.py\""));
        v.push(format!("command source -s true \"{d}/lldb_commands\""));
    }
    v
}

/// How to start `a`, found at `found`, for `p`.
pub fn start(a: &Adapter, found: &Path, look: &Look, p: &Program) -> Result<Start> {
    let rust = look.work.join("Cargo.toml").is_file() || p.plan.build.is_some();
    let views = rust.then(|| servers::rust_views(look.work)).flatten();
    let vars: serde_json::Map<String, Value> =
        p.vars.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    let program = p.path.display().to_string();
    let mut launch = json!({
        "name": "sc", "type": a.name, "request": "launch",
        "program": program, "args": p.plan.args,
        "cwd": p.folder.display().to_string(), "env": vars, "stopOnEntry": p.entry,
    });
    let mut to = Start {
        argv: vec![found.into()],
        show: vec![],
        socket: false,
        launch: Value::Null,
        launch_last: false,
        functions: vec![],
    };
    match a.name {
        "lldb-dap" => {
            launch["type"] = "lldb".into();
            launch["initCommands"] = json!(lldb_first(views.as_deref(), p.prints));
            // Its version 18 takes these only so; later ones do too.
            launch["env"] = p.vars.iter().map(|(k, v)| format!("{k}={v}")).collect();
            if rust {
                to.functions.push("rust_panic");
            }
        }
        "codelldb" => {
            // It knows Rust's types and panics itself.
            launch["initCommands"] = json!(lldb_first(None, p.prints));
            launch["terminal"] = "console".into();
            if rust {
                launch["sourceLanguages"] = json!(["rust"]);
            }
            // Its own LLDB lies beside it.
            let real = found.canonicalize().unwrap_or_else(|_| found.into());
            to.show
                .extend(real.ancestors().nth(2).map(Path::to_path_buf));
        }
        "gdb" => {
            to.launch_last = true;
            let mut safe = "$debugdir:$datadir/auto-load".to_string();
            if let Some(d) = &views {
                let d = d.display();
                safe = format!("{safe}:{d}");
                // Without a word about it: that would be the program's.
                let py = format!(
                    "python import sys; sys.path.insert(0, {0:?}); gdb.execute('directory ' + {0:?}, False, True)",
                    d.to_string()
                );
                to.argv.extend(["-iex".into(), py.into()]);
            }
            // Neither `.gdbinit` nor scripts beside or in the program, and
            // nothing fetched for it.
            for x in [
                format!("set auto-load safe-path {safe}"),
                "set debuginfod enabled off".into(),
            ] {
                to.argv.extend(["-iex".into(), x.into()]);
            }
            to.argv
                .extend(["-q", "-nx", "-i", "dap"].map(OsString::from));
            launch["stopAtBeginningOfMainSubprogram"] = p.entry.into();
            if rust {
                // As this and that release of Rust names it.
                to.functions.extend([
                    "rust_panic",
                    "__rustc::rust_panic",
                    "std::panicking::rust_panic",
                ]);
            }
        }
        "dlv" => {
            to.argv.push("dap".into());
            to.argv.push("--client-addr".into());
            to.socket = true;
            launch["type"] = "go".into();
            launch["mode"] = p.plan.how.into();
            // Go builds where the module is, not where its debugger works.
            if p.path.is_dir() {
                launch["dlvCwd"] = program.clone().into();
                launch["program"] = ".".into();
            } else {
                let at = p.path.parent().unwrap_or(p.path);
                launch["dlvCwd"] = at.display().to_string().into();
            }
            // Beside the project's files otherwise.
            launch["output"] = p
                .scratch
                .join(format!("sc-debug-{}{EXE}", std::process::id()))
                .display()
                .to_string()
                .into();
            launch["outputMode"] = "remote".into();
        }
        "debugpy" => {
            let Some(own) = look.interpreter() else {
                return usage("there is no Python here");
            };
            // The project's Python has it when somebody put it there; else
            // the person's, or the one that their VS Code brought.
            let code = look
                .extension("ms-python.debugpy")
                .map(|d| d.join("bundled/libs"))
                .filter(|d| d.join("debugpy/adapter").is_dir());
            to.argv = if has_debugpy(&own) {
                vec![own.clone().into(), "-m".into(), "debugpy.adapter".into()]
            } else if let Some(libs) = code {
                let at = libs.join("debugpy/adapter").into();
                to.show.push(libs);
                vec![own.clone().into(), at]
            } else {
                vec![found.into(), "-m".into(), "debugpy.adapter".into()]
            };
            if !own.starts_with(look.work) {
                to.show.push(own.clone());
            }
            launch["type"] = "python".into();
            launch["python"] = json!([own.display().to_string()]);
            launch["console"] = "internalConsole".into();
            launch["redirectOutput"] = true.into();
            // A second session for each process that it starts is not asked
            // for: those run on.
            launch["subProcess"] = false.into();
            launch["justMyCode"] = true.into();
            if p.plan.how == "module" {
                launch["module"] = p.plan.program.clone().into();
                launch
                    .as_object_mut()
                    .expect("made above")
                    .remove("program");
            }
        }
        _ => {
            let own = found
                .canonicalize()
                .ok()
                .and_then(|p| Some(p.parent()?.join("cache/dart-sdk/bin")))
                .map(|d| d.join(format!("dart{EXE}")))
                .filter(|p| p.is_file());
            to.argv = vec![
                own.unwrap_or_else(|| found.into()).into(),
                "--suppress-analytics".into(),
                "debug_adapter".into(),
            ];
            launch["console"] = "debugConsole".into();
        }
    }
    // Before `main` there is nothing to see of the program.
    let main = match a.name {
        "lldb-dap" | "codelldb" => Some("main"),
        "dlv" => Some("main.main"),
        _ => None,
    };
    if let Some(main) = main.filter(|_| p.entry) {
        launch["stopOnEntry"] = false.into();
        to.functions.push(main);
    }
    to.launch = launch;
    Ok(to)
}

/// Past the comment or the text that begins at `i`, or `i`.
fn past_no_code(c: &[char], mut i: usize) -> usize {
    let starts = |i: usize, w: &str| w.chars().enumerate().all(|(n, x)| c.get(i + n) == Some(&x));
    if starts(i, "//") {
        while i < c.len() && c[i] != '\n' {
            i += 1;
        }
    } else if starts(i, "/*") {
        // They can stand in one another.
        let mut deep = 0;
        while i < c.len() {
            let (n, d) = match () {
                () if starts(i, "/*") => (2, 1),
                () if starts(i, "*/") => (2, -1),
                () => (1, 0),
            };
            (i, deep) = (i + n, deep + d);
            if deep == 0 {
                break;
            }
        }
    } else if let Some(q @ ('"' | '\'')) = c.get(i) {
        let raw = i > 0 && c[i - 1] == 'r';
        let three = q.to_string().repeat(3);
        let end = if starts(i, &three) {
            three
        } else {
            q.to_string()
        };
        i += end.len();
        // How deep in code that stands in the text, for each text around.
        let mut around: Vec<(String, bool, usize)> = vec![(end, raw, 0)];
        while i < c.len()
            && let Some((end, raw, deep)) = around.last_mut()
        {
            if *deep == 0 {
                if starts(i, end) {
                    i += end.len();
                    around.pop();
                } else if !*raw && starts(i, "${") {
                    (i, *deep) = (i + 2, 1);
                } else {
                    i += if c[i] == '\\' && !*raw { 2 } else { 1 };
                }
                continue;
            }
            match c[i] {
                '{' => *deep += 1,
                '}' => *deep -= 1,
                q @ ('"' | '\'') => {
                    let three = q.to_string().repeat(3);
                    let end = if starts(i, &three) {
                        three
                    } else {
                        q.to_string()
                    };
                    i += end.len();
                    let raw = c[i - end.len() - 1] == 'r';
                    around.push((end, raw, 0));
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
    }
    i.min(c.len())
}

/// Where a Dart program can be stopped before all of its `main`, as its
/// debugger has no stop at the beginning: on the line of the last parameter, or
/// of the name when it has none. A line in `main` can hold a function that runs
/// later.
pub fn main_of_dart(text: &str) -> Option<u64> {
    let c: Vec<char> = text.chars().collect();
    let word = |x: char| x.is_alphanumeric() || x == '_' || x == '$';
    let (mut i, mut deep, mut found, mut before) = (0, 0i64, None, ' ');
    let mut given = None;
    while i < c.len() {
        let on = past_no_code(&c, i);
        if on > i {
            before = ' ';
            i = on;
            continue;
        }
        let x = c[i];
        if deep == 0 {
            if x == '{' || x == '=' && c.get(i + 1) == Some(&'>') {
                if let Some(at) = found {
                    return Some(1 + c[..at].iter().filter(|x| **x == '\n').count() as u64);
                }
            } else if x == ';' {
                found = None;
            } else if !word(before) && c[i..].starts_with(&['m', 'a', 'i', 'n']) {
                let next = c[i + 4..].iter().find(|x| !x.is_whitespace());
                let whole = c.get(i + 4).is_none_or(|x| !word(*x));
                found = (whole && next == Some(&'(')).then_some(i);
            }
        }
        if deep > 0 && found.is_some() {
            // What a parameter is when it is not given names none.
            match given {
                None if x == '=' => given = Some(deep),
                Some(at) if deep < at || deep == at && x == ',' => given = None,
                _ => {}
            }
            if given.is_none() && word(x) {
                found = Some(i);
            }
        }
        match x {
            '{' | '(' | '[' => deep += 1,
            '}' | ')' | ']' => deep -= 1,
            _ => {}
        }
        before = x;
        i += 1;
    }
    None
}

/// What could be debugged in the project at `work`, worked out from its
/// files.
pub fn guess(work: &Path) -> Vec<String> {
    let has = |f: &str| work.join(f).is_file();
    let mut v = vec![];
    if has("Cargo.toml") {
        v.push("cargo run".into());
    }
    if has("go.mod") {
        v.push(
            if has("main.go") {
                "go run ."
            } else {
                "go test ."
            }
            .into(),
        );
    }
    for f in ["main.py", "app.py", "manage.py"] {
        if has(f) {
            v.push(format!("python {f}"));
        }
    }
    if has("pubspec.yaml") && !has("lib/main.dart") {
        for e in std::fs::read_dir(work.join("bin"))
            .into_iter()
            .flatten()
            .flatten()
            .take(100)
        {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.ends_with(".dart") && !n.contains(char::is_whitespace) {
                v.push(format!("dart run bin/{n}"));
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn of(s: &str) -> Plan {
        plan(Path::new("/nowhere"), &split(s).unwrap()).unwrap()
    }

    #[test]
    fn where_main_of_a_dart_program_begins() {
        for (text, line) in [
            ("void main() {\n  print(1);\n}\n", Some(1)),
            ("\nmain() => print(1);", Some(2)),
            (
                "// main() {\nFuture<void>\nmain(List<String> a) async {\n}",
                Some(3),
            ),
            ("/* a /* main() { */\n */ main() {}", Some(2)),
            (
                "var s = 'main() {';\nvar t = r'\\';\nvar u = \"\"\"\nmain() {\n\"\"\";\nvoid main({int a = 1}) {}",
                Some(6),
            ),
            (
                "var s = '${b ? '{' : \"${c['}']}\"}';\nvoid main() {}",
                Some(2),
            ),
            ("var s = '${b ? '{' : '-'}';\nvoid main() {}", Some(2)),
            (
                "void main(\n  List<String> a, [\n  int? b =\n  five,\n]) {}",
                Some(3),
            ),
            ("void main(\n) {}", Some(1)),
            (
                "main([\n  List<Object> a = const [\n    1,\n    f(2, 3),\n  ],\n]) {}",
                Some(2),
            ),
            ("main({\n  int a = 1,\n  int b = 2\n}) {}", Some(3)),
            (
                "class A {\n  main() {\n    a();\n  }\n}\nvoid domain() {\n}\nvoid main2() {}\n",
                None,
            ),
            ("export 'src/a.dart' show main;", None),
            ("external void main();\nvoid other() {\n  a();\n}", None),
            ("main(", None),
            ("'", None),
            ("'${", None),
            ("'${'", None),
            ("main() /*", None),
        ] {
            assert_eq!(main_of_dart(text), line, "{text}");
        }
    }

    #[test]
    fn a_command_is_split_as_it_was_typed() {
        assert_eq!(
            split(r#"a  'b c' "d \"e\" $X" '' f"#).unwrap(),
            ["a", "b c", "d \"e\" $X", "", "f"]
        );
        assert!(split("a 'b").is_err());
        if !cfg!(windows) {
            assert_eq!(split(r"a\ b \'").unwrap(), ["a b", "'"]);
        }
    }

    #[test]
    fn a_cargo_command_becomes_a_build() {
        let p = of("cargo run --release --bin game -- --level 2");
        let json = "--message-format=json-render-diagnostics";
        assert_eq!(
            p.build.unwrap(),
            format!("cargo build {json} --release --bin game")
        );
        assert_eq!(p.args, ["--level", "2"]);
        let p = of("cargo +nightly test -p core a_name -- --nocapture");
        assert_eq!(
            p.build.unwrap(),
            format!("cargo +nightly test --no-run {json} -p core")
        );
        assert_eq!(p.args, ["a_name", "--nocapture"]);
        assert!(plan(Path::new("/x"), &split("cargo fmt").unwrap()).is_err());
        // What stands in it is never more than a word.
        let p = of("cargo run --bin 'a; rm -rf x'");
        assert!(p.build.unwrap().ends_with(if cfg!(windows) {
            "\"a; rm -rf x\""
        } else {
            "'a; rm -rf x'"
        }));
    }

    #[test]
    fn other_commands() {
        let p = of("python3.12 app.py --port 1");
        assert_eq!((p.kind, p.program.as_str()), (Kind::Python, "app.py"));
        let p = of("python -m http.server 1");
        assert_eq!((p.how, p.program.as_str()), ("module", "http.server"));
        let p = of("go test ./x -run A");
        assert_eq!((p.kind, p.how), (Kind::Go, "test"));
        assert_eq!(p.args, ["-test.run", "A"]);
        let p = of("go run . a");
        assert_eq!((p.program.as_str(), p.args.len()), (".", 1));
        assert_eq!(of("dart run bin/a.dart x").kind, Kind::Dart);
        let p = of("target/debug/a 'b c'");
        assert_eq!((p.kind, p.args[0].as_str()), (Kind::Native, "b c"));
        for no in ["", "a.js", "x.sh", "python -c 1"] {
            assert!(plan(Path::new("/x"), &split(no).unwrap()).is_err(), "{no}");
        }
    }

    #[test]
    fn what_a_build_made_is_found_in_what_it_printed() {
        let one = |kind: &str, name: &str, test: bool| {
            json!({ "reason": "compiler-artifact", "manifest_path": "/p/x/Cargo.toml",
                "target": { "kind": [kind], "name": name }, "profile": { "test": test },
                "executable": format!("/t/{name}") })
            .to_string()
        };
        let a = format!("warning: x\n{}\n{{no\n", one("bin", "a", false));
        let b = built(&a).unwrap();
        assert_eq!((b.program, b.test), ("/t/a".into(), false));
        let b = built(&one("lib", "a", true)).unwrap();
        assert_eq!((b.package, b.test), ("/p/x".into(), true));
        let e = built(&format!("{a}{}", one("bin", "b", false))).unwrap_err();
        assert!(e.to_string().contains("--bin a, or --bin b"), "{e}");
        assert!(built("nothing").is_err());
    }

    proptest! {
        /// A command that anybody wrote, and a log that any build printed.
        #[test]
        fn t476_no_command_and_no_log_breaks_it(
            words in proptest::collection::vec(
                "(cargo|go|run|test|dart|python|-m|--|-p|--bin|\\+x|a\\.py|\\.|'[a\\\\ ]*'|\\PC{0,6})", 0..8),
            raw in "\\PC{0,80}",
            log in proptest::collection::vec("(\\{\"executable\":(\"/x\"|1|null)(,\"target\":(1|\\{\"kind\":\\[\\]\\}))?\\}|\\{\\PC{0,20})", 0..5),
        ) {
            let work = Path::new("/nowhere");
            for s in [words.join(" "), raw] {
                if let Ok(v) = split(&s) {
                    let _ = plan(work, &v);
                    // Quoted again, each is still one word.
                    let again: Vec<String> = v.iter().map(|w| quoted(w)).collect();
                    if !cfg!(windows) && v.iter().all(|w| !w.contains('\'')) {
                        prop_assert_eq!(split(&again.join(" ")).unwrap(), v);
                    }
                }
            }
            let _ = built(&log.join("\n"));
        }
    }
}
