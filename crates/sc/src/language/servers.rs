//! Which language servers there are, and how each is started so that the
//! files of the opened project choose as little as possible of what runs
//! (T441 to T443). `sc` starts only what is named here or by the person in
//! `~/.sc/language.json`, from the person's own PATH.
//!
//! The ways a project can steer a server that are known are closed below,
//! each where it says so. There will be others: that is why nothing starts
//! before a person says yes, and why that question says what it says.

use super::{LanguageError, Result, usage};
use crate::access;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

/// The person's own servers.
const OWN: &str = "language.json";

/// A language server.
#[derive(Debug, Clone, Deserialize)]
pub struct Server {
    /// Its name.
    pub name: String,
    /// What it is for, in words.
    #[serde(default)]
    pub about: String,
    /// Programs that are it, the first found counts.
    pub programs: Vec<String>,
    /// Their arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// Ends of file names, each with the protocol's word for the language.
    pub files: BTreeMap<String, String>,
    /// Where its makers say how to get it.
    #[serde(default)]
    pub get: String,
}

fn server(
    name: &str,
    about: &str,
    programs: &[&str],
    args: &[&str],
    files: &[(&str, &str)],
    get: &str,
) -> Server {
    let all = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
    Server {
        name: name.into(),
        about: about.into(),
        programs: all(programs),
        args: all(args),
        files: files
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        get: get.into(),
    }
}

/// Those `sc` knows, and the person's own, which come first.
pub fn all() -> Result<Vec<Server>> {
    let mut v = own()?;
    for s in known() {
        if !v.iter().any(|o| o.name == s.name) {
            v.push(s);
        }
    }
    Ok(v)
}

/// Those `sc` knows.
pub fn known() -> Vec<Server> {
    vec![
        server(
            "rust-analyzer",
            "Rust",
            &["rust-analyzer"],
            &[],
            &[("rs", "rust")],
            "https://rust-analyzer.github.io/book/installation.html",
        ),
        server(
            "clangd",
            "C and C++",
            &["clangd"],
            &["--log=error", "--header-insertion=never"],
            &[
                ("c", "c"),
                ("h", "cpp"),
                ("cc", "cpp"),
                ("cpp", "cpp"),
                ("cxx", "cpp"),
                ("hh", "cpp"),
                ("hpp", "cpp"),
                ("hxx", "cpp"),
            ],
            "https://clangd.llvm.org/installation",
        ),
        server(
            "gopls",
            "Go",
            &["gopls"],
            &[],
            &[("go", "go")],
            "https://go.dev/gopls/",
        ),
        server(
            "pyright",
            "Python",
            &["basedpyright-langserver", "pyright-langserver"],
            &["--stdio"],
            &[("py", "python"), ("pyi", "python")],
            "https://microsoft.github.io/pyright/#/installation",
        ),
        server(
            "typescript",
            "TypeScript and JavaScript",
            &["tsc", "typescript-language-server"],
            &["--stdio"],
            &[
                ("ts", "typescript"),
                ("mts", "typescript"),
                ("cts", "typescript"),
                ("tsx", "typescriptreact"),
                ("js", "javascript"),
                ("mjs", "javascript"),
                ("cjs", "javascript"),
                ("jsx", "javascriptreact"),
            ],
            "https://www.typescriptlang.org/download",
        ),
        server(
            "dart",
            "Dart",
            &["dart"],
            &[
                "--suppress-analytics",
                "language-server",
                "--protocol=lsp",
                "--client-id=sourcecontrol",
            ],
            &[("dart", "dart")],
            "https://dart.dev/get-dart",
        ),
    ]
}

fn own() -> Result<Vec<Server>> {
    let p = access::home()?.join(OWN);
    let raw = match std::fs::read(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        r => r?,
    };
    let v: Vec<Server> = serde_json::from_slice(&raw)
        .map_err(|e| LanguageError::Usage(format!("{} does not read: {e}", p.display())))?;
    for s in &v {
        let good = crate::env::task_name(&s.name)
            && !s.programs.is_empty()
            && s.files.keys().all(|e| !e.is_empty() && !e.starts_with('.'));
        if !good {
            return usage(format!(
                "{}: a server needs a name of small letters, digits and -, programs, and files such as {{\"zig\": \"zig\"}}",
                p.display()
            ));
        }
    }
    Ok(v)
}

/// The end of the name of the file at `path`, in small letters.
fn end_of(path: &str) -> String {
    Path::new(path)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

/// The server for the file at `path`, and the protocol's word for it.
pub fn for_file(path: &str) -> Result<Option<(Server, String)>> {
    let end = end_of(path);
    Ok(all()?
        .into_iter()
        .find_map(|s| s.files.get(&end).cloned().map(|l| (s, l))))
}

/// The folders of the person's PATH that have nothing to do with the
/// project: whole paths, and neither in it nor leading into it.
pub fn path_apart(root: &Path, path: Option<&OsStr>) -> Vec<PathBuf> {
    let real = root.canonicalize().unwrap_or_else(|_| root.into());
    std::env::split_paths(path.unwrap_or_default())
        .filter(|d| d.is_absolute() && apart(&real, root, d))
        .collect()
}

/// The folders of this program's PATH apart from the project `root` and from
/// `work`, an agent's copy of it.
pub(crate) fn dirs_apart(root: &Path, work: &Path) -> Vec<PathBuf> {
    let path = std::env::var_os("PATH");
    let real = root.canonicalize().unwrap_or_else(|_| root.into());
    let mut v = path_apart(work, path.as_deref());
    v.retain(|d| apart(&real, root, d));
    v
}

/// Whether `p` is not in the project, whose real place is `real`, by its
/// name or by where it leads.
fn apart(real: &Path, root: &Path, p: &Path) -> bool {
    let to = p.canonicalize().unwrap_or_else(|_| p.into());
    !to.starts_with(real) && !p.starts_with(root) && !p.starts_with(real)
}

/// The program `name` in `dirs`, unless it leads into the project.
pub fn find(root: &Path, dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    let real = root.canonicalize().unwrap_or_else(|_| root.into());
    if Path::new(name).is_absolute() {
        let p = crate::agent::find_program(name, None)?;
        return apart(&real, root, &p).then_some(p);
    }
    dirs.iter().find_map(|d| {
        let one = std::env::join_paths([d]).ok()?;
        crate::agent::find_program(name, Some(one)).filter(|p| apart(&real, root, p) && runs(p))
    })
}

/// Where the program of `s` is. TypeScript is a language server itself from
/// its version 7 on; an older one needs another program.
pub fn program_of(s: &Server, root: &Path, dirs: &[PathBuf]) -> Option<PathBuf> {
    s.programs.iter().find_map(|n| {
        let p = find(root, dirs, n)?;
        (s.name != "typescript" || !is_tsc(&p) || native(&p, root, dirs).is_some()).then_some(p)
    })
}

fn is_tsc(p: &Path) -> bool {
    p.file_stem().is_some_and(|n| n == "tsc")
}

/// The folders of TypeScript itself that the person has near `found` or on
/// PATH. The one in the project's `node_modules` is a program of the
/// project's.
fn typescripts(found: &Path, root: &Path, dirs: &[PathBuf]) -> Vec<PathBuf> {
    let real = root.canonicalize().unwrap_or_else(|_| root.into());
    let mut near = vec![];
    let at = found.canonicalize().unwrap_or_else(|_| found.into());
    // On Windows what is on PATH is a script beside `node_modules`.
    for from in [&at, &found.to_path_buf()] {
        for d in from.ancestors().skip(1) {
            near.push(d.join("node_modules/typescript"));
            if d.ends_with("node_modules") {
                near.push(d.join("typescript"));
            }
        }
    }
    for tsc in ["tsserver", "tsc"]
        .iter()
        .filter_map(|n| find(root, dirs, n))
    {
        let t = tsc.canonicalize().unwrap_or(tsc);
        near.extend(t.ancestors().skip(1).map(Path::to_path_buf).take(2));
        near.extend(t.parent().map(|d| d.join("node_modules/typescript")));
    }
    near.retain(|d| d.join("lib").is_dir() && apart(&real, root, d));
    near
}

/// The program that TypeScript 7 and later is, behind its script `tsc`.
fn native(tsc: &Path, root: &Path, dirs: &[PathBuf]) -> Option<PathBuf> {
    let system = match std::env::consts::OS {
        "windows" => "win32",
        "macos" => "darwin",
        o => o,
    };
    let computer = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        a => a,
    };
    let own = Path::new("@typescript")
        .join(format!("typescript-{system}-{computer}/lib"))
        .join(if cfg!(windows) { "tsc.exe" } else { "tsc" });
    typescripts(tsc, root, dirs)
        .iter()
        .flat_map(|d| {
            [
                d.join("node_modules").join(&own),
                d.with_file_name("").join(&own),
            ]
        })
        .find(|p| p.is_file())
}

/// Windows puts empty files on PATH that open its shop when started.
fn runs(p: &Path) -> bool {
    !cfg!(windows) || p.metadata().is_ok_and(|m| m.len() > 0)
}

/// How a server is started.
pub struct Start {
    /// The program itself, where it is another one than what was found.
    pub program: PathBuf,
    /// Its arguments.
    pub args: Vec<String>,
    /// Variables to set; `None` takes one away.
    pub env: Vec<(String, Option<OsString>)>,
    /// What it is told at the start.
    pub options: Value,
    /// What it hears when it asks for settings.
    pub settings: Value,
    /// What the person should know, in whole sentences.
    pub said: Vec<String>,
}

/// Variables that make a program load or run what they name, or that take
/// away what is set here.
const GONE: &[&str] = &[
    "CLANGD_FLAGS",
    "GOPACKAGESDRIVER",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "TSSERVER_LOG_FILE",
    "VIRTUAL_ENV",
];

/// What the project in `root` says that a server would run, for the question
/// whether it may start.
pub fn tells(s: &Server, root: &Path) -> Vec<String> {
    let mut v = vec![];
    let has = |f: &str| root.join(f).symlink_metadata().is_ok();
    match s.name.as_str() {
        "rust-analyzer" => {
            for f in ["rust-analyzer.toml", ".rust-analyzer.toml"] {
                if has(f) {
                    v.push(format!(
                        "This project has a {f}, which can name commands that rust-analyzer runs."
                    ));
                }
            }
        }
        "dart" => {
            let f = "analysis_options.yaml";
            let names = |t: &str| t.lines().any(|l| l.trim_start().starts_with("plugins:"));
            match small(root, f) {
                Some(t) if names(&t) => v.push(format!(
                    "This project's {f} names plugins, which Dart builds and runs."
                )),
                None if has(f) => v.push(format!(
                    "This project's {f} is a link or very large. It can name plugins, which Dart builds and runs."
                )),
                _ => {}
            }
        }
        _ => {}
    }
    v
}

/// How to start `s`, found at `found`, for the project in `root`. `dirs` is
/// PATH without the project's folders ([`path_apart`]), `keep` a folder that
/// it may write in.
pub fn start(
    s: &Server,
    found: &Path,
    root: &Path,
    dirs: &[PathBuf],
    keep: Option<&Path>,
) -> Result<Start> {
    let mut to = Start {
        program: found.into(),
        args: s.args.clone(),
        env: GONE.iter().map(|k| (k.to_string(), None)).collect(),
        options: Value::Null,
        settings: json!({}),
        said: vec![],
    };
    if let Ok(p) = std::env::join_paths(dirs) {
        to.set("PATH", p);
    }
    // Windows looks for programs in the current folder first unless told.
    to.set("NoDefaultCurrentDirectoryInExePath", "1");
    // Git, which some ask for a version, runs what a repository's own
    // settings name.
    for (i, (k, v)) in [
        ("core.fsmonitor", "false"),
        (
            "core.hooksPath",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        ),
        ("core.pager", "cat"),
        ("protocol.allow", "never"),
    ]
    .iter()
    .enumerate()
    {
        to.set(&format!("GIT_CONFIG_KEY_{i}"), k);
        to.set(&format!("GIT_CONFIG_VALUE_{i}"), v);
    }
    to.set("GIT_CONFIG_COUNT", "4");
    to.set("GIT_TERMINAL_PROMPT", "0");
    match s.name.as_str() {
        "rust-analyzer" => to.rust(found, root),
        "gopls" => {
            // Not the toolchain that `go.mod` names, which Go would fetch or
            // find on PATH; no C compiler with the project's flags; nothing
            // from the network; no version from Git.
            to.set("GOTOOLCHAIN", "local");
            to.set("CGO_ENABLED", "0");
            to.set("GOPROXY", "off");
            to.set("GOFLAGS", "-mod=readonly -buildvcs=false");
            to.set("GOPACKAGESDRIVER", "off");
            // The person's own is not written to from a sandbox, and gopls
            // does not work without one.
            if let Some(d) = keep {
                to.set("GOCACHE", d.join("go-build"));
            }
        }
        "clangd" => {
            // It would run the compiler that `compile_commands.json` names
            // with `--query-driver`, which is never given here.
            to.args.retain(|a| !a.starts_with("--query-driver"));
        }
        "pyright" => to.python(root, dirs),
        "typescript" => to.typescript(found, root, dirs)?,
        "dart" => {
            // Flutter's `dart` is a script that writes beside itself.
            let own = found
                .canonicalize()
                .ok()
                .and_then(|p| Some(p.parent()?.join("cache/dart-sdk/bin")));
            let name = if cfg!(windows) { "dart.exe" } else { "dart" };
            if let Some(p) = own.map(|d| d.join(name)).filter(|p| p.is_file()) {
                to.program = p;
            }
            to.set("PUB_OFFLINE", "true");
        }
        _ => {}
    }
    Ok(to)
}

impl Start {
    fn set(&mut self, k: &str, v: impl Into<OsString>) {
        self.env.retain(|(n, _)| n != k);
        self.env.push((k.into(), Some(v.into())));
    }

    /// `rust-toolchain.toml` can name a folder whose `cargo` and `rustc` then
    /// run, and `.cargo/config.toml` a compiler and a program around it. A
    /// variable wins over each.
    fn rust(&mut self, found: &Path, root: &Path) {
        self.set("RUSTUP_AUTO_INSTALL", "0");
        self.set("CARGO_NET_OFFLINE", "true");
        self.set("RUSTC", "rustc");
        self.set("RUSTDOC", "rustdoc");
        self.set("RUSTC_WRAPPER", "");
        self.set("RUSTC_WORKSPACE_WRAPPER", "");
        // Its builds do not wait for the person's own, or make them again.
        self.options = json!({
            "cargo": { "targetDir": true },
            "check": { "command": "check" },
        });
        let real = found.canonicalize().unwrap_or_else(|_| found.into());
        if !real
            .file_stem()
            .is_some_and(|n| n.to_string_lossy().starts_with("rustup"))
            && !toolchains().is_some_and(|d| d.is_dir())
        {
            return;
        }
        let Some(dir) = toolchains() else { return };
        let there = installed(&dir);
        let (use_, said) = toolchain(root, &dir, &there);
        self.said.extend(said);
        let Some(use_) = use_ else { return };
        // rustup's stand-in for a program that this toolchain may lack.
        let name = if cfg!(windows) {
            "rust-analyzer.exe"
        } else {
            "rust-analyzer"
        };
        let is_rustup = real
            .file_stem()
            .is_some_and(|n| n.to_string_lossy().starts_with("rustup"))
            || same_file(found, &found.with_file_name(rustup_name()));
        if is_rustup {
            let mut order = vec![use_.clone()];
            // The newest else.
            order.extend(there.iter().rev().filter(|t| **t != use_).cloned());
            if let Some(p) = order
                .iter()
                .map(|t| dir.join(t).join("bin").join(name))
                .find(|p| p.is_file())
            {
                self.program = p;
            }
        }
        self.set("RUSTUP_TOOLCHAIN", use_);
    }

    /// The interpreter of a virtual environment in the project is a program
    /// of the project's: its packages are only read. And an interpreter
    /// started in the project takes a `json.py` there for its own.
    fn python(&mut self, root: &Path, dirs: &[PathBuf]) {
        self.set("PYTHONSAFEPATH", "1");
        self.set("npm_config_offline", "true");
        let python = ["python3", "python"]
            .iter()
            .find_map(|n| find(root, dirs, n));
        let mut packages = vec![];
        for v in [".venv", "venv"] {
            let d = root.join(v);
            packages.push(d.join("Lib/site-packages"));
            for e in std::fs::read_dir(d.join("lib"))
                .into_iter()
                .flatten()
                .flatten()
            {
                packages.push(e.path().join("site-packages"));
            }
        }
        packages.retain(|p| p.is_dir());
        packages.sort();
        // Without one it looks for a `python` itself; with one that is none
        // it goes by its own knowledge of the standard library.
        let python = python.unwrap_or_else(|| "no-python-here".into());
        self.settings = json!({
            "python": {
                "pythonPath": python.display().to_string(),
                "analysis": {
                    "extraPaths": packages.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                    "diagnosticMode": "openFilesOnly",
                    "autoSearchPaths": true,
                },
            },
        });
        self.settings["basedpyright"] = self.settings["python"].clone();
    }

    /// The compiler in the project's `node_modules` would be loaded and run:
    /// the one beside the server is, or the person's own.
    fn typescript(&mut self, found: &Path, root: &Path, dirs: &[PathBuf]) -> Result<()> {
        self.set("npm_config_offline", "true");
        if is_tsc(found) {
            let Some(p) = native(found, root, dirs) else {
                return usage("this TypeScript is older than 7, which is no language server");
            };
            self.program = p;
            self.args.insert(0, "--lsp".into());
            // It needs no other program. It would start `npm` to fetch types.
            self.set("PATH", "");
            self.settings = json!({
                "typescript": { "disableAutomaticTypeAcquisition": true },
                "js/ts": { "tsserver": { "automaticTypeAcquisition": { "enabled": false } } },
            });
            return Ok(());
        }
        let Some(ts) = typescripts(found, root, dirs)
            .into_iter()
            .map(|d| d.join("lib/tsserver.js"))
            .find(|p| p.is_file())
        else {
            return usage(
                "TypeScript itself is not installed beside typescript-language-server. The one in a project's node_modules is not used, because it is a program that the project brings: install it for yourself (npm install -g typescript)",
            );
        };
        self.options = json!({
            "tsserver": { "path": ts.display().to_string(), "logVerbosity": "off" },
            "disableAutomaticTypingAcquisition": true,
            "plugins": [],
        });
        Ok(())
    }
}

fn rustup_name() -> &'static str {
    if cfg!(windows) {
        "rustup.exe"
    } else {
        "rustup"
    }
}

/// On Windows rustup's stand-ins are copies or hard links of itself.
fn same_file(a: &Path, b: &Path) -> bool {
    let size = |p: &Path| p.metadata().ok().map(|m| m.len());
    size(a).is_some() && size(a) == size(b)
}

fn installed(toolchains: &Path) -> Vec<String> {
    let mut there: Vec<String> = std::fs::read_dir(toolchains)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    there.sort();
    there
}

/// Which of the toolchains `there` in `dir` works on the project in `root`,
/// and what to say when it is not the one that it asks for.
fn toolchain(root: &Path, dir: &Path, there: &[String]) -> (Option<String>, Option<String>) {
    let default = std::fs::read_to_string(dir.with_file_name("settings.toml"))
        .ok()
        .and_then(|t| value_of(&t, "default_toolchain"))
        .filter(|d| there.contains(d));
    let asked = asked_toolchain(root);
    let wants = asked
        .as_deref()
        .and_then(plain_channel)
        .and_then(|c| there.iter().find(|t| is_of(t, c)).cloned());
    let said = asked.filter(|_| wants.is_none()).map(|a| {
        format!(
            "This project asks for the Rust toolchain {:?}, which is not one of the released ones installed here, so another is used.",
            access::clean_line(&a)
        )
    });
    let any = || there.iter().find(|t| t.starts_with("stable-")).cloned();
    (wants.or(default).or_else(any), said)
}

/// Where that toolchain keeps what shows debuggers Rust's own types.
pub(crate) fn rust_views(root: &Path) -> Option<PathBuf> {
    let dir = toolchains()?;
    let (t, _) = toolchain(root, &dir, &installed(&dir));
    Some(dir.join(t?).join("lib/rustlib/etc")).filter(|d| d.is_dir())
}

/// Where rustup keeps toolchains.
fn toolchains() -> Option<PathBuf> {
    let home = std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| Some(std::env::home_dir()?.join(".rustup")))?;
    Some(home.join("toolchains"))
}

/// `key = "value"` in a small settings file.
pub(crate) fn value_of(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        let v = v.split('#').next()?.trim();
        (k.trim() == key).then(|| v.trim_matches(['"', '\'']).to_string())
    })
}

/// The settings file `f` in the project, which can be anything: a link to a
/// device, a pipe, or a very large one is none.
fn small(root: &Path, f: &str) -> Option<String> {
    let p = root.join(f);
    let m = p.symlink_metadata().ok()?;
    if !m.is_file() || m.len() > 1 << 20 {
        return None;
    }
    std::fs::read_to_string(p).ok()
}

/// The toolchain that the project asks for, whatever it is.
fn asked_toolchain(root: &Path) -> Option<String> {
    for f in ["rust-toolchain", "rust-toolchain.toml"] {
        let Some(t) = small(root, f) else {
            continue;
        };
        if let Some(p) = value_of(&t, "path") {
            return Some(p);
        }
        if let Some(c) = value_of(&t, "channel") {
            return Some(c);
        }
        let t = t.trim();
        if !t.is_empty() && !t.contains('\n') {
            return Some(t.into());
        }
    }
    None
}

/// `c` when it is a release of Rust's, and not a toolchain that somebody
/// made and named.
fn plain_channel(c: &str) -> Option<&str> {
    let number = |s: &str| {
        let p: Vec<_> = s.split('.').collect();
        (2..=3).contains(&p.len())
            && p.iter()
                .all(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit()))
    };
    let dated = |s: &str| {
        s.is_empty()
            || s.strip_prefix('-').is_some_and(|d| {
                d.len() == 10
                    && d.bytes().enumerate().all(|(i, b)| {
                        if i == 4 || i == 7 {
                            b == b'-'
                        } else {
                            b.is_ascii_digit()
                        }
                    })
            })
    };
    let named = ["stable", "beta", "nightly"]
        .iter()
        .any(|n| c.strip_prefix(n).is_some_and(dated));
    (named || number(c)).then_some(c)
}

/// Whether the toolchain folder `t` is the channel `c` for some computer.
fn is_of(t: &str, c: &str) -> bool {
    t.strip_prefix(c)
        .and_then(|r| r.strip_prefix('-'))
        .is_some_and(|host| host.starts_with(|x: char| x.is_ascii_alphabetic()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(s: &'a Start, k: &str) -> Option<&'a OsStr> {
        let (_, v) = s.env.iter().find(|(n, _)| n == k).expect(k);
        v.as_deref()
    }

    fn named(n: &str) -> Server {
        all().unwrap().into_iter().find(|s| s.name == n).unwrap()
    }

    /// T442, T444: a settings file that never ends is not read.
    #[test]
    #[cfg(unix)]
    fn t444_a_settings_file_is_a_small_file() {
        let d = tempfile::tempdir().unwrap();
        for f in ["rust-toolchain", "analysis_options.yaml"] {
            std::os::unix::fs::symlink("/dev/zero", d.path().join(f)).unwrap();
        }
        assert_eq!(asked_toolchain(d.path()), None);
        assert!(tells(&named("dart"), d.path())[0].contains("is a link"));
        assert!(tells(&named("clangd"), d.path()).is_empty());
    }

    #[test]
    fn t442_only_released_toolchains_are_taken_from_a_project() {
        for c in ["stable", "1.101.0", "1.90", "nightly-2026-12-01", "beta"] {
            assert_eq!(plain_channel(c), Some(c));
        }
        for c in [
            "../evil",
            "mine",
            "stable-evil",
            "1",
            "1.x",
            "/tmp/t",
            "nightly-1",
            "",
        ] {
            assert_eq!(plain_channel(c), None, "{c}");
        }
        assert!(is_of("nightly-x86_64-unknown-linux-gnu", "nightly"));
        assert!(!is_of(
            "nightly-2026-12-01-x86_64-unknown-linux-gnu",
            "nightly"
        ));
        assert!(!is_of("1.90.1-x86_64-unknown-linux-gnu", "1.90"));
        let d = tempfile::tempdir().unwrap();
        let ask = |f: &str, t: &str| {
            std::fs::write(d.path().join(f), t).unwrap();
            let a = asked_toolchain(d.path());
            std::fs::remove_file(d.path().join(f)).unwrap();
            a
        };
        let toml = "rust-toolchain.toml";
        assert_eq!(
            ask(toml, "[toolchain]\nchannel = \"1.90.0\" # why\n").as_deref(),
            Some("1.90.0")
        );
        assert_eq!(
            ask(
                toml,
                "[toolchain]\npath = \"./tools\"\nchannel = \"stable\"\n"
            )
            .as_deref(),
            Some("./tools")
        );
        assert_eq!(ask("rust-toolchain", "mine\n").as_deref(), Some("mine"));
        assert_eq!(asked_toolchain(d.path()), None);
    }

    #[test]
    fn t442_what_a_project_could_name_is_set_for_each_server() {
        let d = tempfile::tempdir().unwrap();
        let of = |n: &str| start(&named(n), Path::new("/usr/bin/x"), d.path(), &[], None).unwrap();
        let r = of("rust-analyzer");
        assert_eq!(env(&r, "RUSTC_WRAPPER"), Some("".as_ref()));
        assert_eq!(env(&r, "RUSTC_WORKSPACE_WRAPPER"), Some("".as_ref()));
        assert_eq!(env(&r, "RUSTC"), Some("rustc".as_ref()));
        assert_eq!(env(&r, "RUSTDOC"), Some("rustdoc".as_ref()));
        assert_eq!(env(&r, "CARGO_NET_OFFLINE"), Some("true".as_ref()));
        let g = of("gopls");
        for (k, v) in [
            ("GOTOOLCHAIN", "local"),
            ("CGO_ENABLED", "0"),
            ("GOPROXY", "off"),
            ("GOPACKAGESDRIVER", "off"),
            ("GOFLAGS", "-mod=readonly -buildvcs=false"),
        ] {
            assert_eq!(env(&g, k), Some(v.as_ref()), "{k}");
        }
        for s in [&r, &g, &of("clangd"), &of("pyright"), &of("dart")] {
            assert_eq!(env(s, "NODE_OPTIONS"), None);
            assert_eq!(env(s, "PYTHONPATH"), None);
            assert_eq!(env(s, "GIT_CONFIG_KEY_0"), Some("core.fsmonitor".as_ref()));
            assert_eq!(env(s, "GIT_CONFIG_VALUE_0"), Some("false".as_ref()));
            assert_eq!(env(s, "GIT_CONFIG_COUNT"), Some("4".as_ref()));
        }
        let mut c = named("clangd");
        c.args.push("--query-driver=/**".into());
        let c = start(&c, Path::new("/usr/bin/clangd"), d.path(), &[], None).unwrap();
        assert!(!c.args.iter().any(|a| a.contains("query-driver")));
    }

    #[cfg(unix)]
    fn program(p: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn t441_no_program_of_the_project_is_found() {
        let d = tempfile::tempdir().unwrap();
        let (root, out) = (d.path().join("p"), d.path().join("out"));
        program(&root.join("bin/clangd"));
        program(&root.join(".venv/bin/python3"));
        std::fs::create_dir_all(&out).unwrap();
        std::os::unix::fs::symlink(root.join("bin"), d.path().join("link")).unwrap();
        std::os::unix::fs::symlink(root.join("bin/clangd"), out.join("clangd")).unwrap();
        std::os::unix::fs::symlink(&root, d.path().join("again")).unwrap();
        let path = std::env::join_paths([
            root.join("bin"),
            "bin".into(),
            "".into(),
            d.path().join("link"),
            d.path().join("again/bin"),
            out.clone(),
        ])
        .unwrap();
        let dirs = path_apart(&root, Some(&path));
        assert_eq!(dirs, std::slice::from_ref(&out));
        assert_eq!(find(&root, &dirs, "clangd"), None);
        let own = d.path().join("own");
        program(&own.join("clangd"));
        assert_eq!(
            find(&root, &[out, own.clone()], "clangd"),
            Some(own.join("clangd"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn t443_neither_typescript_nor_python_comes_from_the_project() {
        let d = tempfile::tempdir().unwrap();
        let (root, own) = (d.path().join("p"), d.path().join("own"));
        let evil = root.join("node_modules/typescript/lib/tsserver.js");
        program(&evil);
        program(&root.join(".venv/bin/python3"));
        std::fs::create_dir_all(root.join(".venv/lib/python3.13/site-packages")).unwrap();
        let modules = own.join("lib/node_modules");
        let server = modules.join("typescript-language-server/lib/cli.mjs");
        program(&server);
        std::fs::create_dir_all(own.join("bin")).unwrap();
        let found = own.join("bin/typescript-language-server");
        std::os::unix::fs::symlink(&server, &found).unwrap();
        let dirs = [own.join("bin")];
        let ts = named("typescript");
        let e = start(&ts, &found, &root, &dirs, None)
            .err()
            .expect("no TypeScript");
        assert!(e.to_string().contains("npm install -g typescript"), "{e}");
        program(&modules.join("typescript/lib/tsserver.js"));
        let s = start(&ts, &found, &root, &dirs, None).unwrap();
        let path = s.options["tsserver"]["path"].as_str().unwrap();
        assert!(Path::new(path).ends_with("own/lib/node_modules/typescript/lib/tsserver.js"));
        assert_eq!(s.options["disableAutomaticTypingAcquisition"], true);

        let s = start(&named("pyright"), &found, &root, &dirs, None).unwrap();
        assert_eq!(s.settings["python"]["pythonPath"], "no-python-here");
        program(&own.join("bin/python3"));
        let s = start(&named("pyright"), &found, &root, &dirs, None).unwrap();
        let p = s.settings["python"]["pythonPath"].as_str().unwrap();
        assert_eq!(Path::new(p), own.join("bin/python3"));
        let more = s.settings["python"]["analysis"]["extraPaths"][0]
            .as_str()
            .unwrap();
        assert!(more.ends_with("site-packages"));
    }

    #[test]
    fn the_question_names_what_a_project_would_have_run() {
        let d = tempfile::tempdir().unwrap();
        assert!(tells(&named("rust-analyzer"), d.path()).is_empty());
        std::fs::write(d.path().join("rust-analyzer.toml"), "").unwrap();
        assert_eq!(tells(&named("rust-analyzer"), d.path()).len(), 1);
        let f = d.path().join("analysis_options.yaml");
        std::fs::write(&f, "analyzer:\n  errors:\n").unwrap();
        assert!(tells(&named("dart"), d.path()).is_empty());
        std::fs::write(&f, "analyzer:\n  plugins:\n    - x\n").unwrap();
        assert_eq!(tells(&named("dart"), d.path()).len(), 1);
    }
}
