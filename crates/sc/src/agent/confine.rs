//! What an agent's commands may reach (T170). They run as the person, so
//! without this they read the person's keys and sign-ins, and write where the
//! person's next login or build runs it.
//!
//! The harness holds them, not `sc`: it starts them itself, and it also has
//! to start SourceControl's tools, which need what the commands must not see.
//! Claude Code and Codex each have a sandbox for this, set up here for every
//! run. A version that does not know these settings would ignore them, so an
//! older one is refused, as is a harness or a system without a sandbox;
//! `--whole-computer` is the person's word that a run may go without.
//!
//! In reach: the copy, the system, tools installed in the person's home
//! folder (not their keys), and a cache of the run's own. With `--shell`
//! also the package registries and the hosts the person listed.

use super::{AgentError, Harness, Result, Run, environment};
use crate::access::{Github, Web};
use crate::started;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

/// Where people's files are, whatever this one's home folder is.
const PEOPLE: &[&str] = &[
    "/home",
    "/root",
    "/Users",
    "/Volumes",
    "/mnt",
    "/media",
    "/run/media",
    "/srv",
];

/// Compilers, package managers and what they downloaded, in the home folder.
/// Folders that also hold a sign-in or keys (`.cargo`, `.m2`, `.dotnet`,
/// uv's) are named in parts.
const TOOLS: &[&str] = &[
    ".asdf",
    ".bun/bin",
    ".bun/install",
    ".cache/go-build",
    ".cache/ms-playwright",
    ".cache/pip",
    ".cache/pnpm",
    ".cache/uv",
    ".cache/yarn",
    ".cargo/bin",
    ".cargo/env",
    ".cargo/git",
    ".cargo/registry",
    ".deno/bin",
    ".dotnet/dotnet",
    ".dotnet/host",
    ".dotnet/packs",
    ".dotnet/sdk",
    ".dotnet/shared",
    ".dotnet/tools",
    ".elan",
    ".gradle/caches",
    ".gradle/wrapper",
    ".jdks",
    ".local/bin",
    ".local/lib",
    ".local/share/fnm",
    ".local/share/mise/installs",
    ".local/share/mise/shims",
    ".local/share/pipx",
    ".local/share/pnpm",
    ".local/share/uv/python",
    ".local/share/uv/tools",
    ".m2/repository",
    ".npm/_cacache",
    ".nvm",
    ".pub-cache/bin",
    ".pub-cache/hosted",
    ".pyenv",
    ".rbenv",
    ".rustup",
    ".sdkman",
    ".volta",
    "AppData/Local/Programs",
    "Library/Android/sdk",
    "Library/Caches/Homebrew",
    "go/bin",
    "go/pkg/mod",
];

/// Where builds fetch packages from.
const REGISTRIES: &[&str] = &[
    "crates.io",
    "index.crates.io",
    "static.crates.io",
    "static.rust-lang.org",
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "nodejs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "proxy.golang.org",
    "sum.golang.org",
    "go.dev",
    "repo.maven.apache.org",
    "repo1.maven.org",
    "plugins.gradle.org",
    "plugins-artifacts.gradle.org",
    "services.gradle.org",
    "maven.google.com",
    "dl.google.com",
    "pub.dev",
    "rubygems.org",
    "index.rubygems.org",
    "api.nuget.org",
];
/// The same on GitHub, unless `github off`.
const ON_GITHUB: &[&str] = &[
    "github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Variables that move a package manager's downloads to the run's own cache.
/// What an agent puts in the person's would be built into the person's work.
const CACHES: &[(&str, &str)] = &[
    ("BUN_INSTALL_CACHE_DIR", "bun"),
    ("CARGO_HOME", "cargo"),
    ("CCACHE_DIR", "ccache"),
    ("DENO_DIR", "deno"),
    ("GOCACHE", "go-build"),
    ("GOMODCACHE", "go-mod"),
    ("GRADLE_USER_HOME", "gradle"),
    ("NUGET_PACKAGES", "nuget"),
    ("PIP_CACHE_DIR", "pip"),
    ("PUB_CACHE", "pub"),
    ("SCCACHE_DIR", "sccache"),
    ("UV_CACHE_DIR", "uv"),
    ("YARN_CACHE_FOLDER", "yarn"),
    ("npm_config_cache", "npm"),
];

/// The oldest version whose sandbox knows every setting used here.
const CLAUDE_SINCE: [u64; 3] = [2, 1, 341];
const CODEX_SINCE: [u64; 3] = [0, 138, 0];

/// What the commands of one run may reach.
#[derive(Debug, Default)]
pub(super) struct Reach {
    /// Neither read nor written, but for what is named below in them.
    pub deny: Vec<PathBuf>,
    pub read: Vec<PathBuf>,
    /// The copy itself, which is in one of the denied.
    pub work: PathBuf,
    pub write: Vec<PathBuf>,
    pub hosts: Vec<String>,
    pub no_hosts: Vec<String>,
    /// Set for the commands.
    pub env: Vec<(String, String)>,
    /// Variables that sign the harness in: not for its commands.
    pub keys: Vec<String>,
}

fn plain(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

impl Reach {
    /// `dir` is the run's folder; `see` what the person opens besides.
    pub fn new(h: &Harness, r: &Run, dir: &Path, see: &[PathBuf]) -> Result<Reach> {
        let mut to = Reach {
            work: r.workspace.clone(),
            ..Reach::default()
        };
        let home = std::env::home_dir().filter(|h| h.is_absolute());
        to.deny.push(crate::access::home()?);
        to.deny.push(r.repo.clone());
        for (k, v) in std::env::vars_os() {
            let k = k.to_string_lossy().to_ascii_uppercase();
            // The vault, its key, and where the harness keeps its sign-in.
            if k.starts_with("SC_") || k == "CLAUDE_CONFIG_DIR" || k == "CODEX_HOME" {
                let p = std::path::absolute(&v).ok();
                to.deny.extend(p.filter(|p| p.exists()));
            }
        }
        // Where a link leads is where the harness looks.
        let more: Vec<_> = to
            .deny
            .iter()
            .filter_map(|p| Some(crate::repo::for_git(&p.canonicalize().ok()?)))
            .collect();
        to.deny.extend(more);
        // Not even a tool in one of these.
        let closed = to.deny.clone();
        to.deny.extend(home.clone());
        to.deny
            .extend(home.as_ref().and_then(|h| h.canonicalize().ok()));
        to.deny.extend(PEOPLE.iter().map(PathBuf::from));
        to.deny.retain(|p| p.is_absolute() && p.exists());

        if let Some(home) = &home {
            to.read.extend(TOOLS.iter().map(|t| home.join(t)));
            let path = std::env::var_os("PATH").unwrap_or_default();
            for d in std::env::split_paths(&path).filter(|d| d.starts_with(home) && d != home) {
                // `~/flutter/bin` needs `~/flutter`, but `~/work/bin` not all
                // of `~/work`. A hidden folder may hold a sign-in, so of that
                // only what TOOLS names.
                let up = d.parent().filter(|up| {
                    let all = up.strip_prefix(home).unwrap_or(up);
                    d.ends_with("bin")
                        && all.iter().next().is_some()
                        && !all.iter().any(|n| n.to_string_lossy().starts_with('.'))
                        && ["lib", "libexec", "packages"]
                            .iter()
                            .any(|l| up.join(l).is_dir())
                });
                to.read.push(up.unwrap_or(&d).to_path_buf());
            }
            to.read
                .retain(|p| !closed.iter().any(|c| p.starts_with(c) || c.starts_with(p)));
        }
        to.read.push(std::env::current_exe()?);
        to.read.retain(|p| p.exists());
        to.read.extend(see.iter().map(|p| crate::repo::for_git(p)));

        if r.shell {
            let cache = dir.join("cache");
            std::fs::create_dir_all(&cache)?;
            for (k, name) in CACHES {
                let to_ = cache.join(name).display().to_string();
                to.env.push((k.to_string(), to_));
            }
            to.env.push((
                "MAVEN_ARGS".into(),
                format!("-Dmaven.repo.local={}", cache.join("maven").display()),
            ));
            to.write.push(cache);
            if r.access.web != Web::Off {
                to.hosts.extend(REGISTRIES.iter().map(|h| h.to_string()));
                if r.access.github != Github::Off {
                    to.hosts.extend(ON_GITHUB.iter().map(|h| h.to_string()));
                }
                to.hosts.extend(r.access.hosts.iter().cloned());
                to.no_hosts = r.access.denied();
            }
        }
        to.keys = std::env::vars()
            .map(|(k, _)| k)
            .filter(|k| {
                let up = k.to_ascii_uppercase();
                h.env_prefixes().iter().any(|p| up.starts_with(p))
                    && ["KEY", "TOKEN", "SECRET", "AUTH", "HEADER", "CREDENTIAL"]
                        .iter()
                        .any(|s| up.contains(s))
            })
            .collect();
        for v in [&mut to.deny, &mut to.read] {
            v.sort();
            v.dedup();
        }
        let all = to.deny.iter().chain(&to.read).chain(&to.write);
        if let Some(p) = all.clone().find(|p| p.to_str().is_none_or(|s| !plain(s))) {
            return Err(AgentError::Usage(format!(
                "the path {p:?} cannot be told to the harness, so its commands could not be kept out of it"
            )));
        }
        Ok(to)
    }

    /// Claude Code's settings: <https://code.claude.com/docs/en/settings-reference>.
    pub fn claude(&self) -> Value {
        let read: Vec<_> = self.read.iter().chain([&self.work]).collect();
        json!({
            "permissions": {
                // For its own file tools as well.
                "blockReadsOutsideWorkingDirectories": true,
                "blockWritesOutsideWorkingDirectories": true,
            },
            "sandbox": {
                "enabled": true,
                "failIfUnavailable": true,
                "allowUnsandboxedCommands": false,
                "autoAllowBashIfSandboxed": true,
                "allowNestedUserNamespaces": false,
                "filesystem": {
                    "disabled": false,
                    "denyRead": self.deny,
                    "allowRead": read,
                    "allowWrite": self.write,
                },
                "credentials": {
                    "envVars": self.keys.iter()
                        .map(|k| json!({"name": k, "mode": "deny"})).collect::<Vec<_>>(),
                },
                "network": {
                    "strictAllowlist": true,
                    "allowAllUnixSockets": false,
                    "allowedDomains": self.hosts,
                    "deniedDomains": self.no_hosts,
                },
            },
        })
    }

    /// Codex's settings: <https://developers.openai.com/codex/permissions>.
    /// `--sandbox` must not be given beside them: they would then not count.
    pub fn codex(&self) -> Vec<(String, String)> {
        let q = |s: &str| super::toml(s);
        let table = |v: Vec<(String, String)>| {
            let v: Vec<_> = v.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("{{{}}}", v.join(","))
        };
        let say = |p: &PathBuf, how: &str| (q(&p.display().to_string()), q(how));
        let mut files = vec![(q(":root"), q("read"))];
        files.extend(self.deny.iter().map(|p| say(p, "deny")));
        files.extend(
            self.read
                .iter()
                .filter(|p| !self.deny.contains(p))
                .map(|p| say(p, "read")),
        );
        files.extend(self.write.iter().map(|p| say(p, "write")));
        files.push((q(":workspace_roots"), table(vec![(q("."), q("write"))])));
        let mut net = vec![("enabled".into(), (!self.hosts.is_empty()).to_string())];
        if !self.hosts.is_empty() {
            let yes = self.hosts.iter().map(|h| (q(h), q("allow")));
            let no = self.no_hosts.iter().map(|h| (q(h), q("deny")));
            net.push(("domains".into(), table(yes.chain(no).collect())));
        }
        let keys: Vec<_> = self.keys.iter().map(|k| q(k)).collect();
        vec![
            ("features.network_proxy".into(), "true".into()),
            ("default_permissions".into(), q("sourcecontrol")),
            (
                "permissions.sourcecontrol".into(),
                table(vec![
                    ("extends".into(), q(":workspace")),
                    ("filesystem".into(), table(files)),
                    ("network".into(), table(net)),
                ]),
            ),
            (
                "shell_environment_policy".into(),
                format!(
                    "{{inherit={},exclude=[{}],{}}}",
                    q("all"),
                    keys.join(","),
                    codex_says_who().map(|(k, v)| format!("{k}={v}")).join(",")
                ),
            ),
        ]
    }
}

/// What has Codex tell its commands that an agent runs them, whatever the
/// person's settings leave of the environment: `set` comes after what those
/// exclude, and the last list, of names to keep, keeps all.
pub(super) fn codex_says_who() -> [(&'static str, String); 2] {
    let name = super::toml(Harness::Codex.name());
    let who = [started::STARTED_FOR, "SC_AGENT"].map(|k| format!("{k}={name}"));
    [
        ("set", format!("{{{}}}", who.join(","))),
        ("include_only", format!("[{}]", super::toml("*"))),
    ]
}

/// Why this harness cannot hold its commands here, if it cannot.
pub(super) fn cannot(h: &Harness, program: &Path) -> Option<String> {
    let old = |least: [u64; 3]| {
        let has = version(h, program);
        let dots = |v: [u64; 3]| v.map(|n| n.to_string()).join(".");
        (has.is_none_or(|v| v < least)).then(|| {
            format!(
                "it takes {} {} or newer, and this is {}",
                h.name(),
                dots(least),
                has.map_or("one that does not say which it is".into(), dots)
            )
        })
    };
    let home = |var: &str, name: &str| {
        std::env::var_os(var)
            .map(PathBuf::from)
            .or_else(|| Some(std::env::home_dir()?.join(name)))
    };
    match h {
        Harness::Claude if cfg!(windows) => {
            Some("Claude Code has no sandbox on Windows itself, only in WSL".into())
        }
        Harness::Claude => old(CLAUDE_SINCE).or_else(|| {
            let f = home("CLAUDE_CONFIG_DIR", ".claude")?.join("settings.json");
            let v: Value = serde_json::from_slice(&std::fs::read(f).ok()?).ok()?;
            let out = v.pointer("/sandbox/excludedCommands")?.as_array()?;
            (!out.is_empty()).then(|| {
                "your Claude Code settings name commands that run outside its sandbox (`sandbox.excludedCommands`)".into()
            })
        }),
        Harness::Codex => old(CODEX_SINCE).or_else(|| {
            let own = home("CODEX_HOME", ".codex").map(|d| d.join("config.toml"));
            let own: Vec<_> = own.into_iter()
                .chain([PathBuf::from("/etc/codex/config.toml")])
                .filter_map(|f| std::fs::read_to_string(f).ok())
                .collect();
            let has = |what: &[&str]| {
                own.iter().flat_map(|s| s.lines()).any(|l| {
                    let l = l.split('#').next().unwrap_or("");
                    what.iter().any(|w| l.contains(w))
                })
            };
            if has(&["sandbox_mode"]) {
                Some("`sandbox_mode` in your Codex settings switches off the rules it takes; remove that line".into())
            } else if has(&["\"include\"", "'include'"]) {
                // The newer form of `include_only`, which that one cannot undo.
                Some("your Codex settings list the variables that its commands may see (`include` in `shell_environment_policy.filters`), so `sc` in one could not tell that an agent runs it; name the ones to leave out instead".into())
            } else {
                None
            }
        }),
        Harness::Gemini => Some("SourceControl knows no sandbox of Gemini CLI that does".into()),
        Harness::Custom(..) => None,
    }
}

/// What `--version` says. The program is the person's, and has no task yet.
fn version(h: &Harness, program: &Path) -> Option<[u64; 3]> {
    let mut c = started::program(program);
    c.arg("--version").env_clear().envs(environment(h, &[]));
    started::tell(&mut c, Some(h.name()));
    let mut p = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let out = p.stdout.take()?;
    let (tell, said) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut std::io::Read::take(out, 4096), &mut s);
        let _ = tell.send(s);
    });
    let until = Instant::now() + Duration::from_secs(30);
    let s = said
        .recv_timeout(until - Instant::now())
        .unwrap_or_default();
    while p.try_wait().ok()?.is_none() {
        if Instant::now() > until || s.is_empty() {
            let _ = p.kill();
            let _ = p.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    first_version(&s)
}

fn first_version(s: &str) -> Option<[u64; 3]> {
    s.split(|c: char| !c.is_ascii_digit() && c != '.')
        .find_map(|w| {
            let mut n = w.split('.').map(|n| n.parse().ok());
            Some([n.next()??, n.next()??, n.next()??])
        })
}
