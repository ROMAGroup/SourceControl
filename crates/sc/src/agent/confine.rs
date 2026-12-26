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

use super::{AgentError, Harness, Result};
use crate::access::{Access, Github, Web};
use crate::started;
use serde::{Deserialize, Serialize};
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

/// Where a computer keeps what its own services and accounts sign in with, and
/// what it was set up with. Most of it is closed to everyone but root, whom a
/// host may well run this as. A build has no use for any of it.
const KEPT: &[&str] = &[
    "/Library/Keychains",
    "/boot",
    "/etc/NetworkManager/system-connections",
    "/etc/cloud",
    "/etc/credstore",
    "/etc/credstore.encrypted",
    "/etc/crypttab",
    "/etc/cryptsetup-keys.d",
    "/etc/doas.conf",
    "/etc/docker",
    "/etc/gitlab-runner",
    "/etc/ipsec.d",
    "/etc/ipsec.secrets",
    "/etc/krb5.keytab",
    "/etc/kubernetes",
    "/etc/letsencrypt",
    "/etc/master.passwd",
    "/etc/mysql/debian.cnf",
    "/etc/netplan",
    "/etc/openvpn",
    "/etc/pki/tls/private",
    "/etc/postfix/sasl_passwd",
    "/etc/postfix/sasl_passwd.db",
    "/etc/ppp",
    "/etc/rancher",
    "/etc/redis",
    "/etc/samba",
    "/etc/security/opasswd",
    "/etc/ssh",
    "/etc/ssl/private",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/wireguard",
    "/etc/wpa_supplicant",
    "/sys/firmware/dmi",
    "/sys/firmware/qemu_fw_cfg",
    "/var/backups",
    "/var/cache/debconf",
    "/var/lib/NetworkManager",
    "/var/lib/acme",
    "/var/lib/amazon",
    "/var/lib/bluetooth",
    "/var/lib/caddy",
    "/var/lib/cloud",
    "/var/lib/containerd",
    "/var/lib/containers",
    "/var/lib/docker",
    "/var/lib/gitlab-runner",
    "/var/lib/google",
    "/var/lib/iwd",
    "/var/lib/jenkins",
    "/var/lib/kubelet",
    "/var/lib/mongodb",
    "/var/lib/mysql",
    "/var/lib/postgresql",
    "/var/lib/private",
    "/var/lib/rancher",
    "/var/lib/redis",
    "/var/lib/samba",
    "/var/lib/sss",
    "/var/lib/systemd",
    "/var/lib/tailscale",
    "/var/lib/waagent",
    "/var/log",
    "/var/mail",
    "/var/spool",
];

/// What the owner of this computer closes to every agent on it, whoever
/// starts one, one path a line; and what a person closes to theirs.
const OWNERS: &str = "/etc/sourcecontrol/closed";
const PERSONS: &str = "closed";

/// The secrets of this computer: the usual places, and every file with the
/// accounts' passwords in it (`/etc/shadow`, its copies, `gshadow`).
fn kept() -> Vec<PathBuf> {
    let more = std::fs::read_dir("/etc").into_iter().flatten().flatten();
    let more = more.filter(|e| {
        let n = e.file_name();
        let n = n.to_string_lossy();
        n.starts_with("shadow") || n.starts_with("gshadow")
    });
    let all = KEPT.iter().map(PathBuf::from);
    all.chain(more.map(|e| e.path())).collect()
}

/// Every place that the owner of this computer or the person named. A file
/// that cannot be read or understood stops the run: it would leave open what
/// someone meant to close.
pub(super) fn named() -> Result<Vec<PathBuf>> {
    let mut all = vec![];
    let person = crate::access::home()?.join(PERSONS);
    // Windows has no such place that only its owner can write.
    let owner = (!cfg!(windows)).then(|| PathBuf::from(OWNERS));
    for f in owner.into_iter().chain([person]) {
        let bad = |why: String| {
            AgentError::Usage(format!(
                "{} says what is closed to agents, and {why}. None is started until that is mended",
                f.display()
            ))
        };
        match std::fs::read_to_string(&f) {
            Ok(s) => all.extend(paths(&s).map_err(bad)?),
            // A link that leads nowhere is not "no file".
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && std::fs::symlink_metadata(&f)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) => {}
            Err(e) => return Err(bad(format!("cannot be read: {e}"))),
        }
    }
    Ok(all)
}

fn paths(s: &str) -> std::result::Result<Vec<PathBuf>, String> {
    let lines = s.lines().enumerate().map(|(i, l)| (i + 1, l.trim()));
    lines
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .map(|(i, l)| {
            let p = PathBuf::from(l);
            let up = p.components().any(|c| c.as_os_str() == "..");
            if !p.is_absolute() || up || p.parent().is_none() {
                return Err(format!(
                    "line {i} is not the whole path of a file or folder: {l:?}"
                ));
            }
            Ok(p)
        })
        .collect()
}

/// Home folders outside the usual places, from the list of accounts: of
/// other people, and of services that keep their data in one. Not `own`.
fn homes(accounts: &str, own: Option<&Path>) -> Vec<PathBuf> {
    const SYSTEM: &[&str] = &[
        "bin", "dev", "lib", "lib32", "lib64", "libx32", "nix", "proc", "sbin", "sys", "usr",
    ];
    let homes = accounts.lines().filter_map(|l| {
        let p = PathBuf::from(l.split(':').nth(5)?);
        let mut parts = p.components().skip(1);
        let top = parts.next()?.as_os_str().to_str()?.to_string();
        let deep = parts.next().is_some();
        let person = l.split(':').nth(2)?.parse::<u32>().ok()? >= 1000;
        let shared = ["boot", "etc", "opt", "run", "snap", "tmp", "var"].contains(&&*top);
        let ok = p.is_absolute()
            && !SYSTEM.contains(&&*top)
            // `/opt` is no home, whatever the list says.
            && (deep || !shared)
            && (person || top == "var")
            && own.is_none_or(|o| !o.starts_with(&p));
        ok.then_some(p)
    });
    homes.collect()
}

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

/// Variables that name the certificates a program trusts. A network that
/// looks into connections has its own, often in the home folder, and no
/// download works without.
const CERTIFICATES: &[&str] = &[
    "CARGO_HTTP_CAINFO",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "NODE_EXTRA_CA_CERTS",
    "PIP_CERT",
    "REQUESTS_CA_BUNDLE",
    "SSL_CERT_FILE",
];

/// The file that `var` names, if it holds certificates and no key.
fn certificates(var: &str) -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var_os(var)?);
    let small = std::fs::metadata(&p).ok()?;
    if !p.is_absolute() || !small.is_file() || small.len() > 8 << 20 {
        return None;
    }
    let s = std::fs::read_to_string(&p).ok()?;
    (s.contains("BEGIN CERTIFICATE") && !s.contains("PRIVATE KEY")).then_some(p)
}

/// The oldest version whose sandbox knows every setting used here.
const CLAUDE_SINCE: [u64; 3] = [2, 1, 341];
const CODEX_SINCE: [u64; 3] = [0, 138, 0];

/// What the commands of one run may reach.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct Reach {
    /// Neither read nor written, but for what is named below in them.
    pub deny: Vec<PathBuf>,
    /// The computer's own secrets, and what its owner or the person closed:
    /// as `deny`.
    #[serde(default)]
    pub kept: Vec<PathBuf>,
    pub read: Vec<PathBuf>,
    /// The copy itself, which is in one of the denied.
    pub work: PathBuf,
    pub write: Vec<PathBuf>,
    pub hosts: Vec<String>,
    pub no_hosts: Vec<String>,
    /// Addresses it does not, whatever leads there.
    #[serde(default)]
    pub no_ips: Vec<std::net::IpAddr>,
    /// Nor those that this computer has.
    #[serde(default)]
    pub no_own: bool,
    /// Set for the commands.
    pub env: Vec<(String, String)>,
    /// Variables that sign the harness in: not for its commands.
    pub keys: Vec<String>,
}

fn plain(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

/// Whose commands they are.
pub(crate) struct Of<'a> {
    /// The folder they work in.
    pub work: &'a Path,
    /// Closed whatever else is open around it: the person's project, where
    /// that is another folder.
    pub closed: &'a [PathBuf],
    /// Every permission: package registries and listed hosts, and a cache.
    pub full: bool,
    pub access: &'a Access,
}

impl Reach {
    /// `dir` is the run's folder; `see` what the person opens besides, and
    /// `write` what may be changed too. `h`: the harness that starts the
    /// commands, if one does.
    pub fn new(
        h: Option<&Harness>,
        r: Of,
        dir: &Path,
        see: &[PathBuf],
        write: &[PathBuf],
    ) -> Result<Reach> {
        let mut to = Reach {
            work: r.work.to_path_buf(),
            ..Reach::default()
        };
        let home = std::env::home_dir().filter(|h| h.is_absolute());
        to.deny.push(crate::access::home()?);
        to.deny.extend(r.closed.iter().cloned());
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
        let real = |v: &[PathBuf]| -> Vec<PathBuf> {
            let real = v.iter().filter_map(|p| p.canonicalize().ok());
            let real = real.map(|p| crate::repo::for_git(&p));
            v.iter().cloned().chain(real).collect()
        };
        let named = real(&named()?);
        to.kept = [real(&kept()), named.clone()].concat();
        to.kept.retain(|p| p.is_absolute() && p.exists());
        // Not even a tool in one of these.
        let closed = [&to.deny[..], &named].concat();
        to.deny.extend(home.clone());
        to.deny
            .extend(home.as_ref().and_then(|h| h.canonicalize().ok()));
        to.deny.extend(PEOPLE.iter().map(PathBuf::from));
        let accounts = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        to.deny.extend(real(&homes(&accounts, home.as_deref())));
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
        to.read
            .extend(CERTIFICATES.iter().filter_map(|k| certificates(k)));
        to.read.retain(|p| p.exists());
        to.read.extend(see.iter().map(|p| crate::repo::for_git(p)));
        // A person opens much by name, but not what was closed by name.
        let asked = see.iter().chain(write).map(|p| crate::repo::for_git(p));
        for p in asked {
            if let Some(n) = named.iter().find(|n| p.starts_with(n)) {
                return Err(AgentError::Usage(format!(
                    "{} is closed to agents here: {} is on the list in {OWNERS} or your own (`sc reach` shows them)",
                    p.display(),
                    n.display()
                )));
            }
        }

        for w in write {
            let w = crate::repo::for_git(w);
            let bad = |c: &Path| c.starts_with(&w) || w.starts_with(c);
            if home.as_ref().is_some_and(|h| h.starts_with(&w))
                || closed.iter().chain(&to.kept).any(|c| bad(c))
            {
                return Err(AgentError::Usage(format!(
                    "{} holds, or is part of, what no agent's command may change: name a smaller folder",
                    w.display()
                )));
            }
            to.write.push(w);
        }
        if r.full {
            to.cache_in(dir)?;
            to.open_hosts(r.access);
        }
        to.keys = std::env::vars()
            .map(|(k, _)| k)
            .filter(|k| {
                let up = k.to_ascii_uppercase();
                h.is_some_and(|h| h.env_prefixes().iter().any(|p| up.starts_with(p)))
                    && ["KEY", "TOKEN", "SECRET", "AUTH", "HEADER", "CREDENTIAL"]
                        .iter()
                        .any(|s| up.contains(s))
            })
            .collect();
        for v in [&mut to.deny, &mut to.kept, &mut to.read] {
            v.sort();
            v.dedup();
        }
        let mut all = to.closed().chain(&to.read).chain(&to.write);
        let odd = all.find(|p| p.to_str().is_none_or(|s| !plain(s))).cloned();
        drop(all);
        if let Some(p) = odd {
            return Err(AgentError::Usage(format!(
                "the path {p:?} cannot be told to the harness, so its commands could not be kept out of it"
            )));
        }
        Ok(to)
    }

    /// Lets `program` itself be read, and where its link leads.
    pub fn show(&mut self, program: &Path) {
        let own = program.canonicalize().map(|p| crate::repo::for_git(&p));
        self.read.push(program.to_path_buf());
        self.read.extend(own);
    }

    /// Has the package managers keep what they download in `dir`.
    fn cache_in(&mut self, dir: &Path) -> std::io::Result<()> {
        let cache = dir.join("cache");
        std::fs::create_dir_all(&cache)?;
        for (k, name) in CACHES {
            let to = cache.join(name).display().to_string();
            self.env.push((k.to_string(), to));
        }
        self.env.push((
            "MAVEN_ARGS".into(),
            format!("-Dmaven.repo.local={}", cache.join("maven").display()),
        ));
        self.write.push(cache);
        Ok(())
    }

    /// Opens the package registries and the hosts the person listed.
    pub(crate) fn open_hosts(&mut self, access: &Access) {
        if access.web == Web::Off {
            return;
        }
        self.hosts.extend(REGISTRIES.iter().map(|h| h.to_string()));
        if access.github != Github::Off {
            self.hosts.extend(ON_GITHUB.iter().map(|h| h.to_string()));
        }
        self.hosts.extend(access.hosts.iter().cloned());
        self.no_hosts = access.denied();
        (self.no_ips, self.no_own) = (access.deny_ips.clone(), access.deny_own);
    }

    /// For the checks of a queue, which have no harness: [`Reach::at`] says
    /// where each one works.
    pub fn of_checks(closed: &[PathBuf], see: &[PathBuf], write: &[PathBuf]) -> Result<Reach> {
        // What is around it may be opened: then it stays shut in there.
        let real = |p: &PathBuf| p.canonicalize().unwrap_or_else(|_| p.clone());
        let shut: Vec<_> = closed.iter().map(real).collect();
        if let Some(p) = see
            .iter()
            .find(|p| shut.iter().any(|c| real(p).starts_with(c)))
        {
            return Err(AgentError::Usage(format!(
                "{} is, or is part of, what no test in the queue may see: the shared repository, the clone the lander is started in, its own folder and its key",
                p.display()
            )));
        }
        let access = Access::load()?;
        let of = Of {
            work: Path::new(""),
            closed,
            full: false,
            access: &access,
        };
        let mut to = Reach::new(None, of, Path::new(""), see, write)?;
        to.open_hosts(&access);
        Ok(to)
    }

    /// The same for commands in the copy `work`, with a cache in `dir` that
    /// nothing else uses and with `write` open too.
    pub fn at(&self, dir: &Path, work: &Path, write: &[PathBuf]) -> std::io::Result<Reach> {
        let mut to = self.clone();
        to.work = work.to_path_buf();
        to.write.extend_from_slice(write);
        to.cache_in(dir)?;
        Ok(to)
    }

    /// All that is closed.
    pub fn closed(&self) -> impl Iterator<Item = &PathBuf> + Clone {
        self.deny.iter().chain(&self.kept)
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
                    "denyRead": self.closed().collect::<Vec<_>>(),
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
    /// `set`: variables for the commands alone.
    pub fn codex(&self, set: &[(String, String)]) -> Vec<(String, String)> {
        let q = |s: &str| super::toml(s);
        let table = |v: Vec<(String, String)>| {
            let v: Vec<_> = v.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("{{{}}}", v.join(","))
        };
        let say = |p: &PathBuf, how: &str| (q(&p.display().to_string()), q(how));
        let mut files = vec![(q(":root"), q("read"))];
        files.extend(self.closed().map(|p| say(p, "deny")));
        files.extend(
            self.read
                .iter()
                .filter(|p| !self.closed().any(|c| c == *p))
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
                    codex_says_who(set)
                        .map(|(k, v)| format!("{k}={v}"))
                        .join(",")
                ),
            ),
        ]
    }
}

/// What has Codex tell its commands that an agent runs them, whatever the
/// person's settings leave of the environment: `set` comes after what those
/// exclude, and the last list, of names to keep, keeps all. `own`: more
/// variables for the commands, which have neither of those names.
pub(super) fn codex_says_who(own: &[(String, String)]) -> [(&'static str, String); 2] {
    let name = super::toml(Harness::Codex.name());
    let who = [started::STARTED_FOR, "SC_AGENT"].map(|k| format!("{k}={name}"));
    let own = own.iter().map(|(k, v)| format!("{k}={}", super::toml(v)));
    let all: Vec<_> = who.into_iter().chain(own).collect();
    [
        ("set", format!("{{{}}}", all.join(","))),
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
    c.arg("--version")
        .env_clear()
        .envs(super::plain_environment(h));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t237_a_list_of_closed_places_is_read_strictly() {
        let top = if cfg!(windows) { "C:/" } else { "/" };
        let ok = paths(&format!(
            "# the studio's\n\n  {top}data/keys  \n{top}srv/a b#c\r\n"
        ));
        let want = ["data/keys", "srv/a b#c"].map(|p| PathBuf::from(format!("{top}{p}")));
        assert_eq!(ok.unwrap(), want);
        for bad in ["data/keys", "~/keys", "../x", top] {
            assert!(paths(bad).is_err(), "{bad}");
        }
        let up = paths(&format!("{top}data/../etc"));
        assert!(up.unwrap_err().contains("line 1"));
    }

    #[cfg(unix)]
    #[test]
    fn t237_homes_of_others_are_closed_and_the_system_is_not() {
        let list = "root:x:0:0::/root:/bin/sh\ndaemon:x:1:1::/usr/sbin:/x\nsys:x:3:3::/dev:/x\n\
            net:x:998:998::/:/x\npostgres:x:102:1::/var/lib/postgresql:/x\n\
            bea:x:1001:1::/data/people/bea:/bin/sh\ncal:x:1002:1::/cal:/bin/sh\n\
            tool:x:1003:1::/opt:/x\nodd:x:1004:1::/usr/local/odd:/x\n\
            me:x:1005:1::/work/me:/bin/sh\nlow:x:200:1::/opt/low:/x\nbroken\nx:y:z:1::/q/r:/x\n";
        let own = Path::new("/work/me");
        let v: Vec<_> = homes(list, Some(own));
        let want = ["/var/lib/postgresql", "/data/people/bea", "/cal"];
        assert_eq!(v, want.map(PathBuf::from));
    }
}
