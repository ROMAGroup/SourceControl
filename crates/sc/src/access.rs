//! What agents may reach outside SourceControl, and the record of what they
//! did reach (docs/outside.md, threats T154 to T157).
//!
//! The limits live in one file of the person who runs the agents,
//! `~/.sc/access` (or `$SC_HOME/access`). Never in a repository: a cloned
//! repository must not be able to widen what an agent may do. One rule per
//! line:
//!
//! ```text
//! web open              # off, listed or open
//! host docs.rs          # opened by `web listed`; *.example.com for subdomains
//! deny-host ads.example # never opened, whatever the rest says
//! deny-ip 203.0.113.7   # nor any name that leads to this address
//! deny-ip own           # nor to one that this computer has
//! github public         # off, public or account (what you can see signed in)
//! github-repo ROMAGroup/*  # with `account`: the only repositories your account is used for
//! ```
//!
//! No file: `web open` and `github public`. The limits bind the tools
//! SourceControl gives an agent, and the commands it starts for one
//! (`boxed`). A shell of the harness's own is the harness's to hold.

use crate::net::{Client, Closed, NetError, Reply, Req, Step, Url};
use crate::repo::By;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Overrides where a person's own SourceControl files live (`~/.sc`).
pub const HOME: &str = "SC_HOME";
/// Name of the limits file.
pub const ACCESS_FILE: &str = "access";
const LOG_FILE: &str = "reach.jsonl";
/// The log is moved aside once it grows past this.
const LOG_MAX: u64 = 8 << 20;
/// Older files kept: 256 MB, over a million requests.
const LOG_KEPT: usize = 32;
const MAX_FILE: u64 = 256 << 10;

/// Hosts that are GitHub: `github off` closes them for web reading too.
const GITHUB_HOSTS: &[&str] = &[
    "github.com",
    "*.github.com",
    "*.githubusercontent.com",
    "ghcr.io",
];

/// How much of the web an agent may open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Web {
    /// Nothing.
    Off,
    /// Only the hosts named by `host` lines.
    Listed,
    /// Any public site.
    Open,
}

/// How much of GitHub an agent may read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Github {
    /// Nothing.
    Off,
    /// What anyone can see, never using the person's sign-in.
    Public,
    /// Also what the person's sign-in can see.
    Account,
}

/// What agents may reach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    /// The web.
    pub web: Web,
    /// Hosts `web listed` opens.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Hosts never opened.
    #[serde(default)]
    pub deny_hosts: Vec<String>,
    /// Addresses nothing is opened at, whatever its name.
    #[serde(default)]
    pub deny_ips: Vec<IpAddr>,
    /// Nor at one that this computer has at that moment.
    #[serde(default)]
    pub deny_own: bool,
    /// GitHub.
    pub github: Github,
    /// `owner/name` patterns the sign-in may be used for (empty: all).
    #[serde(default)]
    pub repos: Vec<String>,
    /// Limits that hold as well as these: the person's own, for a run that
    /// was given limits of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within: Option<Box<Access>>,
}

impl Default for Access {
    fn default() -> Access {
        Access {
            web: Web::Open,
            hosts: vec![],
            deny_hosts: vec![],
            deny_ips: vec![],
            deny_own: false,
            github: Github::Public,
            repos: vec![],
            within: None,
        }
    }
}

/// Problems with the limits file or the log.
#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    /// A line that does not parse, or limits that contradict each other.
    #[error("{path}: {msg}. Nothing is opened for agents until it is fixed")]
    Bad {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        msg: String,
    },
    /// No home directory.
    #[error("no home directory found; set {HOME} to a folder for your SourceControl settings")]
    NoHome,
    /// File trouble.
    #[error("{path}: {err}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        err: io::Error,
    },
    /// The request itself.
    #[error(transparent)]
    Net(#[from] NetError),
}

/// The person's own SourceControl folder: `$SC_HOME`, else `~/.sc`.
pub fn home() -> Result<PathBuf, AccessError> {
    match std::env::var_os(HOME).filter(|v| !v.is_empty()) {
        Some(p) => {
            let p = PathBuf::from(p);
            if p.is_relative() {
                return Err(AccessError::Bad {
                    path: p,
                    msg: format!("{HOME} must be an absolute path"),
                });
            }
            Ok(p)
        }
        None => std::env::home_dir()
            .filter(|p| p.is_absolute())
            .map(|h| h.join(".sc"))
            .ok_or(AccessError::NoHome),
    }
}

/// True when host pattern `pat` (`docs.rs` or `*.rust-lang.org`) covers
/// `host`. `*.x.org` covers names under `x.org`, not `x.org` itself.
pub(crate) fn host_matches(pat: &str, host: &str) -> bool {
    match pat.strip_prefix("*.") {
        Some(base) => host
            .strip_suffix(base)
            .is_some_and(|h| h.len() > 1 && h.ends_with('.')),
        None => pat == host,
    }
}

fn check_host_pattern(p: &str) -> Result<String, String> {
    let base = p.strip_prefix("*.").unwrap_or(p);
    let u = Url::parse(&format!("https://{base}/")).map_err(|e| e.to_string())?;
    if u.port != 443 || u.path != "/" || base.contains(['/', '*']) {
        return Err(format!(
            "{p:?} is not a host name like docs.rs or *.example.com"
        ));
    }
    if p.starts_with("*.") && !u.host.contains('.') {
        return Err(format!("{p:?} covers too much"));
    }
    Ok(if p.starts_with("*.") {
        format!("*.{}", u.host)
    } else {
        u.host
    })
}

fn check_repo_pattern(p: &str) -> Result<String, String> {
    let ok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    match p.split_once('/') {
        Some((o, r)) if ok(o) && (r == "*" || ok(r)) => Ok(p.to_ascii_lowercase()),
        _ => Err(format!("{p:?} is not OWNER/NAME or OWNER/*")),
    }
}

impl Access {
    /// Parses the limits file. Anything not understood is an error, so a
    /// typing mistake never leaves something open that was meant shut.
    pub fn parse(text: &str) -> Result<Access, String> {
        let mut a = Access::default();
        let (mut web_set, mut gh_set) = (false, false);
        for (i, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let at = |m: String| format!("line {}: {m}", i + 1);
            let mut w = line.split_whitespace();
            let (Some(key), Some(val), None) = (w.next(), w.next(), w.next()) else {
                return Err(at(format!("{line:?} is not `<rule> <value>`")));
            };
            match key {
                "web" | "github" if (key == "web" && web_set) || (key == "github" && gh_set) => {
                    return Err(at(format!("`{key}` is set twice")));
                }
                "web" => {
                    web_set = true;
                    a.web = match val {
                        "off" => Web::Off,
                        "listed" => Web::Listed,
                        "open" => Web::Open,
                        _ => return Err(at(format!("web is off, listed or open, not {val:?}"))),
                    };
                }
                "github" => {
                    gh_set = true;
                    a.github = match val {
                        "off" => Github::Off,
                        "public" => Github::Public,
                        "account" => Github::Account,
                        _ => {
                            return Err(at(format!(
                                "github is off, public or account, not {val:?}"
                            )));
                        }
                    };
                }
                "host" => a.hosts.push(check_host_pattern(val).map_err(at)?),
                "deny-host" => a.deny_hosts.push(check_host_pattern(val).map_err(at)?),
                "deny-ip" if val == "own" => a.deny_own = true,
                "deny-ip" => {
                    let ip = val.parse();
                    let ip = ip.map_err(|_| {
                        at(format!(
                            "{val:?} is neither an address like 203.0.113.7 nor `own`"
                        ))
                    })?;
                    a.deny_ips.push(ip);
                }
                "github-repo" => a.repos.push(check_repo_pattern(val).map_err(at)?),
                _ => return Err(at(format!("unknown rule {key:?}"))),
            }
        }
        a.check()?;
        Ok(a)
    }

    /// Refuses limits that together let an agent carry private things out:
    /// reading private repositories while any site is open.
    pub fn check(&self) -> Result<(), String> {
        if self.github == Github::Account && self.web == Web::Open {
            return Err(
                "`github account` with `web open` would let text on any page talk an agent into sending your private repositories to it. Use `web listed` with `host` lines, or `github public`"
                    .into(),
            );
        }
        Ok(())
    }

    /// The person's limits, or the defaults when there is no file.
    pub fn load() -> Result<Access, AccessError> {
        let path = home()?.join(ACCESS_FILE);
        let bad = |msg: String| AccessError::Bad {
            path: path.clone(),
            msg,
        };
        match fs::metadata(&path) {
            Ok(m) if m.len() > MAX_FILE => Err(bad("too large".into())),
            Ok(_) => {
                let raw = fs::read_to_string(&path).map_err(|e| bad(e.to_string()))?;
                Access::parse(&raw).map_err(bad)
            }
            // A link to a file that is gone is a mistake, not "no file".
            Err(e)
                if e.kind() == io::ErrorKind::NotFound && fs::symlink_metadata(&path).is_err() =>
            {
                Ok(Access::default())
            }
            Err(e) => Err(bad(e.to_string())),
        }
    }

    /// These limits and `run`'s together: what either refuses is refused.
    /// Both are kept and both are asked, so a run can never be given more
    /// than the person's file allows. Where `run` names no hosts or
    /// repositories, these ones' hold.
    pub fn narrowed(&self, run: &Access) -> Access {
        let or =
            |a: &Vec<String>, b: &Vec<String>| if a.is_empty() { b.clone() } else { a.clone() };
        Access {
            web: self.web.min(run.web),
            hosts: if run.web == Web::Listed {
                run.hosts.clone()
            } else {
                or(&run.hosts, &self.hosts)
            },
            deny_hosts: self
                .deny_hosts
                .iter()
                .chain(&run.deny_hosts)
                .cloned()
                .collect(),
            deny_ips: [&self.deny_ips[..], &run.deny_ips].concat(),
            deny_own: self.deny_own || run.deny_own,
            github: self.github.min(run.github),
            repos: or(&run.repos, &self.repos),
            within: Some(Box::new(self.clone())),
        }
    }

    /// May an agent open this host as a web page? `private_here`: private
    /// files are readable where the agent works, so only hosts the person
    /// listed are open to it, whatever `web` says (T155).
    pub fn allows_host(&self, host: &str, private_here: bool) -> Result<(), String> {
        if let Some(w) = &self.within {
            w.allows_host(host, private_here)?;
        }
        let in_list = |l: &[String]| l.iter().any(|p| host_matches(p, host));
        if in_list(&self.deny_hosts) {
            return Err(format!("{host} is on your deny-host list"));
        }
        if self.github == Github::Off && GITHUB_HOSTS.iter().any(|p| host_matches(p, host)) {
            return Err(format!(
                "{host} is part of GitHub, and `github off` is set for agents"
            ));
        }
        match self.web {
            Web::Off => Err("the web is off for agents".into()),
            _ if in_list(&self.hosts) => Ok(()),
            Web::Listed => Err(format!(
                "{host} is not on the list of hosts agents may open"
            )),
            Web::Open if private_here => Err(format!(
                "private files are readable here (in the folder, its history, an open vault, or by commands it runs), so an agent may only open hosts you listed, and {host} is not one: a page could talk it into sending those files out. Add `host {host}` to your access file, or use `sc agent run` with a harness that runs no commands (claude or gemini, without --shell and --with-private)"
            )),
            Web::Open => Ok(()),
        }
    }

    /// Refuses a host on the `deny-host` list, whatever else is allowed.
    pub fn not_denied(&self, host: &str) -> Result<(), String> {
        if let Some(w) = &self.within {
            w.not_denied(host)?;
        }
        if self.deny_hosts.iter().any(|p| host_matches(p, host)) {
            return Err(format!("{host} is on your deny-host list"));
        }
        Ok(())
    }

    /// Every pattern on a `deny-host` list that counts here.
    pub fn denied(&self) -> Vec<String> {
        let mut all = self.within.as_ref().map_or(vec![], |w| w.denied());
        all.extend(self.deny_hosts.iter().cloned());
        all.sort();
        all.dedup();
        all
    }

    /// May an agent read this GitHub repository, and with the person's
    /// sign-in or without?
    pub fn allows_repo(&self, owner: &str, name: &str, signed_in: bool) -> Result<(), String> {
        if let Some(w) = &self.within {
            w.allows_repo(owner, name, signed_in)?;
        }
        let full = format!("{owner}/{name}").to_ascii_lowercase();
        match self.github {
            Github::Off => Err("GitHub is off for agents".into()),
            _ if !signed_in => Ok(()),
            Github::Public => {
                Err("agents may only read public GitHub repositories (`github public`)".into())
            }
            Github::Account => {
                let ok = self.repos.is_empty()
                    || self.repos.iter().any(|p| {
                        *p == full
                            || p.strip_suffix("/*")
                                .is_some_and(|o| o == owner.to_ascii_lowercase())
                    });
                if ok {
                    Ok(())
                } else {
                    Err(format!(
                        "your sign-in may not be used for {full}: it is not on a `github-repo` line"
                    ))
                }
            }
        }
    }
}

/// One line of the record of what was reached.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Reached {
    /// Unix seconds.
    pub time: u64,
    /// The agent run it belongs to, if any.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub run: Option<String>,
    /// The agent.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub agent: Option<String>,
    /// The person it works for.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub person: Option<String>,
    /// Ties the line written before a request to the one with its outcome.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub req: Option<String>,
    /// What it asked for: `web_fetch`, `github_read`...
    pub tool: String,
    /// The address without its query.
    pub target: String,
    /// `ok`, `refused`, `failed`, `redirected` (it answered with another
    /// address, whose own line follows) or `sent` (written before the
    /// request went out; it stays when no answer came, as when the program
    /// was stopped).
    pub outcome: String,
    /// HTTP status, when there was a reply.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub status: Option<u16>,
    /// Bytes received.
    #[serde(default)]
    pub bytes: u64,
    /// Why it was refused or failed.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub why: Option<String>,
}

fn log_io(path: &Path) -> impl Fn(io::Error) -> AccessError + '_ {
    |err| AccessError::Io {
        path: path.to_path_buf(),
        err,
    }
}

/// Appends one line to the record. Short lines in append mode: many agents
/// may write at once.
pub fn record(e: &Reached) -> Result<(), AccessError> {
    let dir = home()?;
    let path = dir.join(LOG_FILE);
    let err = log_io(&path);
    fs::create_dir_all(&dir).map_err(&err)?;
    if fs::metadata(&path).is_ok_and(|m| m.len() > LOG_MAX) {
        // A name of its own each time: two programs that both see a full
        // file never replace each other's.
        let mut salt = [0u8; 4];
        let _ = getrandom::fill(&mut salt);
        let _ = fs::rename(
            &path,
            dir.join(format!(
                "{LOG_FILE}.{:020}-{}",
                nanos(),
                crate::crypto::hex(&salt)
            )),
        );
        for old in older(&dir).into_iter().rev().skip(LOG_KEPT) {
            let _ = fs::remove_file(old);
        }
    }
    let cut = |s: &str, n: usize| -> String { clean_line(s).chars().take(n).collect() };
    let e = Reached {
        target: cut(&e.target, 500),
        why: e.why.as_deref().map(|w| cut(w, 300)),
        ..e.clone()
    };
    let mut line = serde_json::to_vec(&e).map_err(|x| err(io::Error::other(x)))?;
    line.push(b'\n');
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path).map_err(&err)?;
    f.write_all(&line).map_err(&err)
}

fn nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

/// Files the record was moved aside to, oldest first.
fn older(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .and_then(|n| n.strip_prefix(LOG_FILE)?.strip_prefix('.'))
                .is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()))
        })
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}

/// The newest `limit` requests of the record, newest first, of one run or
/// all. The two lines of a request that was answered are given as one.
pub fn records(run: Option<&str>, limit: usize) -> Result<Vec<Reached>, AccessError> {
    let dir = home()?;
    let mut all: Vec<Reached> = Vec::new();
    let mut sent: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for path in older(&dir).into_iter().chain([dir.join(LOG_FILE)]) {
        let f = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(log_io(&path)(e)),
        };
        for line in io::BufReader::new(f).split(b'\n') {
            let line = line.map_err(log_io(&path))?;
            // A line cut by a crash is skipped; the rest still reads. One
            // more was then written right behind it, so look for its start.
            let text = String::from_utf8_lossy(&line);
            let whole = serde_json::from_str::<Reached>(&text).ok().or_else(|| {
                let i = text.rfind("{\"time\":")?;
                serde_json::from_str(&text[i..]).ok()
            });
            let Some(e) = whole else { continue };
            if run.is_some_and(|r| e.run.as_deref() != Some(r)) {
                continue;
            }
            match &e.req {
                Some(id) if e.outcome == "sent" => {
                    sent.insert(id.clone(), all.len());
                    all.push(e);
                }
                Some(id) => match sent.remove(id) {
                    Some(at) => all[at] = e,
                    None => all.push(e),
                },
                None => all.push(e),
            }
        }
    }
    all.reverse();
    all.truncate(limit);
    Ok(all)
}

/// `s` on one line, without control or invisible characters.
pub fn clean_line(s: &str) -> String {
    s.chars()
        .filter(|c| !crate::text::is_invisible(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Whoever is asking, their limits and the client. Every request made for a
/// person or an agent goes through here, so each is checked and recorded.
#[derive(Debug, Clone)]
pub struct Outside {
    client: Client,
    /// `None` for a person, who is not limited.
    pub access: Option<Access>,
    /// Who.
    pub by: By,
    /// The agent run, if any.
    pub run: Option<String>,
    /// Private files are readable where this agent works.
    pub private_here: bool,
}

impl Outside {
    /// For `by`: an agent is held to the person's access file (or to
    /// `given`, which is that file already narrowed for its run).
    pub fn new(
        by: &By,
        given: Option<Access>,
        run: Option<String>,
        private_here: bool,
    ) -> Result<Outside, AccessError> {
        let access = match (given, &by.agent) {
            (Some(a), _) => Some(a),
            (None, Some(_)) => Some(Access::load()?),
            (None, None) => None,
        };
        let closed = access.as_ref().map(|a| Closed {
            ips: a.deny_ips.clone(),
            own: a.deny_own,
        });
        Ok(Outside {
            client: Client::without(closed.unwrap_or_default())?,
            access,
            by: by.clone(),
            run,
            private_here,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn line(
        &self,
        req: Option<String>,
        tool: &str,
        target: &str,
        outcome: &str,
        status: Option<u16>,
        bytes: u64,
        why: Option<String>,
    ) -> Result<(), AccessError> {
        if self.access.is_none() {
            return Ok(());
        }
        record(&Reached {
            time: (nanos() / 1_000_000_000) as u64,
            run: self.run.clone(),
            agent: self.by.agent.clone(),
            person: self.by.person.clone(),
            req,
            tool: tool.into(),
            target: target.into(),
            outcome: outcome.into(),
            status,
            bytes,
            why,
        })
    }

    /// Records something this agent did or was refused. A person's own
    /// requests are not recorded.
    pub fn note(
        &self,
        tool: &str,
        target: &str,
        outcome: &str,
        status: Option<u16>,
        bytes: u64,
        why: Option<String>,
    ) -> Result<(), AccessError> {
        self.line(None, tool, target, outcome, status, bytes, why)
    }

    /// Records a request before it is sent, so one whose program is stopped
    /// is on record, and one that cannot be recorded is not sent.
    pub fn sending(&self, tool: &str, target: &str) -> Result<Sent, AccessError> {
        let s = Sent {
            req: format!("{:x}-{:x}", std::process::id(), nanos()),
            tool: tool.into(),
            target: target.into(),
        };
        self.line(Some(s.req.clone()), tool, target, "sent", None, 0, None)?;
        Ok(s)
    }

    /// Records how a request ended.
    pub fn ended(
        &self,
        s: Sent,
        outcome: &str,
        status: Option<u16>,
        bytes: u64,
        why: Option<String>,
    ) -> Result<(), AccessError> {
        self.line(Some(s.req), &s.tool, &s.target, outcome, status, bytes, why)
    }

    /// A connection to port 443 of `host` for the commands of an agent, on
    /// record before it is made. `allow` is the run's own rule.
    pub fn tunnel(
        &self,
        tool: &str,
        host: &str,
        allow: &dyn Fn(&str) -> Result<(), String>,
    ) -> Result<(std::net::TcpStream, Sent), AccessError> {
        let u = match Url::parse(&format!("https://{host}/")) {
            Ok(u) if u.port == 443 && u.path == "/" => u,
            _ => {
                let e = NetError::Refused("this is not the name of a host".into());
                let at = crate::net::shown(host);
                self.note(tool, &at, "refused", None, 0, Some(e.to_string()))?;
                return Err(e.into());
            }
        };
        let at = for_record(&u);
        if let Err(why) = allow(&u.host) {
            self.note(tool, &at, "refused", None, 0, Some(why.clone()))?;
            return Err(NetError::NotAllowed(why).into());
        }
        let sent = self.sending(tool, &at)?;
        match self.client.tunnel(&u) {
            Ok(s) => Ok((s, sent)),
            Err(e) => {
                let how = match e {
                    NetError::Refused(_) => "refused",
                    _ => "failed",
                };
                self.ended(sent, how, None, 0, Some(e.to_string()))?;
                Err(e.into())
            }
        }
    }

    /// Fetches a web address under the web limits.
    pub fn web(&self, tool: &str, url: &str, req: &Req) -> Result<Reply, AccessError> {
        let access = self.access.clone();
        let private = self.private_here;
        self.fetch(tool, url, req, &mut |u| match &access {
            Some(a) => a.allows_host(&u.host, private),
            None => Ok(()),
        })
    }

    /// Fetches with the caller's own rule, recording every address asked,
    /// redirects included. An address holding something that looks like a
    /// secret is refused, for people too: it would be sent to that site and
    /// kept in its logs. One a site gave (a redirect, `req.given`) is asked: download links are
    /// often signed, and what the site itself put there is no secret of ours.
    pub fn fetch(
        &self,
        tool: &str,
        url: &str,
        req: &Req,
        allow: &mut dyn FnMut(&Url) -> Result<(), String>,
    ) -> Result<Reply, AccessError> {
        // Before anything reads or repeats the address.
        if !req.given
            && let Some(f) = secret_in(url)
        {
            let site = Url::parse(url).map_or_else(|_| "an address".into(), |u| u.site());
            let e = NetError::Refused(format!(
                "the address holds what looks like a secret ({f}); it would be sent to {site}"
            ));
            self.note(
                tool,
                &format!("{site} (the rest left out)"),
                "refused",
                None,
                0,
                Some(e.to_string()),
            )?;
            return Err(e.into());
        }
        let u = match Url::parse(url) {
            Ok(u) => u,
            Err(e) => {
                let at = crate::net::shown(url);
                self.note(tool, &at, "refused", None, 0, Some(e.to_string()))?;
                return Err(e.into());
            }
        };
        // The address last looked at, its line in the record if the request
        // went out, and what stopped the record. Once a line says `sent`,
        // nothing the site answers can end it as `refused`.
        let mut last = for_record(&u);
        let mut sent: Option<Sent> = None;
        let mut broke: Option<AccessError> = None;
        let done = self.client.fetch(&u, req, &mut |step| {
            let kept = match step {
                Step::Ask(hop) => {
                    last = for_record(hop);
                    return allow(hop);
                }
                Step::Send(_) => self.sending(tool, &last).map(|s| sent = Some(s)),
                Step::Moved(from, status) => {
                    last = format!("an address {} redirects to", from.site());
                    match sent.take() {
                        Some(s) => self.ended(s, "redirected", Some(status), 0, None),
                        None => Ok(()),
                    }
                }
            };
            kept.map_err(|e| {
                broke = Some(e);
                "the record cannot be written".into()
            })
        });
        if let Some(e) = broke {
            return Err(e);
        }
        let (outcome, status, bytes, why) = match &done {
            Ok(r) => ("ok", Some(r.status), r.body.len() as u64, None),
            Err(NetError::Refused(_) | NetError::NotAllowed(_)) => {
                ("refused", None, 0, done.as_ref().err())
            }
            Err(e) => ("failed", None, 0, Some(e)),
        };
        let why = why.map(ToString::to_string);
        match sent {
            Some(s) => self.ended(s, outcome, status, bytes, why)?,
            None => self.note(tool, &last, outcome, status, bytes, why)?,
        }
        Ok(done?)
    }
}

/// An address as the record keeps it: without its query, and without its path
/// where that holds something like a secret.
fn for_record(u: &Url) -> String {
    let s = u.without_query();
    if secret_in(&s).is_some() {
        return format!("{} (the rest left out)", u.site());
    }
    s
}

/// `url` as text that may be shown or kept: a signed address without its
/// signature.
pub fn shown_address(url: &Url) -> String {
    let s = url.to_string();
    if secret_in(&s).is_some() {
        return for_record(url);
    }
    s
}

/// A request that was recorded as sent; [`Outside::ended`] says how it went.
#[derive(Debug)]
#[must_use]
pub struct Sent {
    req: String,
    tool: String,
    target: String,
}

/// The kind of secret an outgoing text seems to hold, read as written and
/// with its `%xx` escapes undone.
pub fn secret_in(text: &str) -> Option<&'static str> {
    let hit = |t: &str| {
        crate::scan::scan_text(t)
            .into_iter()
            .find(|f| f.severity == crate::scan::Severity::Block)
            .map(|f| f.kind)
    };
    hit(text).or_else(|| hit(&percent_decoded(text)))
}

fn percent_decoded(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |x: u8| (x as char).to_digit(16);
        if b[i] == b'%'
            && let (Some(h), Some(l)) = (
                b.get(i + 1).copied().and_then(hex),
                b.get(i + 2).copied().and_then(hex),
            )
        {
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t154_a_file_that_does_not_parse_opens_nothing() {
        for bad in [
            "web",
            "web on",
            "web open extra",
            "web off\nweb open",
            "github yes",
            "hosts docs.rs",
            "host https://docs.rs",
            "host docs.rs/path",
            "host docs.rs:8443",
            "host *",
            "host *.com.*",
            "host *.com",
            "github-repo ROMAGroup",
            "github-repo */*",
            "github account",
            "github account\nweb open",
        ] {
            assert!(Access::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(Access::parse("# nothing\n\n").unwrap(), Access::default());
        let a = Access::parse(
            "web listed # why\nhost Docs.RS\nhost *.rust-lang.org\ngithub account\ngithub-repo ROMAGroup/*",
        )
        .unwrap();
        assert_eq!(a.hosts, ["docs.rs", "*.rust-lang.org"]);
        assert_eq!(a.repos, ["romagroup/*"]);
    }

    #[test]
    fn host_lists_match_whole_names() {
        let a = Access::parse("web listed\nhost docs.rs\nhost *.rust-lang.org").unwrap();
        for ok in ["docs.rs", "doc.rust-lang.org", "a.b.rust-lang.org"] {
            assert!(a.allows_host(ok, true).is_ok(), "{ok}");
        }
        for no in [
            "evildocs.rs",
            "docs.rs.evil.example",
            "rust-lang.org",
            "evilrust-lang.org",
            "example.com",
        ] {
            assert!(a.allows_host(no, false).is_err(), "{no}");
        }
        let a = Access::parse("deny-host *.ads.example\nhost x.ads.example").unwrap();
        assert!(a.allows_host("x.ads.example", false).is_err());
        assert!(a.allows_host("ads.example", false).is_ok());
    }

    #[test]
    fn t155_private_files_close_the_open_web() {
        let a = Access::parse("host docs.rs").unwrap();
        assert!(a.allows_host("example.com", false).is_ok());
        assert!(a.allows_host("example.com", true).is_err());
        assert!(a.allows_host("docs.rs", true).is_ok());
    }

    #[test]
    fn github_off_closes_its_web_pages_too() {
        let a = Access::parse("github off").unwrap();
        for h in ["github.com", "raw.githubusercontent.com", "api.github.com"] {
            assert!(a.allows_host(h, false).is_err(), "{h}");
        }
        assert!(a.allows_repo("o", "r", false).is_err());
    }

    #[test]
    fn the_sign_in_is_used_only_where_the_file_says() {
        let a = Access::parse("web off\ngithub account\ngithub-repo ROMAGroup/*\ngithub-repo me/x")
            .unwrap();
        assert!(a.allows_repo("romagroup", "Rivet", true).is_ok());
        assert!(a.allows_repo("Me", "X", true).is_ok());
        assert!(a.allows_repo("me", "y", true).is_err());
        assert!(a.allows_repo("romagroupx", "y", true).is_err());
        assert!(a.allows_repo("me", "y", false).is_ok());
        assert!(Access::default().allows_repo("me", "y", true).is_err());
    }

    #[test]
    fn a_run_can_only_be_given_less() {
        let p = |s: &str| Access::parse(s).unwrap();
        let file = p("web listed\nhost docs.rs\nhost *.rust-lang.org\ndeny-host a.example");
        let n = file.narrowed(&p("web open\ndeny-host b.example"));
        assert_eq!(n.web, Web::Listed);
        assert_eq!(n.hosts, file.hosts);
        assert_eq!(n.deny_hosts, ["a.example", "b.example"]);
        let n = file.narrowed(&p("web listed\nhost doc.rust-lang.org\nhost evil.example"));
        assert!(n.allows_host("doc.rust-lang.org", true).is_ok());
        for no in ["evil.example", "docs.rs", "std.rust-lang.org"] {
            assert!(n.allows_host(no, false).is_err(), "{no}");
        }
        // Whatever a run asks for, nothing the file refuses opens.
        let texts = [
            "web off",
            "web open",
            "web open\nhost docs.rs",
            "web listed\nhost docs.rs",
            "web listed\nhost *.docs.rs\nhost x.example",
            "web open\ndeny-host docs.rs",
            "web open\ngithub off",
            "web listed\nhost github.com\ngithub account\ngithub-repo a/*",
            "web off\ngithub account\ngithub-repo a/b",
        ];
        for f in texts {
            for r in texts {
                let (f, n) = (p(f), p(f).narrowed(&p(r)));
                for private in [false, true] {
                    for h in [
                        "docs.rs",
                        "a.docs.rs",
                        "x.example",
                        "github.com",
                        "z.example",
                    ] {
                        let both = f.allows_host(h, private).is_ok();
                        assert!(both || n.allows_host(h, private).is_err(), "{f:?} {r} {h}");
                    }
                }
                for (o, name) in [("a", "b"), ("a", "c"), ("d", "e")] {
                    for signed in [false, true] {
                        let both = f.allows_repo(o, name, signed).is_ok();
                        assert!(both || n.allows_repo(o, name, signed).is_err(), "{f:?} {r}");
                    }
                }
            }
        }
        let n = p("web open").narrowed(&p("web listed\nhost docs.rs"));
        assert_eq!((n.web, n.hosts), (Web::Listed, vec!["docs.rs".to_string()]));
        assert_eq!(p("web off").narrowed(&p("web open")).web, Web::Off);
        let n = p("deny-ip 1.1.1.1").narrowed(&p("deny-ip 8.8.4.4"));
        assert_eq!(n.deny_ips, p("deny-ip 1.1.1.1\ndeny-ip 8.8.4.4").deny_ips);
        assert!(!n.deny_own && p("deny-ip own").narrowed(&n).deny_own);
        assert!(n.narrowed(&p("deny-ip own")).deny_own);
        let a = p("web off\ngithub account\ngithub-repo o/*");
        let n = a.narrowed(&p("web off\ngithub account\ngithub-repo other/r"));
        assert!(n.allows_repo("o", "r", true).is_err());
        assert!(n.allows_repo("other", "r", true).is_err());
        let n = a.narrowed(&p("web off\ngithub account\ngithub-repo o/r"));
        assert!(n.allows_repo("o", "r", true).is_ok());
        assert!(n.allows_repo("o", "s", true).is_err());
    }

    #[test]
    fn t156_secrets_in_addresses_are_seen_through_escapes() {
        let token = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        assert!(secret_in(&format!("https://x.example/?t={token}")).is_some());
        let esc: String = token.bytes().map(|b| format!("%{b:02x}")).collect();
        assert!(secret_in(&format!("https://x.example/?t={esc}")).is_some());
        assert!(secret_in("https://docs.rs/serde/latest/serde/?search=token").is_none());
    }
}
