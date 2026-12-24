//! GitHub: naming repositories, signing in, and looking around through its
//! API. Bringing files in is [`crate::origin`]; moving Git objects is
//! [`fetch`]. Design: docs/outside.md, threats T160 to T169.
//!
//! The sign-in is a token. It goes to GitHub's own hosts and nowhere else:
//! never on a command line, in a repository, a message, a log or an agent's
//! view. An agent gets the use of it only when the person's access file says
//! `github account`, and only for the repositories named there.

pub mod fetch;
pub mod link;

use crate::access::{self, AccessError, Github as Reach, Outside};
use crate::net::{NetError, Reply, Req};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A token for this command only, from the environment.
pub const TOKEN_VAR: &str = "SC_GITHUB_TOKEN";
/// Client id of the GitHub app people sign in through.
pub const CLIENT_VAR: &str = "SC_GITHUB_CLIENT_ID";
const TOKEN_FILE: &str = "github.json";
const API: &str = "https://api.github.com";
const API_HOST: &str = "api.github.com";
const RAW_HOST: &str = "raw.githubusercontent.com";

/// What can go wrong.
#[derive(Debug, thiserror::Error)]
pub enum GithubError {
    /// The request was not allowed or failed.
    #[error(transparent)]
    Access(#[from] AccessError),
    /// Not a repository name or address.
    #[error("{0}")]
    Usage(String),
    /// GitHub's answer, in words.
    #[error("{0}")]
    Answer(String),
    /// Refused by a safety rule.
    #[error("refused: {0}")]
    Refused(String),
    /// Files.
    #[error("{0}")]
    Io(#[from] io::Error),
    /// The repository here.
    #[error(transparent)]
    Repo(#[from] crate::repo::RepoError),
}

impl From<NetError> for GithubError {
    fn from(e: NetError) -> Self {
        GithubError::Access(e.into())
    }
}

type Result<T> = std::result::Result<T, GithubError>;

// ---- names ----

/// `owner/name` on GitHub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoName {
    /// Person or organization.
    pub owner: String,
    /// Repository.
    pub name: String,
}

impl std::fmt::Display for RepoName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

impl RepoName {
    /// Checks both parts against what GitHub allows, so a name can never
    /// carry a path, an option or another host.
    pub fn new(owner: &str, name: &str) -> Result<RepoName> {
        let name = name.strip_suffix(".git").unwrap_or(name);
        let ok_owner = !owner.is_empty()
            && owner.len() <= 39
            && !owner.starts_with('-')
            && owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        let ok_name = !name.is_empty()
            && name.len() <= 100
            && !matches!(name, "." | "..")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if ok_owner && ok_name {
            Ok(RepoName {
                owner: owner.into(),
                name: name.into(),
            })
        } else {
            Err(GithubError::Usage(format!(
                "{:?} is not a GitHub repository; write OWNER/NAME",
                format!("{owner}/{name}")
            )))
        }
    }

    /// Its address, as Git reads it.
    pub fn git_url(&self) -> String {
        format!("https://github.com/{self}")
    }

    /// The page of the file `path` in `commit`.
    pub fn page(&self, commit: &str, path: &str) -> String {
        let mut out = format!("https://github.com/{self}/blob/{commit}/");
        for b in path.bytes() {
            match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char)
                }
                _ => out += &format!("%{b:02X}"),
            }
        }
        out
    }
}

/// A place in a repository, as a person writes or pastes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    /// The repository.
    pub repo: RepoName,
    /// Path in it; empty for all of it.
    pub path: String,
    /// `REF/PATH` of a pasted `/tree/` or `/blob/` address, which does not
    /// say where a branch name with a `/` ends.
    pub ref_and_path: Option<String>,
}

impl Spec {
    /// `OWNER/NAME`, `OWNER/NAME/PATH`, or an address copied from the
    /// browser or a clone button.
    pub fn parse(text: &str) -> Result<Spec> {
        let bad = || {
            GithubError::Usage(format!(
                "{:?} is not a GitHub repository; write OWNER/NAME, OWNER/NAME/PATH or its https://github.com address",
                access::clean_line(text)
            ))
        };
        let t = text.trim();
        // Only an address has a query; a folder can be called `C#`.
        let t = if t.contains("://") || t.starts_with("github.com/") {
            t.split(['?', '#']).next().unwrap_or("")
        } else {
            t
        };
        let rest = if let Some(r) = t.strip_prefix("git@github.com:") {
            r
        } else if t.contains("://") {
            t.strip_prefix("https://github.com/")
                .or_else(|| t.strip_prefix("https://www.github.com/"))
                .ok_or_else(|| {
                    GithubError::Usage(format!(
                        "{:?} is not on github.com",
                        access::clean_line(text)
                    ))
                })?
        } else {
            t.strip_prefix("github.com/").unwrap_or(t)
        };
        let is_url = rest.len() != t.len();
        let mut parts = rest.trim_end_matches('/').splitn(3, '/');
        let (Some(owner), Some(name)) = (parts.next(), parts.next()) else {
            return Err(bad());
        };
        let repo = RepoName::new(owner, name)?;
        let tail = parts.next().unwrap_or("");
        let mut spec = Spec {
            repo,
            path: String::new(),
            ref_and_path: None,
        };
        if is_url && !tail.is_empty() {
            let (kind, rest) = tail.split_once('/').unwrap_or((tail, ""));
            match kind {
                "tree" | "blob" | "raw" if !rest.is_empty() => {
                    spec.ref_and_path = Some(percent_decode(rest).ok_or_else(bad)?);
                }
                _ => {
                    return Err(GithubError::Usage(format!(
                        "{:?} is a GitHub page, not files. Give the repository, or a /tree/ or /blob/ address",
                        access::clean_line(text)
                    )));
                }
            }
        } else {
            spec.path = tail.to_string();
        }
        Ok(spec)
    }
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(s.get(i + 1..i + 3)?, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Path segments escaped for an address.
fn escape(path: &str) -> String {
    let mut s = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

/// One value escaped for a query.
fn escape_value(v: &str) -> String {
    escape(v).replace('/', "%2F")
}

/// Refuses a path that leaves the repository's own addresses.
fn check_path(path: &str) -> Result<()> {
    if path.split('/').any(|p| p == ".." || p == ".") || path.chars().any(char::is_control) {
        return Err(GithubError::Usage(format!(
            "{:?} is not a path in a repository",
            access::clean_line(path)
        )));
    }
    Ok(())
}

// ---- signing in ----

/// A sign-in. Its `Debug` form never shows it.
#[derive(Clone)]
pub struct Token(String);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(hidden)")
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl Token {
    fn parse(s: &str) -> Result<Token> {
        let s = s.trim();
        if s.len() < 20 || s.len() > 1024 || !s.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(GithubError::Usage(
                "that does not look like a GitHub token".into(),
            ));
        }
        Ok(Token(s.into()))
    }

    fn header(&self) -> (&'static str, String) {
        ("authorization", format!("Bearer {}", self.0))
    }

    /// The header Git's own HTTP needs.
    fn basic(&self) -> String {
        format!(
            "Authorization: Basic {}",
            base64(format!("x-access-token:{}", self.0).as_bytes())
        )
    }
}

pub(crate) fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = u32::from(c[0]) << 16
            | u32::from(*c.get(1).unwrap_or(&0)) << 8
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            s.push(if i <= c.len() {
                A[(n >> (18 - 6 * i)) as usize & 63] as char
            } else {
                '='
            });
        }
    }
    s
}

/// How the person signed in, as kept in `~/.sc/github.json`.
#[derive(Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "lowercase")]
enum Stored {
    /// Ask the `gh` program each time; nothing secret is kept here.
    Gh,
    /// A token the person made, or one from signing in through the browser.
    Token {
        token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refresh: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client: Option<String>,
    },
}

fn token_path() -> Result<PathBuf> {
    Ok(access::home()?.join(TOKEN_FILE))
}

fn save(s: &Stored) -> Result<PathBuf> {
    let path = token_path()?;
    let dir = path.parent().expect("has a folder");
    fs::create_dir_all(dir)?;
    let mut raw =
        serde_json::to_vec(s).map_err(|e| GithubError::Io(io::Error::other(e.to_string())))?;
    let tmp = dir.join(format!("{TOKEN_FILE}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let r = opts
        .open(&tmp)
        .and_then(|mut f| f.write_all(&raw).and_then(|()| f.sync_all()))
        .and_then(|()| fs::rename(&tmp, &path));
    zeroize::Zeroize::zeroize(&mut raw);
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r?;
    Ok(path)
}

fn load() -> Result<Option<Stored>> {
    let path = token_path()?;
    let mut f = match fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if f.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err(GithubError::Refused(format!(
                "{} is readable by other users; run `chmod 600` on it",
                path.display()
            )));
        }
    }
    let mut raw = String::new();
    Read::by_ref(&mut f)
        .take(64 << 10)
        .read_to_string(&mut raw)?;
    let s = serde_json::from_str(&raw).map_err(|_| {
        GithubError::Usage(format!(
            "{} is damaged; run `sc github login` again",
            path.display()
        ))
    });
    zeroize::Zeroize::zeroize(&mut raw);
    s.map(Some)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Asks the `gh` program for its token.
fn from_gh() -> Result<Token> {
    let out = crate::started::program("gh")
        .args(["auth", "token", "--hostname", "github.com"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            GithubError::Answer(if e.kind() == io::ErrorKind::NotFound {
                "the `gh` program is not installed or not on PATH".into()
            } else {
                format!("could not run `gh`: {e}")
            })
        })?;
    if !out.status.success() {
        return Err(GithubError::Answer(
            "`gh` is not signed in to github.com; run `gh auth login`".into(),
        ));
    }
    Token::parse(&String::from_utf8_lossy(&out.stdout))
}

/// Where the current sign-in comes from, in words, or `None`.
pub fn signed_in_through() -> Result<Option<String>> {
    if std::env::var(TOKEN_VAR).is_ok_and(|v| !v.trim().is_empty()) {
        return Ok(Some(format!("{TOKEN_VAR} in the environment")));
    }
    Ok(load()?.map(|s| match s {
        Stored::Gh => "the `gh` program".into(),
        Stored::Token {
            client: Some(_), ..
        } => "the browser".into(),
        Stored::Token { .. } => "a token you gave".into(),
    }))
}

/// Forgets the sign-in here. A token stays valid at GitHub until it is
/// deleted there.
pub fn sign_out() -> Result<bool> {
    match fs::remove_file(token_path()?) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

// ---- the API ----

/// GitHub, as seen by whoever `out` acts for.
#[derive(Debug, Clone)]
pub struct Hub {
    out: Outside,
    token: Option<Token>,
}

/// Facts about a repository.
#[derive(Debug, Clone, Serialize)]
pub struct RepoInfo {
    /// `owner/name`, as GitHub spells it now (it may have moved).
    pub name: String,
    /// Not everyone can see it.
    pub private: bool,
    /// One line about it.
    pub description: String,
    /// The branch used when none is named.
    pub default_branch: String,
    /// Licence GitHub detected, as an SPDX id.
    pub license: Option<String>,
    /// Stars.
    pub stars: u64,
    /// Read-only: its owner stopped working on it.
    pub archived: bool,
    /// Size in KiB, history included, as GitHub reports it.
    pub size_kb: u64,
    /// Last push.
    pub pushed_at: String,
    /// Topics.
    pub topics: Vec<String>,
}

/// One entry of a folder.
#[derive(Debug, Clone, Serialize)]
pub struct Item {
    /// Path from the root.
    pub path: String,
    /// `file`, `dir`, `symlink` or `submodule`.
    pub kind: String,
    /// Bytes, for a file.
    pub size: u64,
}

/// An issue or pull request, with its conversation when read on its own.
#[derive(Debug, Clone, Serialize)]
pub struct Thread {
    /// Number.
    pub number: u64,
    /// Title.
    pub title: String,
    /// `open`, `closed` or `merged`.
    pub state: String,
    /// Who opened it.
    pub author: String,
    /// When.
    pub created_at: String,
    /// Labels.
    pub labels: Vec<String>,
    /// First post.
    pub body: String,
    /// Replies: who and what.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub comments: Vec<(String, String)>,
    /// Page.
    pub url: String,
}

/// One search result.
#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    /// Repository, or `repository: path` or title.
    pub name: String,
    /// About it.
    pub about: String,
    /// Page.
    pub url: String,
}

/// A release and its files.
#[derive(Debug, Clone, Serialize)]
pub struct Release {
    /// Tag.
    pub tag: String,
    /// Title.
    pub name: String,
    /// When.
    pub published_at: String,
    /// File name, bytes and address of each file.
    pub files: Vec<(String, u64, String)>,
}

/// What to search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Repositories.
    Repos,
    /// Code (GitHub asks for a sign-in).
    Code,
    /// Issues and pull requests.
    Issues,
}

fn text(v: &serde_json::Value) -> String {
    crate::web::clean_text(v.as_str().unwrap_or(""))
}

impl Hub {
    /// With the person's sign-in, if there is one and `out` may use it.
    pub fn new(out: Outside) -> Result<Hub> {
        let may = out
            .access
            .as_ref()
            .is_none_or(|a| a.github == Reach::Account);
        let mut hub = Hub { out, token: None };
        if may {
            hub.token = hub.find_token()?;
        }
        Ok(hub)
    }

    /// Without any sign-in.
    pub fn signed_out(out: Outside) -> Hub {
        Hub { out, token: None }
    }

    fn find_token(&self) -> Result<Option<Token>> {
        if let Ok(mut t) = std::env::var(TOKEN_VAR)
            && !t.trim().is_empty()
        {
            let r = Token::parse(&t);
            zeroize::Zeroize::zeroize(&mut t);
            return r.map(Some);
        }
        match load()? {
            None => Ok(None),
            Some(Stored::Gh) => from_gh().map(Some),
            Some(Stored::Token {
                token,
                expires,
                refresh,
                client,
            }) => {
                if expires.is_some_and(|e| e < now() + 60) {
                    let (Some(refresh), Some(client)) = (refresh, client) else {
                        return Err(GithubError::Answer(
                            "your GitHub sign-in has expired; run `sc github login`".into(),
                        ));
                    };
                    return self.renew(&client, &refresh).map(Some);
                }
                Token::parse(&token).map(Some)
            }
        }
    }

    /// True when requests carry a sign-in.
    pub fn signed_in(&self) -> bool {
        self.token.is_some()
    }

    /// Whoever this acts for.
    pub fn outside(&self) -> &Outside {
        &self.out
    }

    /// The sign-in, if it may be used for `repo`; an error if GitHub is
    /// closed to this agent altogether.
    fn token_for(&self, repo: &RepoName) -> Result<Option<&Token>> {
        let Some(a) = &self.out.access else {
            return Ok(self.token.as_ref());
        };
        a.allows_repo(&repo.owner, &repo.name, false)
            .map_err(NetError::NotAllowed)?;
        let may = a.allows_repo(&repo.owner, &repo.name, true).is_ok();
        Ok(self.token.as_ref().filter(|_| may))
    }

    fn get(
        &self,
        tool: &str,
        url: &str,
        token: Option<&Token>,
        accept: &str,
        limit: u64,
    ) -> Result<Reply> {
        let mut headers = vec![
            ("accept", accept.to_string()),
            ("x-github-api-version", "2022-11-28".to_string()),
        ];
        headers.extend(token.map(Token::header));
        let open = self
            .out
            .access
            .as_ref()
            .is_none_or(|a| a.github != Reach::Off);
        let mut asked = false;
        let r = self.out.fetch(
            tool,
            url,
            &Req {
                headers,
                limit,
                ..Req::default()
            },
            &mut |u| {
                if !open {
                    Err("GitHub is off for agents".into())
                } else if u.port == 443 && matches!(u.host.as_str(), API_HOST | RAW_HOST) {
                    // A repository that moved: the sign-in was allowed for
                    // the name that was asked, not for where this leads.
                    let again = std::mem::replace(&mut asked, true);
                    match &self.out.access {
                        Some(_) if again && token.is_some() => Err(
                            "GitHub says this has moved to another repository; ask for it by its new name".into(),
                        ),
                        Some(a) => a.not_denied(&u.host),
                        None => Ok(()),
                    }
                } else {
                    Err(format!(
                        "GitHub sent this to {}, which is not GitHub",
                        u.host
                    ))
                }
            },
        )?;
        self.answer(r)
    }

    /// GitHub's refusals in words that say what to do.
    fn answer(&self, r: Reply) -> Result<Reply> {
        if r.status < 300 {
            return Ok(r);
        }
        let said = serde_json::from_slice::<serde_json::Value>(&r.body)
            .ok()
            .map(|v| text(&v["message"]))
            .unwrap_or_default();
        let said: String = access::clean_line(&said).chars().take(200).collect();
        let spent = r.header("x-ratelimit-remaining") == Some("0") || r.status == 429;
        Err(GithubError::Answer(match r.status {
            401 => "GitHub did not accept your sign-in; run `sc github login` again".into(),
            403 | 429 if spent => {
                let wait = r
                    .header("x-ratelimit-reset")
                    .and_then(|t| t.parse::<u64>().ok())
                    .map(|t| format!(" until {}", crate::repo::utc_time(t)))
                    .unwrap_or_default();
                if self.token.is_some() {
                    format!("GitHub's request limit is used up{wait}")
                } else {
                    format!(
                        "GitHub's request limit for people who are not signed in is used up{wait}. `sc github login` raises it"
                    )
                }
            }
            404 if self.token.is_some() => {
                "GitHub has nothing there that you can see".into()
            }
            404 => "GitHub has nothing there that is public. For a private repository, sign in with `sc github login`".into(),
            s => format!("GitHub answered with status {s}: {said}"),
        }))
    }

    fn json(&self, tool: &str, repo: Option<&RepoName>, path: &str) -> Result<serde_json::Value> {
        let token = match repo {
            Some(r) => self.token_for(r)?,
            // A search is not about one repository: the sign-in would show
            // private ones the access file does not name.
            None => match &self.out.access {
                Some(a) if !a.repos.is_empty() => None,
                _ => self.token.as_ref(),
            },
        };
        let r = self.get(
            tool,
            &format!("{API}{path}"),
            token,
            "application/vnd.github+json",
            32 << 20,
        )?;
        serde_json::from_slice(&r.body)
            .map_err(|_| GithubError::Answer("GitHub's answer could not be read".into()))
    }

    /// Who the sign-in belongs to.
    pub fn whoami(&self) -> Result<String> {
        let t = self
            .token
            .as_ref()
            .ok_or_else(|| GithubError::Answer("not signed in; run `sc github login`".into()))?;
        let r = self.get(
            "github_user",
            &format!("{API}/user"),
            Some(t),
            "application/vnd.github+json",
            1 << 20,
        )?;
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
        Ok(access::clean_line(v["login"].as_str().unwrap_or("?")))
    }

    /// Facts about a repository.
    pub fn repo(&self, r: &RepoName) -> Result<RepoInfo> {
        let v = self.json("github_repo", Some(r), &format!("/repos/{r}"))?;
        Ok(RepoInfo {
            name: text(&v["full_name"]),
            private: v["private"].as_bool().unwrap_or(true),
            description: text(&v["description"]),
            default_branch: text(&v["default_branch"]),
            license: v["license"]["spdx_id"]
                .as_str()
                .filter(|s| *s != "NOASSERTION")
                .map(str::to_string),
            stars: v["stargazers_count"].as_u64().unwrap_or(0),
            archived: v["archived"].as_bool().unwrap_or(false),
            size_kb: v["size"].as_u64().unwrap_or(0),
            pushed_at: text(&v["pushed_at"]),
            topics: v["topics"]
                .as_array()
                .map(|a| a.iter().map(text).collect())
                .unwrap_or_default(),
        })
    }

    /// The entries of a folder.
    pub fn list(&self, r: &RepoName, path: &str, reference: Option<&str>) -> Result<Vec<Item>> {
        check_path(path)?;
        let q = reference
            .map(|b| format!("?ref={}", escape_value(b)))
            .unwrap_or_default();
        // GitHub refuses the slash an empty path would leave.
        let at = format!("/repos/{r}/contents/{}", escape(path));
        let at = at.trim_end_matches('/');
        let v = self.json("github_list", Some(r), &format!("{at}{q}"))?;
        let one = |v: &serde_json::Value| Item {
            path: text(&v["path"]),
            kind: text(&v["type"]),
            size: v["size"].as_u64().unwrap_or(0),
        };
        Ok(match v.as_array() {
            Some(a) => a.iter().map(one).collect(),
            None => vec![one(&v)],
        })
    }

    /// One file's contents.
    pub fn read(
        &self,
        r: &RepoName,
        path: &str,
        reference: Option<&str>,
        limit: u64,
    ) -> Result<Vec<u8>> {
        check_path(path)?;
        if path.is_empty() {
            return Err(GithubError::Usage("name a file: OWNER/NAME/PATH".into()));
        }
        // Without a sign-in the raw host has no hourly limit to speak of.
        let (url, token) = match self.token_for(r)? {
            Some(t) => {
                let q = reference
                    .map(|b| format!("?ref={}", escape_value(b)))
                    .unwrap_or_default();
                (
                    format!("{API}/repos/{r}/contents/{}{q}", escape(path)),
                    Some(t),
                )
            }
            None => (
                format!(
                    "https://{RAW_HOST}/{r}/{}/{}",
                    escape(reference.unwrap_or("HEAD")),
                    escape(path)
                ),
                None,
            ),
        };
        if let Some(b) = reference {
            check_path(b)?;
        }
        Ok(self
            .get(
                "github_read",
                &url,
                token,
                "application/vnd.github.raw+json",
                limit,
            )?
            .body)
    }

    /// Searches GitHub.
    pub fn search(&self, kind: Kind, query: &str, limit: usize) -> Result<Vec<Hit>> {
        let what = match kind {
            Kind::Repos => "repositories",
            Kind::Code => "code",
            Kind::Issues => "issues",
        };
        if kind == Kind::Code && self.token.is_none() {
            return Err(GithubError::Answer(
                "GitHub searches code only for people who are signed in (`sc github login`)".into(),
            ));
        }
        let v = self.json(
            "github_search",
            None,
            &format!(
                "/search/{what}?per_page={}&q={}",
                limit.clamp(1, 100),
                escape_value(query)
            ),
        )?;
        let items = v["items"].as_array().cloned().unwrap_or_default();
        Ok(items
            .iter()
            .map(|i| match kind {
                Kind::Repos => Hit {
                    name: text(&i["full_name"]),
                    about: format!(
                        "{} stars, {}: {}",
                        i["stargazers_count"].as_u64().unwrap_or(0),
                        i["license"]["spdx_id"]
                            .as_str()
                            .filter(|s| *s != "NOASSERTION")
                            .unwrap_or("licence unknown"),
                        text(&i["description"])
                    ),
                    url: text(&i["html_url"]),
                },
                Kind::Code => Hit {
                    name: format!(
                        "{}/{}",
                        text(&i["repository"]["full_name"]),
                        text(&i["path"])
                    ),
                    about: String::new(),
                    url: text(&i["html_url"]),
                },
                Kind::Issues => Hit {
                    name: format!(
                        "#{} {}",
                        i["number"].as_u64().unwrap_or(0),
                        text(&i["title"])
                    ),
                    about: text(&i["state"]),
                    url: text(&i["html_url"]),
                },
            })
            .collect())
    }

    fn thread(v: &serde_json::Value) -> Thread {
        Thread {
            number: v["number"].as_u64().unwrap_or(0),
            title: text(&v["title"]),
            state: if v["merged_at"].is_string() || v["pull_request"]["merged_at"].is_string() {
                "merged".into()
            } else {
                text(&v["state"])
            },
            author: text(&v["user"]["login"]),
            created_at: text(&v["created_at"]),
            labels: v["labels"]
                .as_array()
                .map(|a| a.iter().map(|l| text(&l["name"])).collect())
                .unwrap_or_default(),
            body: text(&v["body"]),
            comments: vec![],
            url: text(&v["html_url"]),
        }
    }

    /// Issues, or pull requests, newest first. `state`: open, closed or all.
    pub fn threads(
        &self,
        r: &RepoName,
        pulls: bool,
        state: &str,
        limit: usize,
    ) -> Result<Vec<Thread>> {
        let (tool, what) = if pulls {
            ("github_prs", "pulls")
        } else {
            ("github_issues", "issues")
        };
        let v = self.json(
            tool,
            Some(r),
            &format!(
                "/repos/{r}/{what}?per_page={}&state={}",
                limit.clamp(1, 100),
                escape_value(state)
            ),
        )?;
        Ok(v.as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            // GitHub lists pull requests among issues.
            .filter(|i| pulls || i["pull_request"].is_null())
            .map(Hub::thread)
            .collect())
    }

    /// One issue or pull request with its first 100 replies.
    pub fn read_thread(&self, r: &RepoName, pulls: bool, number: u64) -> Result<Thread> {
        let (tool, what) = if pulls {
            ("github_prs", "pulls")
        } else {
            ("github_issues", "issues")
        };
        let v = self.json(tool, Some(r), &format!("/repos/{r}/{what}/{number}"))?;
        let mut t = Hub::thread(&v);
        let c = self.json(
            tool,
            Some(r),
            &format!("/repos/{r}/issues/{number}/comments?per_page=100"),
        )?;
        t.comments = c
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|c| (text(&c["user"]["login"]), text(&c["body"])))
                    .collect()
            })
            .unwrap_or_default();
        Ok(t)
    }

    /// What a pull request changes, as a patch.
    pub fn pull_diff(&self, r: &RepoName, number: u64) -> Result<String> {
        let token = self.token_for(r)?;
        let b = self.get(
            "github_prs",
            &format!("{API}/repos/{r}/pulls/{number}"),
            token,
            "application/vnd.github.diff",
            16 << 20,
        )?;
        Ok(crate::web::clean_text(&String::from_utf8_lossy(&b.body)))
    }

    /// Releases, newest first.
    pub fn releases(&self, r: &RepoName, limit: usize) -> Result<Vec<Release>> {
        let v = self.json(
            "github_releases",
            Some(r),
            &format!("/repos/{r}/releases?per_page={}", limit.clamp(1, 100)),
        )?;
        Ok(v.as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .map(|v| Release {
                tag: text(&v["tag_name"]),
                name: text(&v["name"]),
                published_at: text(&v["published_at"]),
                files: v["assets"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|f| {
                                (
                                    text(&f["name"]),
                                    f["size"].as_u64().unwrap_or(0),
                                    text(&f["browser_download_url"]),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            })
            .collect())
    }

    /// Asks Git LFS where large files are.
    pub(crate) fn lfs_batch(
        &self,
        repo: &RepoName,
        signed_in: bool,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        const LFS: &str = "application/vnd.git-lfs+json";
        let token = self.token_for(repo)?.filter(|_| signed_in);
        let mut headers = vec![
            ("accept", LFS.to_string()),
            ("content-type", LFS.to_string()),
        ];
        if let Some(t) = token {
            let h = t.basic();
            let v = h.split_once(": ").map_or("", |(_, v)| v).to_string();
            headers.push(("authorization", v));
        }
        let r = self.out.fetch(
            "github_lfs",
            &format!("https://github.com/{repo}.git/info/lfs/objects/batch"),
            &Req {
                headers,
                body: Some(body.to_string().into_bytes()),
                ..Req::default()
            },
            &mut |u| {
                if u.host != "github.com" || u.port != 443 {
                    return Err("not github.com".into());
                }
                self.out
                    .access
                    .as_ref()
                    .map_or(Ok(()), |a| a.not_denied(&u.host))
            },
        )?;
        let r = self.answer(r)?;
        serde_json::from_slice(&r.body).map_err(|_| {
            GithubError::Answer("GitHub's answer about large files could not be read".into())
        })
    }

    // ---- signing in ----

    /// Refuses an agent the sign-in.
    pub fn person_only(&self) -> Result<()> {
        self.person_only_for("signing in and out is a person's step, not an agent's")
    }

    /// Refuses an agent, saying why.
    fn person_only_for(&self, why: &str) -> Result<()> {
        if self.out.by.agent.is_some() {
            return Err(GithubError::Refused(why.into()));
        }
        Ok(())
    }

    /// Signs in with a token the person made, after GitHub accepted it.
    pub fn sign_in_with(&mut self, raw: &str) -> Result<(String, PathBuf)> {
        self.person_only()?;
        let t = Token::parse(raw)?;
        self.token = Some(t.clone());
        let who = self.whoami()?;
        let path = save(&Stored::Token {
            token: t.0.clone(),
            expires: None,
            refresh: None,
            client: None,
        })?;
        Ok((who, path))
    }

    /// Signs in through the `gh` program's own sign-in.
    pub fn sign_in_with_gh(&mut self) -> Result<(String, PathBuf)> {
        self.person_only()?;
        self.token = Some(from_gh()?);
        let who = self.whoami()?;
        Ok((who, save(&Stored::Gh)?))
    }

    fn post(&self, url: &str, form: &str) -> Result<serde_json::Value> {
        let r = self.out.fetch(
            "github_login",
            url,
            &Req {
                headers: vec![
                    ("accept", "application/json".into()),
                    ("content-type", "application/x-www-form-urlencoded".into()),
                ],
                body: Some(form.as_bytes().to_vec()),
                limit: 1 << 20,
                ..Req::default()
            },
            &mut |u| {
                if u.host == "github.com" && u.port == 443 {
                    Ok(())
                } else {
                    Err("not github.com".into())
                }
            },
        )?;
        serde_json::from_slice(&r.body).map_err(|_| {
            GithubError::Answer(format!(
                "GitHub answered with status {} to the sign-in",
                r.status
            ))
        })
    }

    /// Signs in through the browser (GitHub's device flow). `show` is given
    /// the page to open and the code to type there; this then waits.
    pub fn sign_in_browser(
        &mut self,
        client: &str,
        show: &mut dyn FnMut(&str, &str),
    ) -> Result<(String, PathBuf)> {
        self.person_only()?;
        if client.is_empty()
            || !client
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.')
        {
            return Err(GithubError::Usage(format!(
                "{CLIENT_VAR} is not a client id"
            )));
        }
        let v = self.post(
            "https://github.com/login/device/code",
            &format!("client_id={client}"),
        )?;
        let said = |v: &serde_json::Value| {
            let m = v["error_description"].as_str().or(v["error"].as_str());
            GithubError::Answer(format!(
                "GitHub refused the sign-in: {}",
                access::clean_line(m.unwrap_or("no reason given"))
            ))
        };
        let (Some(device), Some(code), Some(page)) = (
            v["device_code"].as_str(),
            v["user_code"].as_str(),
            v["verification_uri"].as_str(),
        ) else {
            return Err(said(&v));
        };
        if page != "https://github.com/login/device" {
            return Err(GithubError::Refused(
                "the sign-in page GitHub named is not on github.com".into(),
            ));
        }
        show(page, &access::clean_line(code));
        let mut wait = v["interval"].as_u64().unwrap_or(5).clamp(1, 60);
        let end = now() + v["expires_in"].as_u64().unwrap_or(900).min(1800);
        let form = format!(
            "client_id={client}&device_code={}&grant_type=urn:ietf:params:oauth:grant-type:device_code",
            escape_value(device)
        );
        while now() < end {
            std::thread::sleep(Duration::from_secs(wait));
            let v = self.post("https://github.com/login/oauth/access_token", &form)?;
            match v["error"].as_str() {
                Some("authorization_pending") => {}
                Some("slow_down") => wait += 5,
                Some(_) => return Err(said(&v)),
                None => {
                    self.token = Some(self.keep(client, &v)?);
                    return Ok((self.whoami()?, token_path()?));
                }
            }
        }
        Err(GithubError::Answer(
            "the code ran out before you used it; run `sc github login` again".into(),
        ))
    }

    fn keep(&self, client: &str, v: &serde_json::Value) -> Result<Token> {
        let t = Token::parse(v["access_token"].as_str().unwrap_or(""))
            .map_err(|_| GithubError::Answer("GitHub's sign-in held no token".into()))?;
        save(&Stored::Token {
            token: t.0.clone(),
            expires: v["expires_in"].as_u64().map(|s| now() + s),
            refresh: v["refresh_token"].as_str().map(str::to_string),
            client: Some(client.into()),
        })?;
        Ok(t)
    }

    fn renew(&self, client: &str, refresh: &str) -> Result<Token> {
        let v = self.post(
            "https://github.com/login/oauth/access_token",
            &format!(
                "client_id={client}&grant_type=refresh_token&refresh_token={}",
                escape_value(refresh)
            ),
        )?;
        if v["access_token"].is_string() {
            return self.keep(client, &v);
        }
        Err(GithubError::Answer(
            "your GitHub sign-in has expired; run `sc github login`".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t160_only_real_repository_names_pass() {
        for (t, path, rp) in [
            ("o/r", "", None),
            ("o/r/", "", None),
            ("o/r.git", "", None),
            ("o/r/src/a b", "src/a b", None),
            ("https://github.com/o/r", "", None),
            ("https://github.com/o/r.git", "", None),
            (
                "https://github.com/o/r/tree/main/src/x",
                "",
                Some("main/src/x"),
            ),
            (
                "https://github.com/o/r/blob/a%2Fb/x%20y?plain=1#L3",
                "",
                Some("a/b/x y"),
            ),
            ("github.com/o/r", "", None),
            ("git@github.com:o/r.git", "", None),
        ] {
            let s = Spec::parse(t).unwrap_or_else(|e| panic!("{t}: {e}"));
            assert_eq!(s.repo.to_string(), "o/r", "{t}");
            assert_eq!(
                (s.path.as_str(), s.ref_and_path.as_deref()),
                (path, rp),
                "{t}"
            );
        }
        for t in [
            "",
            "o",
            "o/",
            "/r",
            "../r",
            "o/..",
            "o/.",
            "-o/r",
            "o r/x",
            "o/r r",
            "https://evil.example/o/r",
            "https://github.com.evil.example/o/r",
            "https://github.com@evil.example/o/r",
            "http://github.com/o/r",
            "ssh://github.com/o/r",
            "https://github.com/o/r/issues/3",
            "https://github.com/o/r/tree/%zz",
            "--upload-pack=x/r",
        ] {
            assert!(Spec::parse(t).is_err(), "{t:?}");
        }
    }

    #[test]
    fn t161_a_token_does_not_show() {
        let t = Token::parse("abcdefghijklmnopqrstuvwxyz").unwrap();
        assert!(!format!("{t:?}").contains("abcdef"));
        assert!(Token::parse("short").is_err());
        assert!(Token::parse("abcdefghijklmnopqrst\nInjected: header").is_err());
    }

    #[test]
    fn base64_matches_known_values() {
        for (a, b) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(a.as_bytes()), b);
        }
    }

    #[test]
    fn paths_cannot_leave_the_repository() {
        for p in ["../x", "a/../../x", "a/./b", "a\nb"] {
            assert!(check_path(p).is_err(), "{p:?}");
        }
        assert_eq!(escape("a b/ü?#"), "a%20b/%C3%BC%3F%23");
        assert_eq!(escape_value("a/b&c"), "a%2Fb%26c");
    }
}
