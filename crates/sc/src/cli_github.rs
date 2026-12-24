//! `sc github`, `sc origins` and `sc web save` (docs/outside.md). Exit
//! codes: 0 ok, 1 refused or needs a person (a file in the way, a conflict,
//! a licence to look at), 2 usage, setup or network trouble.

use crate::cli_outside::outside;
use crate::cli_repo::{SecretArgs, Who};
use clap::{Subcommand, ValueEnum};
use sc::access;
use sc::github::{self, Hub, Kind, RepoName, Spec, link};
use sc::origin::{self, GetOpts, Got};
use sc::repo::Repo;
use sc::web::for_agent;
use serde_json::json;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, ValueEnum)]
pub enum SearchKind {
    Repos,
    Code,
    Issues,
}

#[derive(clap::Args)]
pub struct Pick {
    /// Branch, tag or full commit id (default: the default branch).
    #[arg(long = "ref")]
    reference: Option<String>,
}

impl Pick {
    pub fn at(r: Option<&str>) -> Pick {
        Pick {
            reference: r.map(String::from),
        }
    }
}

#[derive(Subcommand)]
pub enum GithubCmd {
    /// Sign in, for private repositories, code search and higher limits.
    /// Default: through the browser.
    Login {
        /// Use the sign-in the `gh` program already has.
        #[arg(long, conflicts_with = "with_token")]
        gh: bool,
        /// Read a token from standard input (never type one as an argument).
        #[arg(long)]
        with_token: bool,
    },
    /// Forget the sign-in on this computer.
    Logout,
    /// Whether you are signed in, and what this repository follows.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// About a repository: what it is, its licence, size and branches.
    View {
        repo: String,
        #[arg(long)]
        json: bool,
    },
    /// List a folder: OWNER/NAME[/PATH].
    Ls {
        place: String,
        #[command(flatten)]
        pick: Pick,
        #[arg(long)]
        json: bool,
    },
    /// Print a file: OWNER/NAME/PATH.
    Cat {
        place: String,
        #[command(flatten)]
        pick: Pick,
    },
    /// Search GitHub.
    Search {
        query: String,
        #[arg(long, value_enum, default_value = "repos")]
        kind: SearchKind,
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Issues of a repository, or one with its replies.
    Issues {
        repo: String,
        number: Option<u64>,
        /// open, closed or all.
        #[arg(long, default_value = "open")]
        state: String,
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Pull requests of a repository, or one with its replies.
    Prs {
        repo: String,
        number: Option<u64>,
        /// The changes of pull request NUMBER, as a patch.
        #[arg(long, requires = "number")]
        diff: bool,
        /// open, closed or all.
        #[arg(long, default_value = "open")]
        state: String,
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Releases and the addresses of their files (`sc web save` gets one).
    Releases {
        repo: String,
        #[arg(short = 'n', long, default_value_t = 10)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Bring files into this repository: a whole repository or a part, as
    /// OWNER/NAME, OWNER/NAME/PATH or an address copied from GitHub. No
    /// history comes along; where they came from and their licence are kept.
    Get {
        source: String,
        /// Folder to put them in (default: named like the source).
        dest: Option<String>,
        #[command(flatten)]
        pick: Pick,
        /// Only files matching this pattern (repeat for more).
        #[arg(long)]
        include: Vec<String>,
        /// Not files matching this pattern (repeat for more).
        #[arg(long)]
        exclude: Vec<String>,
        /// Also files that tell agents and editors what to do (AGENTS.md,
        /// .claude, .vscode...). They will steer the agents that work here.
        #[arg(long)]
        with_agent_files: bool,
        /// Replace files that are already there.
        #[arg(long)]
        force: bool,
        /// Show what would come in and write nothing.
        #[arg(long)]
        dry_run: bool,
        /// Refuse more than this many megabytes.
        #[arg(long, default_value_t = origin::DEFAULT_MAX >> 20)]
        max_mb: u64,
        #[arg(long)]
        json: bool,
    },
    /// Make a new repository from one on GitHub, with its history, that
    /// keeps following it (`sc github pull`).
    Clone {
        repo: String,
        dir: Option<PathBuf>,
        /// Branch to follow (repeat for more; default: the default branch).
        #[arg(long = "branch")]
        branches: Vec<String>,
        /// Follow every branch.
        #[arg(long, conflicts_with = "branches")]
        all_branches: bool,
        /// For a repository that is private on GitHub: its files are still
        /// public here where the rules in .sc-visibility say so.
        #[arg(long)]
        as_marked: bool,
        #[arg(long)]
        skip_private: bool,
        #[arg(long, default_value_t = link::DEFAULT_MAX >> 20)]
        max_mb: u64,
        #[command(flatten)]
        answer: SecretArgs,
        #[arg(long)]
        json: bool,
    },
    /// Make this repository follow one on GitHub.
    Connect {
        repo: String,
        #[arg(long = "branch")]
        branches: Vec<String>,
        #[arg(long, conflicts_with = "branches")]
        all_branches: bool,
        /// For a repository that is private on GitHub: its files are still
        /// public here where the rules in .sc-visibility say so.
        #[arg(long)]
        as_marked: bool,
    },
    /// Bring in what is new on GitHub and merge it into the current branch.
    Pull {
        /// Bring GitHub's branches in as `github/...` and merge nothing.
        #[arg(long)]
        no_merge: bool,
        /// GitHub rewrote its history and dropped commits you have: keep them
        /// and join the two.
        #[arg(long, conflicts_with_all = ["no_merge", "take_github"])]
        join: bool,
        /// GitHub rewrote its history and dropped commits you have: go on from
        /// GitHub's. Yours is kept on a `backup/...` branch.
        #[arg(long, conflicts_with = "no_merge")]
        take_github: bool,
        #[arg(long)]
        skip_private: bool,
        #[arg(long, default_value_t = link::DEFAULT_MAX >> 20)]
        max_mb: u64,
        /// A person agrees that this lets everyone read what the rules here
        /// kept closed.
        #[arg(long)]
        allow_exposure: bool,
        #[command(flatten)]
        answer: SecretArgs,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum OriginsCmd {
    /// Every import here: where it came from, its licence, what you edited
    /// (the default).
    List {
        #[arg(long)]
        json: bool,
    },
    /// Exit 1 if an import has a licence a person should look at, or files
    /// missing.
    Check {
        #[arg(long)]
        json: bool,
    },
    /// Bring imports from GitHub up to date, keeping your edits.
    Update {
        /// The folder or file to update (default: all).
        path: Option<String>,
        #[command(flatten)]
        pick: Pick,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value_t = origin::DEFAULT_MAX >> 20)]
        max_mb: u64,
        #[arg(long)]
        json: bool,
    },
    /// Write the credits a product owes, licence texts included.
    Credits {
        /// Write here instead of printing.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

type Res = Result<ExitCode, Box<dyn std::error::Error>>;

pub fn plain_repo(text: &str) -> Result<RepoName, Box<dyn std::error::Error>> {
    let s = Spec::parse(text)?;
    if !s.path.is_empty() || s.ref_and_path.is_some() {
        return Err(format!("{text:?} names a place inside a repository; give OWNER/NAME").into());
    }
    Ok(s.repo)
}

/// Splits a pasted `/tree/` address for the API, which takes the branch
/// apart from the path. Only branch names without `/` can be told apart
/// without asking, which is nearly all of them.
pub fn api_place(
    s: Spec,
    pick: &Pick,
) -> Result<(RepoName, String, Option<String>), Box<dyn std::error::Error>> {
    match (s.ref_and_path, &pick.reference) {
        (None, r) => Ok((s.repo, s.path, r.clone())),
        (Some(b), None) => {
            let (r, p) = b.split_once('/').unwrap_or((&b, ""));
            Ok((s.repo, p.to_string(), Some(r.to_string())))
        }
        (Some(b), Some(r)) => {
            let p = b
                .strip_prefix(r.as_str())
                .ok_or("the address names another branch than --ref")?;
            Ok((
                s.repo,
                p.trim_start_matches('/').to_string(),
                Some(r.clone()),
            ))
        }
    }
}

/// Prints other people's words: marked for an agent, plain for a person.
fn show(hub: &Hub, source: &str, text: &str) {
    if hub.outside().access.is_some() {
        println!("{}", for_agent(source, text));
    } else {
        println!("{text}");
    }
}

fn here() -> Result<Repo, Box<dyn std::error::Error>> {
    Ok(Repo::discover(&std::env::current_dir()?)?)
}

/// Megabytes as bytes.
fn mb(n: u64) -> u64 {
    n.saturating_mul(1 << 20)
}

pub fn threads_text(list: &[github::Thread]) -> String {
    let mut s = String::new();
    for t in list {
        let labels = if t.labels.is_empty() {
            String::new()
        } else {
            format!("  [{}]", t.labels.join(", "))
        };
        s.push_str(&format!(
            "#{:<6} {:<7} {}  ({}){labels}\n",
            t.number,
            t.state,
            access::clean_line(&t.title),
            t.author
        ));
        if !t.comments.is_empty() || list.len() == 1 {
            s.push_str(&format!("\n{}\n", t.body));
            for (who, what) in &t.comments {
                s.push_str(&format!("\n{who} replied:\n{what}\n"));
            }
        }
    }
    if s.is_empty() {
        s.push_str("none");
    }
    s.trim_end().to_string()
}

/// A list of issues, without what they say.
pub fn thread_list(v: &[github::Thread]) -> String {
    if v.is_empty() {
        return "none".into();
    }
    v.iter()
        .map(|t| {
            threads_text(&[github::Thread {
                body: String::new(),
                ..t.clone()
            }])
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn info_text(i: &github::RepoInfo) -> String {
    format!(
        "{}{}{}\n{}\nLicence: {}\nDefault branch: {}\nSize: {} MB with history\nStars: {}\nLast push: {}{}",
        i.name,
        if i.private { " (private)" } else { "" },
        if i.archived {
            " (archived: no longer worked on)"
        } else {
            ""
        },
        i.description,
        i.license.as_deref().unwrap_or("none GitHub recognises"),
        i.default_branch,
        i.size_kb.div_ceil(1024),
        i.stars,
        i.pushed_at,
        if i.topics.is_empty() {
            String::new()
        } else {
            format!("\nTopics: {}", i.topics.join(", "))
        }
    )
}

pub fn items_text(v: &[github::Item]) -> String {
    v.iter()
        .map(|i| match i.kind.as_str() {
            "dir" => format!("{:>10}  {}/", "", i.path),
            "file" => format!("{:>10}  {}", i.size, i.path),
            k => format!("{k:>10}  {}", i.path),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn hits_text(v: &[github::Hit]) -> String {
    if v.is_empty() {
        return "nothing found".into();
    }
    v.iter()
        .map(|h| format!("{}\n    {}\n    {}", h.name, h.about, h.url))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn releases_text(v: &[github::Release]) -> String {
    if v.is_empty() {
        return "no releases".into();
    }
    let mut s = String::new();
    for r in v {
        s.push_str(&format!("{}  {}  {}\n", r.tag, r.published_at, r.name));
        for (n, size, url) in &r.files {
            s.push_str(&format!("    {n} ({size} bytes)  {url}\n"));
        }
    }
    s.trim_end().to_string()
}

/// What an import did, in words.
pub fn got_text(g: &Got) -> String {
    // Names come from the source: one line each, whatever they hold.
    let clean = access::clean_line;
    let names = |l: &[String]| l.iter().map(|n| clean(n)).collect::<Vec<_>>().join(", ");
    let mut s = String::new();
    if g.up_to_date {
        return format!("{} is up to date", clean(&g.record));
    }
    if let Some(e) = &g.error {
        return format!("{}: NOT UPDATED: {}", clean(&g.record), clean(e));
    }
    let would = if g.dry_run { "would bring" } else { "brought" };
    s.push_str(&format!(
        "{would} in {} file(s), {} KB, from {}\n",
        g.written.len() + g.merged.len(),
        g.bytes.div_ceil(1024),
        clean(&g.url)
    ));
    if !g.commit.is_empty() {
        s.push_str(&format!("commit {}\n", g.commit));
    }
    for w in g.written.iter().take(20) {
        s.push_str(&format!("  {}\n", clean(w)));
    }
    if g.written.len() > 20 {
        s.push_str(&format!("  and {} more\n", g.written.len() - 20));
    }
    if g.unchanged > 0 {
        s.push_str(&format!("{} file(s) here already match\n", g.unchanged));
    }
    for (what, list) in [
        ("joined with your edits", &g.merged),
        ("removed, gone at the source", &g.removed),
        ("NEEDS YOU, both sides changed", &g.conflicts),
    ] {
        if !list.is_empty() {
            s.push_str(&format!("{what}: {}\n", names(list)));
        }
    }
    let (few, more) = g.skipped.split_at(g.skipped.len().min(20));
    for k in few {
        s.push_str(&format!("left out {}: {}\n", clean(&k.path), clean(&k.why)));
    }
    if !more.is_empty() {
        s.push_str(&format!("left out {} more (see the record)\n", more.len()));
    }
    s.push_str(&format!(
        "licence: {}\n",
        g.license.as_deref().unwrap_or("NONE FOUND")
    ));
    for w in &g.warnings {
        s.push_str(&format!("look at this: {}\n", clean(w)));
    }
    if let Some(c) = &g.concern {
        s.push_str(&format!("before you ship this: {}\n", clean(c)));
    }
    if !g.dry_run {
        s.push_str(&format!("where they came from is in {}", clean(&g.record)));
    }
    s.trim_end().to_string()
}

fn finish_got(g: &Got, json: bool, agent: bool) -> Res {
    if json {
        println!("{}", serde_json::to_string(g)?);
    } else {
        say_got(g, agent);
    }
    Ok(ExitCode::from(u8::from(!g.conflicts.is_empty())))
}

fn say_got(g: &Got, agent: bool) {
    let t = got_text(g);
    if agent {
        println!("{}", for_agent("an import", &t));
    } else {
        println!("{t}");
    }
}

fn pulled(p: &link::Pulled, json: bool, agent: bool, cloned: Option<&std::path::Path>) -> Res {
    if json {
        println!("{}", serde_json::to_string(p)?);
    } else {
        let t = pulled_text(p, cloned);
        if agent {
            println!("{}", for_agent("a pull from GitHub", &t));
        } else {
            println!("{t}");
        }
    }
    Ok(ExitCode::from(u8::from(
        p.merged.as_deref() == Some("conflicts") || p.not_merged.is_some(),
    )))
}

/// What a pull or clone did, in words. Branches and files have names that
/// GitHub's side chose.
pub fn pulled_text(p: &link::Pulled, cloned: Option<&std::path::Path>) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut line = |s: String| lines.push(s);
    let clean = |l: &[String]| {
        l.iter()
            .map(|n| access::clean_line(n))
            .collect::<Vec<_>>()
            .join(", ")
    };
    line(format!(
        "{} new commit(s) from {} ({})",
        p.import.commits,
        p.repo,
        clean(&p.branches)
    ));
    if let Some(d) = cloned {
        line(format!(
            "your copy is in {}, on branch {}; `sc github pull` brings in what is new later",
            d.display(),
            p.branch
        ));
    } else if p.first {
        line(format!(
            "you are on {}, a branch of your own that starts where GitHub's is",
            p.branch
        ));
    }
    if p.first {
        if !p.public {
            line("its files are private here, as on GitHub".to_string());
        } else {
            line("its files are marked public here, as on GitHub. Private work goes under a `private` line in .sc-visibility".to_string());
        }
    }
    if p.other_branches > 0 && cloned.is_some() {
        line(format!(
            "{} other branch(es) left out; --branch or --all-branches brings them",
            p.other_branches
        ));
    }
    for b in p
        .import
        .branches
        .iter()
        .filter(|b| b.outcome == "rewritten")
    {
        line(format!(
            "GitHub's history was rewritten: {} now follows the new one",
            b.name
        ));
    }
    for b in &p.import.kept {
        line(format!(
            "commits that did not come from GitHub stood on a branch that follows it; they are kept on {b}"
        ));
    }
    match p.merged.as_deref() {
        Some("conflicts") => line(format!(
            "{} and GitHub's version changed the same lines: see `sc conflicts`, then `sc commit`",
            p.branch
        )),
        Some(m) => line(format!("{}: {m}", p.branch)),
        None if p.not_merged.is_some() => line(format!(
            "{} stays as it was: {}",
            p.branch,
            access::clean_line(p.not_merged.as_deref().unwrap_or_default())
        )),
        None if p.note.is_some() => line(access::clean_line(p.note.as_deref().unwrap_or_default())),
        None if !p.first => line(format!(
            "nothing merged into {}; `sc merge github/...` does",
            p.branch
        )),
        None => {}
    }
    for (what, list) in [
        ("symbolic links, not imported", &p.import.symlinks),
        ("submodules, not imported", &p.import.submodules),
        ("never stored", &p.import.never),
        ("private, left out", &p.import.private_skipped),
        ("look at these (scanner warning)", &p.import.review),
        ("gone on GitHub, what came in stays", &p.gone_branches),
        (
            "left out, their names cannot be used here",
            &p.unusable_branches,
        ),
        (
            "large files (Git LFS), here as pointers only; `sc github get` brings them whole",
            &p.large_files,
        ),
    ] {
        if !list.is_empty() {
            let more = list.len().saturating_sub(10);
            let tail = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            line(format!(
                "{what}: {}{tail}",
                list.iter()
                    .take(10)
                    .map(|n| access::clean_line(n))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    lines.join("\n")
}

pub fn github(cmd: GithubCmd, who: &Who) -> Res {
    let mut hub = match &cmd {
        // A damaged or expired sign-in must not stop its replacement.
        GithubCmd::Login { .. } | GithubCmd::Logout => Hub::signed_out(outside(who)?),
        _ => Hub::new(outside(who)?)?,
    };
    match cmd {
        GithubCmd::Login { gh, with_token } => {
            let (who, path) = if gh {
                hub.sign_in_with_gh()?
            } else if with_token {
                let mut t = String::new();
                std::io::stdin().take(4096).read_to_string(&mut t)?;
                let r = hub.sign_in_with(&t);
                zeroize::Zeroize::zeroize(&mut t);
                r?
            } else {
                let client = std::env::var(github::CLIENT_VAR).unwrap_or_default();
                if client.is_empty() {
                    return Err(format!(
                        "signing in through the browser needs a GitHub app that is not registered yet ({} is not set; docs/outside.md says how). Two ways work today: `sc github login --gh` if you use the `gh` program, or `sc github login --with-token` with a token from https://github.com/settings/tokens on standard input",
                        github::CLIENT_VAR
                    )
                    .into());
                }
                hub.sign_in_browser(&client, &mut |page, code| {
                    println!("Open {page} and enter this code: {code}");
                    println!("Waiting for you to finish there...");
                    let _ = std::io::stdout().flush();
                })?
            };
            println!("signed in to GitHub as {who}; kept in {}", path.display());
            println!(
                "agents do not use it unless your access file says `github account` (`sc reach`)"
            );
        }
        GithubCmd::Logout => {
            hub.person_only()?;
            if github::sign_out()? {
                println!(
                    "signed out here. The token itself stays valid until you delete it at https://github.com/settings/tokens or /settings/applications"
                );
            } else {
                println!("you were not signed in");
            }
        }
        GithubCmd::Status { json } => {
            let through = if hub.outside().access.is_none() || hub.signed_in() {
                github::signed_in_through()?
            } else {
                None
            };
            let login = if hub.signed_in() {
                Some(hub.whoami()?)
            } else {
                None
            };
            let follows = match here() {
                Ok(r) => link::read(&r)?,
                Err(_) => None,
            };
            if json {
                println!(
                    "{}",
                    json!({ "signed_in_as": login, "through": through, "follows": follows })
                );
            } else {
                match (login, through) {
                    (Some(l), Some(t)) => println!("signed in as {l}, through {t}"),
                    _ => println!(
                        "not signed in: public repositories only (`sc github login` for more)"
                    ),
                }
                if let Some(l) = follows {
                    let t = format!(
                        "this repository follows {} ({})",
                        l.repo,
                        l.branches
                            .iter()
                            .map(|b| access::clean_line(b))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                    show(&hub, "what this repository follows", &t);
                }
            }
        }
        GithubCmd::View { repo, json } => {
            let r = plain_repo(&repo)?;
            let i = hub.repo(&r)?;
            if json {
                println!("{}", serde_json::to_string(&i)?);
            } else {
                show(&hub, &r.git_url(), &info_text(&i));
            }
        }
        GithubCmd::Ls { place, pick, json } => {
            let (r, p, b) = api_place(Spec::parse(&place)?, &pick)?;
            let v = hub.list(&r, &p, b.as_deref())?;
            if json {
                println!("{}", serde_json::to_string(&v)?);
            } else {
                show(&hub, &r.git_url(), &items_text(&v));
            }
        }
        GithubCmd::Cat { place, pick } => {
            let (r, p, b) = api_place(Spec::parse(&place)?, &pick)?;
            let data = hub.read(&r, &p, b.as_deref(), 64 << 20)?;
            if hub.outside().access.is_some() {
                let t = sc::web::clean_text(&String::from_utf8_lossy(&data));
                println!("{}", for_agent(&format!("{}/{p}", r.git_url()), &t));
            } else {
                std::io::stdout().lock().write_all(&data)?;
            }
        }
        GithubCmd::Search {
            query,
            kind,
            limit,
            json,
        } => {
            let kind = match kind {
                SearchKind::Repos => Kind::Repos,
                SearchKind::Code => Kind::Code,
                SearchKind::Issues => Kind::Issues,
            };
            let v = hub.search(kind, &query, limit)?;
            if json {
                println!("{}", serde_json::to_string(&v)?);
            } else {
                show(&hub, "GitHub search", &hits_text(&v));
            }
        }
        GithubCmd::Issues {
            repo,
            number,
            state,
            limit,
            json,
        } => threads(&hub, &repo, false, number, &state, limit, json)?,
        GithubCmd::Prs {
            repo,
            number,
            diff,
            state,
            limit,
            json,
        } => {
            if let (true, Some(n)) = (diff, number) {
                let r = plain_repo(&repo)?;
                show(
                    &hub,
                    &format!("{}/pull/{n}", r.git_url()),
                    &hub.pull_diff(&r, n)?,
                );
            } else {
                threads(&hub, &repo, true, number, &state, limit, json)?;
            }
        }
        GithubCmd::Releases { repo, limit, json } => {
            let r = plain_repo(&repo)?;
            let v = hub.releases(&r, limit)?;
            if json {
                println!("{}", serde_json::to_string(&v)?);
            } else {
                show(&hub, &r.git_url(), &releases_text(&v));
            }
        }
        GithubCmd::Get {
            source,
            dest,
            pick,
            include,
            exclude,
            with_agent_files,
            force,
            dry_run,
            max_mb,
            json,
        } => {
            let r = here()?;
            let cwd = std::env::current_dir()?;
            let spec = Spec::parse(&source)?;
            let slash = dest.as_deref().is_some_and(|d| d.ends_with(['/', '\\']));
            let name = spec
                .ref_and_path
                .as_deref()
                .unwrap_or(&spec.path)
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .filter(|n| !n.is_empty())
                .unwrap_or(&spec.repo.name)
                .to_string();
            let mut d = origin::from_root(r.root(), &cwd, dest.as_deref().unwrap_or(&name))?;
            if slash && !d.is_empty() {
                d.push('/');
            }
            let g = origin::get(
                &hub,
                r.root(),
                &spec,
                Some(&d),
                &GetOpts {
                    reference: pick.reference,
                    include,
                    exclude,
                    control_files: with_agent_files,
                    force,
                    dry_run,
                    max_bytes: mb(max_mb),
                },
            )?;
            return finish_got(&g, json, hub.outside().access.is_some());
        }
        GithubCmd::Clone {
            repo,
            dir,
            branches,
            all_branches,
            as_marked,
            skip_private,
            max_mb,
            answer,
            json,
        } => {
            let r = plain_repo(&repo)?;
            let dir = dir.unwrap_or_else(|| PathBuf::from(&r.name));
            let v = crate::cli_repo::vault_opt()?;
            let asked = sc::repo::SecretsAsked::default();
            let p = link::clone(
                &hub,
                &dir,
                &r,
                &branches,
                all_branches,
                as_marked,
                &who.by(),
                v.as_ref(),
                &link::PullOpts {
                    no_merge: true,
                    skip_private,
                    max_bytes: mb(max_mb),
                    allow_secrets: answer.allow_secret.clone(),
                    allow_listed: answer.listed(&who.by(), |c, p, l| Some(page_of(&r, c, p, l)))?,
                    asked: asked.clone(),
                    ..Default::default()
                },
            )
            .inspect_err(|_| tell_secrets(&answer, &asked.found(), &r, "sc github clone"))?;
            crate::cli_repo::say_let_in(&asked.let_in(), "the journal");
            return pulled(&p, json, hub.outside().access.is_some(), Some(&dir));
        }
        GithubCmd::Connect {
            repo,
            branches,
            all_branches,
            as_marked,
        } => {
            let (l, _) = link::connect(
                &hub,
                &here()?,
                &plain_repo(&repo)?,
                &branches,
                all_branches,
                as_marked,
            )?;
            println!(
                "this repository now follows {} ({}); `sc github pull` brings it in",
                l.repo,
                l.branches.join(", ")
            );
        }
        GithubCmd::Pull {
            no_merge,
            join,
            take_github,
            skip_private,
            max_mb,
            allow_exposure,
            answer,
            json,
        } => {
            let v = crate::cli_repo::vault_opt()?;
            let mut repo = here()?;
            if allow_exposure {
                repo.confirm_exposure();
            }
            repo.allow_secrets(answer.allow_secret.clone());
            let of = link::read(&repo).ok().flatten();
            let of = of.and_then(|l| plain_repo(&l.repo).ok());
            repo.allow_listed(
                answer.listed(&who.by(), |c, p, l| Some(page_of(of.as_ref()?, c, p, l)))?,
            );
            let p = link::pull(
                &hub,
                &repo,
                &who.by(),
                v.as_ref(),
                &link::PullOpts {
                    no_merge,
                    skip_private,
                    max_bytes: mb(max_mb),
                    join,
                    take_github,
                    ..Default::default()
                },
            )
            .inspect_err(|_| {
                if let Some(of) = &of {
                    tell_secrets(&answer, &repo.secrets_found(), of, "sc github pull");
                }
            })?;
            crate::cli_repo::say_opened(&repo);
            crate::cli_repo::say_let_in(&repo.secrets_let_in(), "the journal");
            return pulled(&p, json, hub.outside().access.is_some(), None);
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// What an import from `repo` was refused for, each with its page there.
fn tell_secrets(
    args: &SecretArgs,
    found: &[sc::repo::LooksSecret],
    repo: &RepoName,
    cmd: &'static str,
) {
    args.tell(found, crate::cli_repo::Hint::Command(cmd), |f| {
        Some(page_of(repo, f.commit.as_deref()?, &f.path, f.line))
    });
}

fn page_of(repo: &RepoName, commit: &str, path: &str, line: usize) -> String {
    format!("{}#L{line}", repo.page(commit, path))
}

fn threads(
    hub: &Hub,
    repo: &str,
    pulls: bool,
    number: Option<u64>,
    state: &str,
    limit: usize,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if !matches!(state, "open" | "closed" | "all") {
        return Err(format!("--state is open, closed or all, not {state:?}").into());
    }
    let r = plain_repo(repo)?;
    let v = match number {
        Some(n) => vec![hub.read_thread(&r, pulls, n)?],
        None => hub.threads(&r, pulls, state, limit)?,
    };
    if json {
        println!("{}", serde_json::to_string(&v)?);
    } else {
        let text = if number.is_some() {
            threads_text(&v)
        } else {
            thread_list(&v)
        };
        show(hub, &r.git_url(), &text);
    }
    Ok(())
}

pub fn web_save(
    url: &str,
    dest: Option<&str>,
    license: Option<&str>,
    force: bool,
    max_mb: u64,
    json: bool,
    who: &Who,
) -> Res {
    let r = here()?;
    let cwd = std::env::current_dir()?;
    let d = match dest {
        Some(d) => {
            let mut p = origin::from_root(r.root(), &cwd, d)?;
            if d.ends_with(['/', '\\']) && !p.is_empty() {
                p.push('/');
            }
            p
        }
        None => {
            let mut p = origin::from_root(r.root(), &cwd, "")?;
            if !p.is_empty() {
                p.push('/');
            }
            p
        }
    };
    let g = origin::save_web(
        &outside(who)?,
        r.root(),
        url,
        Some(&d),
        license,
        &GetOpts {
            force,
            max_bytes: mb(max_mb),
            ..GetOpts::default()
        },
    )?;
    finish_got(&g, json, who.by().agent.is_some())
}

/// The record of the import at `p`, a path from the root.
pub fn record_for(root: &std::path::Path, p: &str) -> Result<String, Box<dyn std::error::Error>> {
    let p = p.trim_end_matches('/');
    let names = if p.is_empty() {
        [origin::RECORD.to_string(), String::new(), String::new()]
    } else {
        [
            p.to_string(),
            format!("{p}/{}", origin::RECORD),
            format!("{p}.{}", origin::RECORD),
        ]
    };
    origin::records(root)?
        .into_iter()
        .find(|a| names.contains(a))
        .ok_or_else(|| format!("{p:?} was not brought in from elsewhere").into())
}

/// Every import, in words.
pub fn origins_text(v: &[origin::Found]) -> String {
    if v.is_empty() {
        return "nothing here was brought in from elsewhere".into();
    }
    v.iter()
        .map(|f| {
            if let Some(e) = &f.error {
                return format!(
                    "{}\n    CANNOT BE READ: {}",
                    f.record,
                    access::clean_line(e)
                );
            }
            format!(
                "{}\n    from {}\n    {} file(s), licence {}{}",
                f.record,
                access::clean_line(&f.origin.url),
                f.origin.files.len(),
                access::clean_line(
                    f.origin
                        .license
                        .as_ref()
                        .map_or("none found", |l| l.spdx.as_str())
                ),
                match (f.edited.len(), f.missing.len()) {
                    (0, 0) => ", none edited here".into(),
                    (e, 0) => format!(", {e} edited here"),
                    (e, m) => format!(", {e} edited here, {m} missing"),
                }
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn origins(cmd: Option<OriginsCmd>, who: &Who) -> Res {
    let r = here()?;
    // The records hold names and addresses that the sources chose.
    let say = |text: &str| {
        if who.by().agent.is_some() {
            println!("{}", for_agent("the records of imports", text));
        } else {
            println!("{text}");
        }
    };
    match cmd.unwrap_or(OriginsCmd::List { json: false }) {
        OriginsCmd::List { json } => {
            let v = origin::list(r.root())?;
            if json {
                println!("{}", serde_json::to_string(&v)?);
            } else {
                say(&origins_text(&v));
            }
            return Ok(ExitCode::from(u8::from(
                v.iter().any(|f| f.error.is_some()),
            )));
        }
        OriginsCmd::Check { json } => {
            let v = origin::list(r.root())?;
            let bad: Vec<_> = v
                .iter()
                .filter(|f| f.concern.is_some() || !f.missing.is_empty() || f.error.is_some())
                .collect();
            if json {
                println!("{}", json!({ "ok": bad.is_empty(), "problems": bad }));
            } else {
                let mut lines = Vec::new();
                for f in &bad {
                    if let Some(c) = f.concern.as_ref().or(f.error.as_ref()) {
                        lines.push(format!("{}: {}", f.record, access::clean_line(c)));
                    }
                    if !f.missing.is_empty() {
                        lines.push(format!(
                            "{}: missing {}",
                            f.record,
                            access::clean_line(&f.missing.join(", "))
                        ));
                    }
                }
                lines.push(format!(
                    "{} import(s), {} need a person to look",
                    v.len(),
                    bad.len()
                ));
                say(&lines.join("\n"));
            }
            return Ok(ExitCode::from(u8::from(!bad.is_empty())));
        }
        OriginsCmd::Update {
            path,
            pick,
            dry_run,
            max_mb,
            json,
        } => {
            let hub = Hub::new(outside(who)?)?;
            let chosen: Vec<String> = match &path {
                Some(p) => {
                    let p = origin::from_root(r.root(), &std::env::current_dir()?, p)?;
                    vec![record_for(r.root(), &p)?]
                }
                None if pick.reference.is_some() => {
                    return Err("--ref needs the folder or file to update".into());
                }
                None => {
                    // Files saved from the web have nothing to follow. A
                    // record that cannot be read is tried, so it is told.
                    origin::list(r.root())?
                        .into_iter()
                        .filter(|f| f.origin.source == "github" || f.error.is_some())
                        .map(|f| f.record)
                        .collect()
                }
            };
            let mut done = Vec::new();
            let mut code = 0;
            for rec in chosen {
                let g = match origin::update(
                    &hub,
                    r.root(),
                    &rec,
                    &GetOpts {
                        reference: pick.reference.clone(),
                        dry_run,
                        max_bytes: mb(max_mb),
                        ..GetOpts::default()
                    },
                ) {
                    Ok(g) => g,
                    Err(e) if path.is_some() => return Err(e.into()),
                    // The others still get their turn.
                    Err(e) => Got {
                        record: rec,
                        error: Some(e.to_string()),
                        ..Got::default()
                    },
                };
                code |= u8::from(!g.conflicts.is_empty() || g.error.is_some());
                if !json {
                    say_got(&g, hub.outside().access.is_some());
                }
                done.push(g);
            }
            if json {
                println!("{}", serde_json::to_string(&done)?);
            } else if done.is_empty() {
                println!("nothing here came from GitHub");
            }
            return Ok(ExitCode::from(code));
        }
        OriginsCmd::Credits { out } => {
            let v = origin::list(r.root())?;
            let text = origin::credits(&v);
            match out {
                Some(p) => {
                    std::fs::write(&p, text)?;
                    println!(
                        "credits for {} import(s) written to {}",
                        v.len(),
                        p.display()
                    );
                }
                None => say(text.trim_end()),
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
