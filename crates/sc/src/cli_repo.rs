//! `sc` history commands. Each prints text for people, or one JSON document
//! with `--json`. Exit codes: 0 ok, 1 refused for a reason the caller can fix
//! (secret, exposure, conflict, dirty tree, nothing to commit), 2 usage or setup.

use clap::Subcommand;
use sc::access::clean_line;
use sc::remote::{Remote, RemoteError};
use sc::repo::{By, CommitOpts, Listed, LooksSecret, MAX_IN_MEMORY, OPEN_VAULT, Repo, RepoError};
use sc::{config, merge, policy, vault};
use serde_json::json;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Who is acting, from flags or `SC_PERSON`, `SC_AGENT`, `SC_MODEL`.
#[derive(clap::Args, Clone, Default)]
pub struct Who {
    /// Person responsible (default: SC_PERSON, then the OS user name).
    #[arg(long, global = true)]
    person: Option<String>,
    /// Agent making the change (default: SC_AGENT; in what `sc` starts, such as
    /// a check, the agent it was started for).
    #[arg(long, global = true)]
    agent: Option<String>,
    /// The agent's model (default: SC_MODEL).
    #[arg(long, global = true)]
    model: Option<String>,
}

impl Who {
    pub fn by(&self) -> By {
        // Also one that is no text: an agent is not a person for that.
        let env = |k: &str| {
            let v = std::env::var_os(k)?.to_string_lossy().into_owned();
            (!v.trim().is_empty()).then_some(v)
        };
        let clean = |s: String| -> String {
            s.chars()
                .filter(|c| !c.is_control() && !sc::text::is_format_char(*c))
                .take(200)
                .collect()
        };
        By {
            person: self
                .person
                .clone()
                .or_else(|| env("SC_PERSON"))
                .or_else(|| env("USERNAME"))
                .or_else(|| env("USER"))
                .map(clean),
            agent: (self.agent.clone())
                .or_else(|| env("SC_AGENT"))
                .or_else(sc::started::agent)
                .map(clean),
            model: self.model.clone().or_else(|| env("SC_MODEL")).map(clean),
        }
    }
}

/// `sc git ...`: move between Git and SourceControl.
#[derive(Subcommand)]
pub enum GitCmd {
    /// Import the history of the Git repository at SRC into this repository.
    /// Files are classified by each commit's .sc-visibility, or by this
    /// repository's when the commit has none. Refuses public files that look
    /// like secrets anywhere in the history, and unsafe paths. Running it
    /// again imports only new commits; branches only move forward.
    Import {
        src: PathBuf,
        /// Git branch to import (repeat for more; default: every branch).
        #[arg(long = "branch")]
        branches: Vec<String>,
        /// Leave private files out when no vault is configured.
        #[arg(long)]
        skip_private: bool,
        /// A person agrees that this lets everyone read what the rules here
        /// kept closed.
        #[arg(long)]
        allow_exposure: bool,
        #[command(flatten)]
        secrets: SecretArgs,
        #[arg(long)]
        json: bool,
    },
    /// Write branches and their history to the Git repository at DST
    /// (created, bare, if missing). Only public files go out. Commits that
    /// came from Git come out as the same Git commits when all their files
    /// were public. Git refuses to rewrite a branch that moved on.
    Export {
        dst: PathBuf,
        /// Branch to export (repeat for more; default: every branch).
        #[arg(long = "branch")]
        branches: Vec<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum RepoCmd {
    /// Create a repository here (a `.sc` directory) with an empty `main` branch.
    Init {
        #[arg(default_value = ".")]
        root: PathBuf,
        /// No working tree: a shared place to push to and pull from.
        #[arg(long)]
        bare: bool,
    },
    /// Make a working copy of the repository at SRC (a directory, or
    /// sc://host/name on a host you joined with `sc host join`) at DST.
    Clone { src: PathBuf, dst: PathBuf },
    /// Show the remote (a directory or sc://host/name), or set it.
    Remote { path: Option<PathBuf> },
    /// Send a branch to the remote. The remote applies its own rules.
    Push {
        /// Branch (default: current).
        branch: Option<String>,
        /// Remote directory (default: the one set with `sc remote`).
        #[arg(long)]
        to: Option<PathBuf>,
        /// A person agrees that this lets everyone read what the rules here
        /// kept closed.
        #[arg(long)]
        allow_exposure: bool,
        #[command(flatten)]
        secrets: SecretArgs,
        #[arg(long)]
        json: bool,
    },
    /// Send a branch to the remote and merge it into another branch there,
    /// in one step. Built for many agents landing on one branch at once:
    /// the remote merges under its own lock, so nobody races to push. It
    /// refuses (exit 1) anything that needs judgment: a file changed on both
    /// sides, rule or visibility changes, private files, protected branches.
    /// Then merge on your side as usual.
    Land {
        /// Branch to land (default: current).
        branch: Option<String>,
        /// Branch to land it on.
        #[arg(long, default_value = "main")]
        onto: String,
        /// Remote directory (default: the one set with `sc remote`).
        #[arg(long)]
        to: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Branches waiting to land on `main`: each is merged with what is there,
    /// tested like that, and lands only when every check passes. `main`
    /// always works, and nobody merges by hand.
    Queue(crate::cli_queue::QueueArgs),
    /// Lock files (art, audio, levels: anything that cannot be merged) so
    /// nobody else commits a change to them until you unlock. Locks live in
    /// the remote, so every clone sees them. Public files only for now.
    Lock {
        /// Paths from the repository root, `/`-separated.
        #[arg(required = true)]
        paths: Vec<String>,
        /// Why, for others to read.
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long)]
        json: bool,
    },
    /// Unlock files you locked. A person can break someone else's stale
    /// lock with --break and a reason; the break is recorded.
    Unlock {
        #[arg(required = true)]
        paths: Vec<String>,
        /// Break someone else's lock (a person only, never an agent).
        #[arg(long = "break")]
        break_lock: bool,
        /// Why the lock is broken (required with --break).
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show who has locked what; --log for every lock, unlock and break.
    Locks {
        #[arg(long)]
        log: bool,
        #[arg(long)]
        json: bool,
    },
    /// Git bridge: import a Git repository's history, or export to Git.
    #[command(subcommand)]
    Git(GitCmd),
    /// Bring a branch from the remote.
    Pull {
        /// Branch (default: current).
        branch: Option<String>,
        /// Remote directory (default: the one set with `sc remote`).
        #[arg(long)]
        from: Option<PathBuf>,
        /// Both sides moved: take the remote's version here and keep the
        /// local commits on a `backup/...` branch.
        #[arg(long)]
        take_remote: bool,
        /// A person agrees that this lets everyone read what the rules here
        /// kept closed.
        #[arg(long)]
        allow_exposure: bool,
        #[arg(long)]
        json: bool,
    },
    /// What changed since the last commit, by visibility class.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Record the working tree. Refuses public files with secrets, and policy
    /// changes that make files public unless a person confirms.
    Commit {
        #[arg(short, long)]
        message: String,
        /// A person confirms this .sc-visibility change may make files public.
        #[arg(long)]
        allow_exposure: bool,
        /// Leave private files out when no vault is configured.
        #[arg(long)]
        skip_private: bool,
        #[command(flatten)]
        secrets: SecretArgs,
        #[arg(long)]
        json: bool,
    },
    /// History, newest first, with who did each change (agent, model, person).
    Log {
        /// Branch or commit to start from (default: current).
        rev: Option<String>,
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// One commit: who, why, what changed.
    Show {
        #[arg(default_value = "HEAD")]
        rev: String,
        /// Include line diffs of text files. With --json they are each
        /// change's `patch`; `no_patch` says why a file has none: binary,
        /// unreadable, too-large, or too-long (over 1 MiB of patch: read it
        /// without --json).
        #[arg(short, long)]
        patch: bool,
        /// Only this file. Repeat for more.
        #[arg(long = "path", value_name = "FILE")]
        paths: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Line diff: working tree against the last commit, or between two revisions.
    Diff {
        from: Option<String>,
        to: Option<String>,
        /// With --json: the line diffs too, as in `sc show`.
        #[arg(short, long)]
        patch: bool,
        /// Only this file. Repeat for more.
        #[arg(long = "path", value_name = "FILE")]
        paths: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Print one file from a commit.
    Cat { rev: String, path: String },
    /// List branches, create one at the current commit, or remove one.
    ///
    /// Removing takes the name away: the commits stay in the repository, the
    /// journal says where the branch was, and --restore puts it back there.
    /// `main`, the current branch and a protected, frozen or held one stay.
    Branch {
        name: Option<String>,
        /// Remove it.
        #[arg(long, requires = "name", conflicts_with = "restore")]
        remove: bool,
        /// Put a removed one back where it was the last time.
        #[arg(long, requires = "name")]
        restore: bool,
        /// In the shared repository (`sc remote`), a directory or on a host,
        /// and not in this copy.
        #[arg(long)]
        remote: bool,
        /// With --remove: only if it is at this commit (12 characters or
        /// more). With --remote needed when that commit is not here. With
        /// --restore: to where it was when it was removed at this commit.
        #[arg(long, value_name = "COMMIT", requires = "name")]
        at: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Switch the working tree to another branch (refuses with uncommitted changes).
    Switch {
        name: String,
        /// Create the branch first.
        #[arg(short, long)]
        create: bool,
    },
    /// Merge a branch into the current one. Clean merges commit at once.
    Merge {
        #[arg(required_unless_present = "abort")]
        branch: Option<String>,
        /// Abandon a merge with conflicts and restore the files.
        #[arg(long)]
        abort: bool,
        /// Show what the merge would do without changing anything.
        #[arg(long, conflicts_with = "abort")]
        preview: bool,
        /// A person agrees that this lets everyone read what the rules here
        /// kept closed.
        #[arg(long)]
        allow_exposure: bool,
        #[arg(long)]
        json: bool,
    },
    /// Forecast: how each other branch would merge into this one right now,
    /// so collisions show up while they are still cheap to avoid.
    Overlap {
        /// Only this branch.
        branch: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// The conflicts of the merge in progress, as data: each region's base,
    /// ours and theirs, and who changed the file on each side and why.
    Conflicts {
        #[arg(long)]
        json: bool,
    },
    /// Settle one conflicting file by taking ours, theirs or both.
    Resolve {
        path: String,
        /// ours, theirs or both.
        #[arg(long)]
        take: String,
    },
    /// Undo the last move of the current branch. Files are not touched;
    /// running it again redoes.
    Undo {
        /// A person agrees that this lets everyone read what the rules here
        /// kept closed.
        #[arg(long)]
        allow_exposure: bool,
        #[arg(long)]
        json: bool,
    },
    /// Every branch move ever made: the safety net behind `undo`.
    Journal {
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Explain why a path is public, private or never stored.
    Why {
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Who changed a file: each commit with its agent, model and person.
    Who {
        path: String,
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Re-scan every public file in history with today's secret rules.
    Leaks {
        #[arg(long)]
        json: bool,
    },
    /// Check every object and branch for damage.
    Fsck {
        #[arg(long)]
        json: bool,
    },
    /// For Git repositories today: check the files staged for a Git commit.
    /// Blocks secrets in files and key or .env files; warns when a file
    /// .sc-visibility marks private is about to be published in plaintext.
    Guard {
        #[arg(long)]
        json: bool,
    },
    /// Git hooks that run `sc guard` before every Git commit.
    Hook {
        #[command(subcommand)]
        cmd: HookCmd,
    },
    /// Find changes that make tests pass without making the code right:
    /// deleted, skipped or gutted tests, code that detects test runs,
    /// weakened CI. Default: the uncommitted changes.
    Integrity {
        /// Commit or branch to inspect (default: the working tree).
        rev: Option<String>,
        /// Compare from here instead of the commit's parent.
        #[arg(long, requires = "rev")]
        base: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Prove a commit: run the branch's checks on a clean copy of it, then
    /// replay them with the original tests put back. Stores the result
    /// with the commit; with a runner key it is signed.
    Verify {
        /// Commit or branch to check (default: the current commit).
        #[arg(default_value = "HEAD")]
        rev: String,
        /// The branch it is meant for, whose rules name the checks.
        #[arg(long, default_value = "main")]
        into: String,
        /// Sign as this runner (needs --runner-key or SC_RUNNER_KEY_FILE).
        #[arg(long = "as")]
        name: Option<String>,
        /// Runner key file.
        #[arg(long)]
        runner_key: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run the audits and red teams the branch's rules name (`audit` lines in
    /// .sc-governance) on a clean copy of a commit, and list what they find.
    /// Exit 1 when a finding reaches its audit's block level. Not the
    /// journal check: that is `sc audit`. See docs/audits.md.
    Audits {
        /// Commit or branch to audit (default: the current commit).
        #[arg(default_value = "HEAD")]
        rev: String,
        /// The branch it is meant for, whose rules name the audits.
        #[arg(long, default_value = "main")]
        into: String,
        /// Run only this audit.
        #[arg(long)]
        only: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Runner keys: for CI or a person who signs check results (never an agent).
    Runner {
        #[command(subcommand)]
        cmd: ApproverCmd,
    },
    /// Approver keys for people (agents are never given one).
    Approver {
        #[command(subcommand)]
        cmd: ApproverCmd,
    },
    /// Sign your approval of one exact commit (a branch tip) so it may merge
    /// into a protected branch. A new commit needs a new approval.
    Approve {
        /// Branch or commit to approve.
        rev: String,
        /// The branch it may be merged into (default: the current branch).
        #[arg(long)]
        into: Option<String>,
        /// Your name as listed in .sc-governance.
        #[arg(long = "as")]
        name: String,
        /// Your approver key file (default: SC_APPROVER_KEY_FILE).
        #[arg(long)]
        key: Option<PathBuf>,
        /// Allow this change through a freeze window.
        #[arg(long)]
        override_freeze: bool,
        /// Why you approve, or what you checked.
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long)]
        json: bool,
    },
    /// Who owns a path, whether changing it needs approval, and whether agents may.
    Rules {
        path: String,
        /// Check against this branch's rules (default: current branch).
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Verify the journal's hash chain: nothing in it was edited, removed or reordered.
    Audit {
        #[arg(long)]
        json: bool,
    },
    /// Change-management evidence for auditors: every change that landed on a
    /// branch, who made it, approvals and whether they hold. Always JSON.
    Evidence {
        /// Branch (default: current).
        #[arg(long)]
        branch: Option<String>,
        /// Only changes on or after this day (YYYY-MM-DD, UTC).
        #[arg(long)]
        since: Option<String>,
        /// Write to this file instead of standard output.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum HookCmd {
    /// Install a Git pre-commit hook that runs `sc guard` in this Git repository.
    Install {
        /// Replace an existing pre-commit hook.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
pub enum ApproverCmd {
    /// Write a new approver key to PATH (owner-only; never overwrites) and
    /// print the line to add to .sc-governance.
    Keygen {
        path: PathBuf,
        /// Your name, as it will appear in .sc-governance.
        #[arg(long = "as")]
        name: String,
    },
}

pub fn vault_opt() -> Result<Option<vault::Vault>, Box<dyn std::error::Error>> {
    if std::env::var_os(config::VAULT_DIR).is_none() && config::vault_dir().is_err() {
        return Ok(None);
    }
    let dir = config::vault_dir()?;
    let key = config::vault_key_from_env()?;
    Ok(Some(config::remember(vault::Vault::open(&dir, &key)?)?))
}

pub(crate) fn short(id: &str) -> &str {
    &id[..12.min(id.len())]
}

pub(crate) fn time(t: u64) -> String {
    sc::repo::utc_time(t)
}

fn changes_text(changes: &[sc::repo::Change]) {
    for c in changes {
        let mark = match c.change {
            "added" => "A",
            "deleted" => "D",
            "reclassified" => "R",
            _ => "M",
        };
        let class = match c.class {
            policy::Class::Public => "public ",
            policy::Class::Private => "private",
            policy::Class::Never => "never  ",
        };
        println!("  {mark} {class} {}", c.path);
    }
}

type Res = Result<ExitCode, Box<dyn std::error::Error>>;

/// Runs one history command. Repository errors keep their exit code.
pub fn run(cmd: RepoCmd, who: &Who) -> ExitCode {
    match run_inner(cmd, who) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sc: {e}");
            let code = e
                .downcast_ref::<RepoError>()
                .map(RepoError::exit_code)
                .or_else(|| e.downcast_ref::<RemoteError>().map(RemoteError::exit_code))
                .unwrap_or(2);
            ExitCode::from(code)
        }
    }
}

/// A path as typed, from the current directory, as a repository path:
/// `/`-separated, no leading `./` (RL-7). It names the file the operating
/// system would open: an absolute path, one that leaves the repository and
/// comes back (`../repo/a`), and one through a link (inside the repository
/// or out) all give the short form of that file. A path outside the
/// repository keeps its leading `..` (see `outside_repo`).
fn repo_path(r: &Repo, p: &str) -> String {
    let typed = p.replace('\\', "/");
    if typed.is_empty() {
        return typed;
    }
    let (Ok(cwd), Ok(root)) = (
        std::env::current_dir().and_then(std::fs::canonicalize),
        std::fs::canonicalize(r.root()),
    ) else {
        return slash_join(&lexical(Path::new(&typed)));
    };
    let full = physical(&cwd, Path::new(&typed), &mut 0);
    match full.strip_prefix(&root) {
        Ok(rel) => slash_join(rel),
        Err(_) => slash_join(&outside(&root, &full)),
    }
}

/// `p` with `.` dropped and `..` taken back, without reading the disk.
fn lexical(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// `p` from `base` as the file system walks it: each part that exists is
/// resolved, links included, before the next part or `..` is applied, so
/// `link/..` is the link target's parent, not the folder holding the link.
/// A link whose target is not there yet is still followed; after a part
/// that does not exist the rest is taken as written until `..` leads back
/// to a folder that does. `hops` bounds link loops: past 40 links the walk
/// stops following them.
fn physical(base: &Path, p: &Path, hops: &mut u32) -> PathBuf {
    use std::path::Component;
    let mut cur = if p.has_root() {
        PathBuf::new()
    } else {
        base.to_path_buf()
    };
    let mut on_disk = true;
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
                // Back out of folders that do not exist, onto one that
                // does: links after this point are followed again.
                on_disk = on_disk || std::fs::symlink_metadata(&cur).is_ok();
            }
            Component::Prefix(_) | Component::RootDir => cur.push(c.as_os_str()),
            Component::Normal(n) => {
                cur.push(n);
                if !on_disk {
                    continue;
                }
                if let Ok(real) = std::fs::canonicalize(&cur) {
                    cur = real;
                    continue;
                }
                on_disk = false;
                let link =
                    std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink());
                if link && *hops < 40 {
                    *hops += 1;
                    if let Ok(target) = std::fs::read_link(&cur) {
                        let from = cur.parent().map(Path::to_path_buf).unwrap_or_default();
                        cur = physical(&from, &target, hops);
                        // The target can come back out of a folder that
                        // does not exist (`gone/../real`) onto one that
                        // does: links after it are followed again.
                        on_disk = std::fs::symlink_metadata(&cur).is_ok();
                    }
                }
            }
        }
    }
    cur
}

/// Whether a path from `repo_path` lies outside the repository.
fn outside_repo(rel: &str) -> bool {
    let p = Path::new(rel);
    rel == ".." || rel.starts_with("../") || p.has_root() || p.is_absolute()
}

/// The answer `sc why` and `sc rules` give for a path outside the
/// repository: no rule there applies to it, so it has no class.
fn refuse_outside(rel: &str, json: bool) -> Res {
    if json {
        println!("{}", json!({ "path": rel, "outside": true }));
    } else {
        println!("{rel}: outside this repository, so no rule here applies to it");
    }
    Ok(ExitCode::from(2))
}

/// `p`, outside `root`, as a path from `root`: it starts with `..`.
fn outside(root: &Path, p: &Path) -> PathBuf {
    let r: Vec<_> = root.components().collect();
    let q: Vec<_> = p.components().collect();
    let same = r.iter().zip(&q).take_while(|(a, b)| a == b).count();
    if same == 0 {
        return p.to_path_buf();
    }
    let mut out = PathBuf::new();
    for _ in same..r.len() {
        out.push("..");
    }
    for c in &q[same..] {
        out.push(c.as_os_str());
    }
    out
}

fn slash_join(p: &Path) -> String {
    if p.has_root() {
        return p.to_string_lossy().replace('\\', "/");
    }
    p.iter()
        .map(|c| c.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// A host cannot know that a person typed a flag. What it reads is a commit.
const NOT_TO_A_HOST: &str = "nothing was sent: a host takes none of --allow-exposure, --allow-secret, --allow-secrets-in and --list-secrets. A person agrees to a change of .sc-visibility when they commit it (`sc commit --allow-exposure`), and the host reads that from the commit. What looks like a secret does not go to a host this way, whoever says that it is none (docs/host.md)";

/// `p` as the address of a repository on a host, if it is one.
fn host_url(p: &Path) -> Option<String> {
    let s = p.to_string_lossy();
    s.starts_with(sc::remote::SCHEME).then(|| s.into_owned())
}

/// The host that keeps this working copy's shared repository, if one does.
pub(crate) fn host_of(r: &Repo) -> Result<Option<sc::remote::Remote>, sc::remote::RemoteError> {
    r.host_remote()
        .map(|u| sc::remote::Remote::open(&u))
        .transpose()
}

fn here() -> Result<Repo, RepoError> {
    Repo::discover(Path::new("."))
}

/// What a person agreed to with `--allow-exposure`: they may not have been
/// asked first. On stderr, beside the JSON too.
pub(crate) fn say_opened(r: &Repo) {
    for o in r.opened() {
        eprintln!("sc: now public (confirmed): {o}");
    }
}

/// What a person says of places that look like a secret.
#[derive(clap::Args, Clone, Debug, Default)]
pub struct SecretArgs {
    /// A person lets one place through that looks like a secret and is none,
    /// named as the refusal does. The journal keeps it. Once for each.
    #[arg(long, value_name = "COMMIT:PATH:LINE:COLUMN")]
    pub allow_secret: Vec<String>,
    /// The same for every place in FILE, a list that --list-secrets wrote and
    /// a person read through. It names them all and asks for a yes first.
    #[arg(long, value_name = "FILE")]
    pub allow_secrets_in: Option<PathBuf>,
    /// If this is refused for what looks like secrets, write where each is to
    /// FILE (a new one), for a person to read through.
    #[arg(long, value_name = "FILE")]
    pub list_secrets: Option<PathBuf>,
}

/// What to say below a refusal.
pub enum Hint {
    /// It says itself how to go on.
    Said,
    /// The command that takes [`SecretArgs`].
    Command(&'static str),
}

impl SecretArgs {
    /// The list the person gave, once they said yes to what it names. `page`
    /// gives the address of a place in a commit (and file, and line), if it has
    /// one: the list may name no other.
    pub fn listed(
        &self,
        by: &By,
        page: impl Fn(&str, &str, usize) -> Option<String>,
    ) -> Result<Vec<Listed>, RepoError> {
        let Some(p) = &self.allow_secrets_in else {
            return Ok(vec![]);
        };
        let text = std::fs::read_to_string(p)
            .map_err(|e| RepoError::Usage(format!("{}: {e}", p.display())))?;
        let all = sc::repo::read_list(&text).map_err(|line| {
            RepoError::Usage(format!(
                "{}: line {line} is not of a list that --list-secrets wrote",
                p.display()
            ))
        })?;
        for l in all.iter().filter(|l| l.page.is_some()) {
            let mut at = l.name.splitn(4, ':');
            let (id, path, line) = (at.next(), at.next(), at.next());
            let right = id.zip(path).zip(line.and_then(|l| l.parse().ok()));
            if l.page != right.and_then(|((id, path), line)| page(id, path, line)) {
                return Err(RepoError::Usage(format!(
                    "{}: the address beside {} is not that of this place. Somebody changed the list. Write a new one, and look again",
                    p.display(),
                    sc::access::clean_line(&l.name)
                )));
            }
        }
        // An agent is refused for using a list at all.
        if by.agent.is_none() && !all.is_empty() {
            let (mut out, answer) = (std::io::stderr(), std::io::stdin());
            // What a pipe or a file says, nobody typed; and where the names go
            // elsewhere, nobody saw them.
            let seen = answer.is_terminal() && out.is_terminal();
            if !seen || !agrees(&all, &mut out, &mut answer.lock())? {
                return Err(RepoError::Usage(
                    "nothing was let in, as nobody typed yes at a terminal. Run it yourself and answer the question".into(),
                ));
            }
        }
        Ok(all)
    }

    /// Whether anything was given.
    fn any(&self) -> bool {
        !self.allow_secret.is_empty()
            || self.allow_secrets_in.is_some()
            || self.list_secrets.is_some()
    }

    fn give(&self, r: &mut Repo, by: &By) -> Result<(), RepoError> {
        r.allow_secrets(self.allow_secret.clone());
        r.allow_listed(self.listed(by, |_, _, _| None)?);
        Ok(())
    }

    /// After a refusal: writes the list, or says how to get it.
    fn after(&self, e: RepoError, found: &[LooksSecret], hint: Hint) -> RepoError {
        self.tell(found, hint, |_| None);
        e
    }

    /// The same, where each place has a page to look at.
    pub fn tell(
        &self,
        found: &[LooksSecret],
        hint: Hint,
        link: impl Fn(&LooksSecret) -> Option<String>,
    ) {
        if found.is_empty() {
            return;
        }
        // What came in is here, and a merge of it waits. That is a commit's.
        let waits = found.iter().all(|f| f.commit.is_none());
        let hint = match hint {
            Hint::Command(_) if waits => Hint::Command("sc commit"),
            h => h,
        };
        if let Some(p) = &self.list_secrets {
            let cmd = match hint {
                Hint::Said => "sc push",
                Hint::Command(c) => c,
            };
            let list = sc::repo::write_list(found, link);
            let new = std::fs::File::create_new(p);
            match new.and_then(|mut f| std::io::Write::write_all(&mut f, list.as_bytes())) {
                Ok(()) => {
                    eprintln!(
                        "sc: wrote {} place(s) to {}. A person reads it through, then runs `{cmd}` with --allow-secrets-in and that file",
                        found.len(),
                        p.display()
                    );
                    if cmd == "sc git import" {
                        eprintln!(
                            "sc: to look at one that is not in the newest version, run `git show COMMIT:PATH` where it comes from"
                        );
                    }
                }
                Err(e) => eprintln!("sc: the list was not written to {}: {e}", p.display()),
            }
            return;
        }
        let Hint::Command(cmd) = hint else { return };
        const SHOWN: usize = 5;
        for f in found.iter().take(SHOWN) {
            let at = match &f.name {
                Some(n) => n.clone(),
                None => sc::access::clean_line(&f.path),
            };
            eprintln!("sc:   {at} ({})", f.what);
        }
        if found.len() > SHOWN {
            eprintln!("sc:   and {} more place(s)", found.len() - SHOWN);
        }
        eprintln!(
            "sc: if none is a real secret, a person can say so: `{cmd} --list-secrets FILE` writes all of them down to look at, `--allow-secrets-in FILE` says yes to those in it, `--allow-secret NAME` to one"
        );
    }
}

/// A name for a person to compare: as it is when it is plain, and else in
/// quotes with what shows nothing written out. So two that differ look
/// different, and none can pass for what stands around it.
fn shown(name: &str) -> String {
    let plain = |c: char| c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '\\' | '(' | ')' | ',');
    if name.chars().all(plain) {
        return name.into();
    }
    let mut out = String::from("\"");
    let mut last = None;
    for c in name.chars() {
        // A row of spaces could push the rest out of sight.
        let hides = sc::text::is_invisible(c) || c == ' ' && last == Some(' ');
        match hides {
            true => out.extend(c.escape_unicode()),
            false => out.extend(c.escape_debug()),
        }
        last = Some(c);
    }
    out + "\""
}

/// Names every place in the list that is about to be used, and asks for a yes.
/// Somebody can have put another list, as true, where the person's was: what
/// they did not see there they see here, before anything comes in.
fn agrees(
    all: &[Listed],
    out: &mut impl Write,
    answer: &mut impl BufRead,
) -> std::io::Result<bool> {
    let n = all.len();
    let mut ask = format!("sc: this lets in what looks like a secret, at {n} place(s):\n");
    for l in all {
        ask += &format!("sc:   {}", shown(&l.name));
        if let Some(w) = &l.what {
            let kinds: Vec<String> = w.split(", ").map(shown).collect();
            ask += &format!(" ({})", kinds.join(", "));
        }
        if let Some(o) = &l.same_as {
            ask += &format!(", the same as {}", shown(o));
        } else if let Some(p) = &l.page {
            ask += &format!("\nsc:     {}", shown(p));
        }
        ask.push('\n');
    }
    ask += &format!(
        "sc: are these {n} the ones you looked at, and none is a real secret? Type yes to let all {n} in: "
    );
    out.write_all(ask.as_bytes())?;
    out.flush()?;
    let mut said = String::new();
    answer.take(64).read_line(&mut said)?;
    writeln!(out)?;
    Ok(said.trim() == "yes")
}

/// What the journal keeps of a yes, its name as in the question.
fn note_shown(note: &str) -> String {
    let note = sc::repo::note_text(note);
    // The kinds and the contents come after the name, each in brackets.
    let ends: Vec<usize> = note.rmatch_indices(" (").map(|(i, _)| i).take(2).collect();
    match ends[..] {
        [_, name] => shown(&note[..name]) + &sc::access::clean_line(&note[name..]),
        _ => sc::access::clean_line(&note),
    }
}

/// Says what a person's yes was used for: a list can be long.
pub fn say_let_in(all: &[String], journal: &str) {
    const SHOWN: usize = 20;
    for f in all.iter().take(SHOWN) {
        eprintln!("sc: let through, and noted in {journal}: {}", note_shown(f));
    }
    if all.len() > SHOWN {
        eprintln!(
            "sc: and {} more, all in `sc journal` there",
            all.len() - SHOWN
        );
    }
}

/// [`here`], and whether a person agrees to what this lets everyone read.
fn here_with(allow_exposure: bool) -> Result<Repo, RepoError> {
    let mut r = here()?;
    if allow_exposure {
        r.confirm_exposure();
    }
    Ok(r)
}

fn run_inner(cmd: RepoCmd, who: &Who) -> Res {
    let by = who.by();
    match cmd {
        RepoCmd::Clone { src, dst } if host_url(&src).is_some() => {
            let url = src.to_string_lossy();
            let v = vault_opt()?;
            let host = Remote::open(&url)?;
            let (r, res) = or_notes(&host, host.clone_to(&url, &dst, &by, v.as_ref()))?;
            let objects: usize = res.iter().map(|x| x.objects).sum();
            println!(
                "cloned into {}: {} branch(es), {objects} object(s); on {}",
                dst.display(),
                res.len(),
                r.current_branch()?
            );
            for why in res.iter().flat_map(|x| x.notes.iter().chain(&x.locked)) {
                println!("  {why}");
            }
        }
        RepoCmd::Clone { src, dst } => {
            let v = vault_opt()?;
            let rv = remote_vault(&src, false)?;
            let (r, res) = Repo::clone_from(&src, &dst, &by, v.as_ref(), rv.as_ref())?;
            let objects: usize = res.iter().map(|x| x.objects).sum();
            println!(
                "cloned into {}: {} branch(es), {objects} object(s); on {}",
                dst.display(),
                res.len(),
                r.current_branch()?
            );
        }
        RepoCmd::Remote { path } => {
            let r = here()?;
            match path {
                Some(p) => {
                    match host_url(&p) {
                        // Read once, so a wrong address is seen now.
                        Some(url) => {
                            Remote::new(&url, PathBuf::new(), "")?;
                            r.set_host_remote(&url)?;
                        }
                        None => r.set_remote(&p)?,
                    }
                    println!("remote set to {}", p.display());
                }
                None => match r.remote() {
                    Some(p) => println!("{}", p.display()),
                    None => println!("no remote set. Set one with `sc remote <directory>`"),
                },
            }
        }
        RepoCmd::Push {
            branch,
            to,
            allow_exposure,
            secrets,
            json,
        } => {
            let mut r = here_with(allow_exposure)?;
            let remote = to
                .or_else(|| r.remote())
                .ok_or("no remote: pass --to <directory> or set one with `sc remote`")?;
            let branch = match branch {
                Some(b) => b,
                None => r.current_branch()?,
            };
            if let Some(url) = host_url(&remote) {
                if allow_exposure || secrets.any() {
                    return Err(NOT_TO_A_HOST.into());
                }
                let v = vault_opt()?;
                let host = Remote::open(&url)?;
                let res = or_notes(&host, host.push_with(&r, &branch, &by, v.as_ref()))?;
                sync_report(&res, json, "to")?;
                return Ok(ExitCode::SUCCESS);
            }
            secrets.give(&mut r, &by)?;
            let v = vault_opt()?;
            let rv = remote_vault(&remote, true)?;
            let res = r
                .push(&remote, &branch, &by, v.as_ref(), rv.as_ref())
                .map_err(|e| secrets.after(e, &r.secrets_found(), Hint::Said))?;
            sync_report(&res, json, "to")?;
            say_opened(&r);
            say_let_in(&r.secrets_let_in(), "the remote's journal");
        }
        RepoCmd::Land {
            branch,
            onto,
            to,
            json,
        } => {
            let r = here()?;
            let remote = to
                .or_else(|| r.remote())
                .ok_or("no remote: pass --to <directory> or set one with `sc remote`")?;
            let branch = match branch {
                Some(b) => b,
                None => r.current_branch()?,
            };
            let v = vault_opt()?;
            let res = match host_url(&remote) {
                Some(url) => {
                    if branch != onto {
                        let host = Remote::open(&url)?;
                        let res = or_notes(&host, host.push_with(&r, &branch, &by, v.as_ref()))?;
                        for n in &res.notes {
                            eprintln!("{n}");
                        }
                    }
                    Remote::open(&url)?.land(&r, &branch, &onto)?
                }
                None => {
                    let rv = remote_vault(&remote, true)?;
                    let res = r.land(&remote, &branch, &onto, &by, v.as_ref(), rv.as_ref())?;
                    for n in &res.notes {
                        eprintln!("{n}");
                    }
                    res
                }
            };
            if json {
                println!("{}", serde_json::to_string(&res)?);
            } else {
                let tip = res.tip.as_deref().map_or("-", short);
                match res.outcome {
                    "up-to-date" => println!("{onto} on the remote already has {branch} ({tip})"),
                    o => println!("{o}: {branch} is on the remote's {onto}, now at {tip}"),
                }
            }
        }
        RepoCmd::Queue(args) => return crate::cli_queue::run(args, who),
        RepoCmd::Lock { paths, note, json } => {
            let r = here()?;
            let paths: Vec<String> = paths.iter().map(|p| repo_path(&r, p)).collect();
            let locks = match host_of(&r)? {
                Some(h) => h.lock(&r, &paths, &note)?,
                None => r.lock_files(&paths, &note, &by)?,
            };
            if json {
                println!("{}", serde_json::to_string(&locks)?);
            } else {
                for l in &locks {
                    println!("locked {} for {}", l.path, l.by.display());
                }
            }
        }
        RepoCmd::Unlock {
            paths,
            break_lock,
            reason,
            json,
        } => {
            let r = here()?;
            let paths: Vec<String> = paths.iter().map(|p| repo_path(&r, p)).collect();
            if break_lock && reason.as_deref().is_none_or(|x| x.trim().is_empty()) {
                return Err("--break needs --reason \"why\"".into());
            }
            let reason = if break_lock { reason } else { None };
            let done = match host_of(&r)? {
                Some(h) => h.unlock(&r, &paths, reason.as_deref())?,
                None => r.unlock_files(&paths, &by, reason.as_deref())?,
            };
            if json {
                println!("{}", json!({ "unlocked": done }));
            } else if done.is_empty() {
                println!("nothing was locked");
            } else {
                for p in &done {
                    println!("unlocked {p}");
                }
            }
        }
        RepoCmd::Locks { log, json } => {
            let r = here()?;
            if log {
                let ev = match host_of(&r)? {
                    Some(h) => h.lock_log()?,
                    None => r.lock_events()?,
                };
                if json {
                    println!("{}", serde_json::to_string(&ev)?);
                } else {
                    for e in &ev {
                        let extra = match &e.holder {
                            Some(h) => format!(" (held by {}; {})", h.display(), e.reason),
                            None => String::new(),
                        };
                        println!(
                            "{}  {:<6} {} by {}{extra}",
                            time(e.time),
                            e.action,
                            e.path,
                            e.by.display()
                        );
                    }
                }
            } else {
                let locks = match host_of(&r)? {
                    Some(h) => h.locks(&r)?,
                    None => r.file_locks()?,
                };
                if json {
                    println!("{}", serde_json::to_string(&locks)?);
                } else if locks.is_empty() {
                    println!("no files are locked");
                } else {
                    for l in &locks {
                        let note = if l.note.is_empty() {
                            String::new()
                        } else {
                            format!(": {}", l.note)
                        };
                        println!(
                            "{}  {} since {}{note}",
                            l.path,
                            l.by.display(),
                            time(l.since)
                        );
                    }
                }
            }
        }
        RepoCmd::Git(GitCmd::Import {
            src,
            branches,
            skip_private,
            allow_exposure,
            secrets,
            json,
        }) => {
            let mut r = here_with(allow_exposure)?;
            secrets.give(&mut r, &by)?;
            let v = vault_opt()?;
            let opts = sc::repo::ImportOpts {
                branches,
                skip_private,
            };
            let res = r.import_git(&src, &opts, &by, v.as_ref()).map_err(|e| {
                secrets.after(e, &r.secrets_found(), Hint::Command("sc git import"))
            })?;
            say_opened(&r);
            say_let_in(&r.secrets_let_in(), "the journal");
            if json {
                println!("{}", serde_json::to_string(&res)?);
            } else {
                println!(
                    "imported {} Git commit(s) ({} already here)",
                    res.commits, res.known
                );
                for b in &res.branches {
                    println!("  {:<11} {} at {}", b.outcome, b.name, short(&b.tip));
                }
                let lists = [
                    ("never stored (policy says never)", &res.never),
                    ("private, left out (--skip-private)", &res.private_skipped),
                    ("symbolic links, not imported", &res.symlinks),
                    ("submodules, not imported", &res.submodules),
                    ("public, look at these (scanner warning)", &res.review),
                ];
                for (what, list) in lists {
                    if !list.is_empty() {
                        println!("{what}: {}", list.join(", "));
                    }
                }
                if res.signatures_dropped > 0 {
                    println!(
                        "{} signed commit(s): imported, signatures not kept",
                        res.signatures_dropped
                    );
                }
                for a in &res.asks {
                    eprintln!("sc: {a}");
                }
            }
            if !res.asks.is_empty() {
                return Ok(ExitCode::from(1));
            }
        }
        RepoCmd::Git(GitCmd::Export {
            dst,
            branches,
            json,
        }) => {
            let r = here()?;
            let res = r.export_git(&dst, &branches)?;
            if json {
                println!("{}", serde_json::to_string(&res)?);
            } else {
                println!(
                    "exported {} commit(s) to {}{}; {} of {} from Git came out identical",
                    res.commits,
                    dst.display(),
                    if res.created {
                        " (new bare repository)"
                    } else {
                        ""
                    },
                    res.identical,
                    res.from_git
                );
                for b in &res.branches {
                    println!("  {} at {}", b.name, short(&b.tip));
                }
                if res.private_left_out > 0 {
                    println!(
                        "{} commit(s) had private files: those files stay out of Git",
                        res.private_left_out
                    );
                }
            }
        }
        RepoCmd::Pull {
            branch,
            from,
            take_remote,
            allow_exposure,
            json,
        } => {
            let r = here_with(allow_exposure)?;
            let remote = from
                .or_else(|| r.remote())
                .ok_or("no remote: pass --from <directory> or set one with `sc remote`")?;
            let branch = match branch {
                Some(b) => b,
                None => r.current_branch()?,
            };
            let v = vault_opt()?;
            let res = match host_url(&remote) {
                Some(url) => {
                    let host = Remote::open(&url)?;
                    or_notes(&host, host.pull(&r, &branch, take_remote, &by, v.as_ref()))?
                }
                None => {
                    let rv = remote_vault(&remote, false)?;
                    r.pull(&remote, &branch, take_remote, &by, v.as_ref(), rv.as_ref())?
                }
            };
            sync_report(&res, json, "from")?;
            say_opened(&r);
            if res.outcome == "diverged" {
                return Ok(ExitCode::from(1));
            }
        }
        RepoCmd::Init { root, bare } => {
            std::fs::create_dir_all(&root)?;
            if bare {
                Repo::init_bare(&root, None)?;
                println!(
                    "created a bare repository in {}: push to it and pull from it; nobody works in it.",
                    root.display()
                );
                return Ok(ExitCode::SUCCESS);
            }
            Repo::init(&root)?;
            println!(
                "created a repository in {}. Add a .sc-visibility file to say what is public (everything else is private), then `sc commit -m \"first\"`.",
                root.display()
            );
            if !root.join(policy::POLICY_FILE).exists() {
                println!(
                    "No .sc-visibility yet: every file is private, so commits need the vault (see README)."
                );
            }
        }
        RepoCmd::Status { json } => {
            let r = here()?;
            let changes = r.status()?;
            let branch = r.current_branch()?;
            let merging = r.merging();
            if json {
                println!(
                    "{}",
                    json!({ "root": r.root().to_string_lossy(), "branch": branch, "head": r.head()?, "merging": merging, "merging_commit": r.merging_commit(), "changes": changes })
                );
            } else {
                println!("on branch {branch}");
                if let Some(m) = merging {
                    println!(
                        "merging {m}: fix conflicts, then `sc commit` (or `sc merge --abort`)"
                    );
                }
                if changes.is_empty() {
                    println!("nothing changed");
                } else {
                    changes_text(&changes);
                }
                // Warn now, not at commit time: someone else holds these.
                if !changes.is_empty()
                    && let Ok(locks) = r.file_locks()
                {
                    for c in &changes {
                        if let Some(l) = locks.iter().find(|l| l.path == c.path)
                            && !(l.by.person == by.person && l.by.agent == by.agent)
                        {
                            println!(
                                "warning: {} is locked by {} since {}; your change cannot be committed until they unlock it",
                                c.path,
                                l.by.display(),
                                time(l.since)
                            );
                        }
                    }
                }
            }
        }
        RepoCmd::Commit {
            message,
            allow_exposure,
            skip_private,
            secrets,
            json,
        } => {
            if message.trim().is_empty() {
                return Err("give a message with -m: say why, not just what".into());
            }
            let mut r = here()?;
            secrets.give(&mut r, &by)?;
            let v = vault_opt()?;
            crate::cli_env::no_leaks(&r, &message)?;
            let res = r.commit(
                &CommitOpts {
                    message,
                    by,
                    allow_exposure,
                    skip_private,
                },
                v.as_ref(),
            );
            let res =
                res.map_err(|e| secrets.after(e, &r.secrets_found(), Hint::Command("sc commit")))?;
            say_let_in(&r.secrets_let_in(), "the journal");
            if json {
                println!("{}", serde_json::to_string(&res)?);
            } else {
                println!(
                    "[{} {}] {} change(s)",
                    res.branch,
                    short(&res.id),
                    res.changes.len()
                );
                changes_text(&res.changes);
                for p in &res.review {
                    println!(
                        "  review: {p} (public; a person should look: possible server address or not fully scanned)"
                    );
                }
                if res.skipped_private > 0 {
                    println!(
                        "  left out {} private file(s): no vault configured",
                        res.skipped_private
                    );
                }
                for p in &res.exposed {
                    println!("  now public (confirmed): {p}");
                }
                for o in &res.opened {
                    println!("  now public for files to come (confirmed): {o}");
                }
                for p in &res.no_longer_never {
                    println!("  now stored, encrypted (confirmed): {p}");
                }
                if !res.integrity.is_empty() {
                    println!("  test integrity (see `sc integrity HEAD`):");
                    print_findings(&res.integrity);
                }
            }
        }
        RepoCmd::Log { rev, limit, json } => {
            let r = here()?;
            let start = match rev {
                Some(x) => r.resolve(&x)?,
                None => match r.head()? {
                    Some(h) => h,
                    None => {
                        if json {
                            println!("[]");
                        } else {
                            println!("no commits yet");
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                },
            };
            let log = r.log(&start, limit)?;
            if json {
                let v: Vec<_> = log
                    .iter()
                    .map(|(id, c)| json!({ "id": id, "commit": c }))
                    .collect();
                println!("{}", serde_json::to_string(&v)?);
            } else {
                for (id, c) in log {
                    let merge = if c.parents.len() > 1 { " (merge)" } else { "" };
                    println!("{}  {}  {}{merge}", short(&id), time(c.time), named(&c.by));
                    println!("    {}", title(&c.message));
                    if !c.exposed.is_empty() {
                        match c.exposed == [crate::policy::POLICY_FILE] {
                            true => println!("    opened the rules for files to come"),
                            false => {
                                println!("    made public: {}", clean_line(&c.exposed.join(", ")))
                            }
                        }
                    }
                }
            }
        }
        RepoCmd::Show {
            rev,
            patch,
            paths,
            json,
        } => {
            let r = here()?;
            let v = vault_opt()?;
            let id = r.resolve(&rev)?;
            let c = r.read_commit(&id)?;
            let mut changes = r.diff(c.parents.first().map(String::as_str), &id, v.as_ref())?;
            only(&r, &mut changes, &paths);
            if json {
                let from = c.parents.first().map(String::as_str);
                let changes = changes_json(&r, from, Some(&id), &changes, patch, v.as_ref())?;
                println!("{}", json!({ "id": id, "commit": c, "changes": changes }));
            } else {
                println!("commit {id}");
                println!("by     {}", named(&c.by));
                println!("date   {}", time(c.time));
                if c.parents.len() > 1 {
                    println!(
                        "merge  {}",
                        c.parents
                            .iter()
                            .map(|p| short(p))
                            .collect::<Vec<_>>()
                            .join(" ")
                    );
                }
                let message = sc::web::clean_text(&c.message);
                println!("\n    {}\n", message.replace('\n', "\n    "));
                changes_text(&changes);
                if patch {
                    print!(
                        "{}",
                        patches(
                            &r,
                            c.parents.first().map(String::as_str),
                            Some(&id),
                            &changes,
                            v.as_ref(),
                        )
                    );
                }
            }
        }
        RepoCmd::Diff {
            from,
            to,
            patch,
            paths,
            json,
        } => {
            let r = here()?;
            let v = vault_opt()?;
            let (a, b, mut changes) = match (from, to) {
                (None, _) => (r.head()?, None, r.status()?),
                (Some(f), None) => {
                    let f = r.resolve(&f)?;
                    let mut ch = r.status()?;
                    // From a revision to the working tree: status against that revision.
                    let head = r.head()?;
                    if head.as_deref() != Some(f.as_str()) {
                        ch = r.diff_to_working(&f, v.as_ref())?;
                    }
                    (Some(f), None, ch)
                }
                (Some(f), Some(t)) => {
                    let f = r.resolve(&f)?;
                    let t = r.resolve(&t)?;
                    let ch = r.diff(Some(&f), &t, v.as_ref())?;
                    (Some(f), Some(t), ch)
                }
            };
            only(&r, &mut changes, &paths);
            if json {
                let changes =
                    changes_json(&r, a.as_deref(), b.as_deref(), &changes, patch, v.as_ref())?;
                println!("{}", json!({ "from": a, "to": b, "changes": changes }));
            } else {
                print!(
                    "{}",
                    patches(&r, a.as_deref(), b.as_deref(), &changes, v.as_ref())
                );
            }
        }
        RepoCmd::Cat { rev, path } => {
            let r = here()?;
            let v = vault_opt()?;
            let id = r.resolve(&rev)?;
            let data = r.read_file(&id, &path, v.as_ref())?;
            r.shown(&id, &path, v.as_ref())?;
            use std::io::Write;
            std::io::stdout().lock().write_all(&data)?;
        }
        RepoCmd::Branch {
            name: Some(n),
            remove,
            restore,
            remote,
            at,
            json,
        } if remove || restore => {
            let r = here()?;
            let host = if remote { host_of(&r)? } else { None };
            let at = at.as_deref();
            let (done, ends) = match host {
                Some(h) if remove => (h.remove_branch(&r, &n, at)?, vec![]),
                Some(h) => h.restore_branch(&n, at)?,
                None => {
                    let to = match remote {
                        true => Some(r.shared_directory()?),
                        false => None,
                    };
                    let (to, v) = match &to {
                        Some(to) => (to, remote_vault(to.root(), false)?),
                        None => (&r, vault_opt()?),
                    };
                    if remove {
                        let tip = to.branches()?.remove(&n);
                        if let Some(tip) = &tip {
                            r.knows_tip(&n, tip, at)?;
                        }
                        // A person decides; what an agent may is said there.
                        let done = to.remove_branch(&n, tip.as_deref(), true, &by, v.as_ref())?;
                        (done, vec![])
                    } else {
                        let done = to.restore_branch_at(&n, at, &by, v.as_ref())?;
                        let ends = match at {
                            None => to.other_ends(&n, &done.tip)?,
                            Some(_) => vec![],
                        };
                        (done, ends)
                    }
                }
            };
            let (tip, there) = (short(&done.tip), if remote { " there" } else { "" });
            let flag = if remote { " --remote" } else { "" };
            if json {
                let what = if remove { "removed" } else { "restored" };
                let mut said = json!({ what: n, "tip": done.tip, "only_there": done.only_there });
                if !ends.is_empty() {
                    said["other_ends"] = json!(ends);
                }
                println!("{said}");
            } else if restore {
                println!("{n} is back{there}, at {tip}");
                if !ends.is_empty() {
                    println!("a branch of that name was also removed at:");
                }
                for e in &ends {
                    println!("  {}  {}  by {}", short(&e.tip), time(e.time), e.by);
                }
                if let Some(e) = ends.first() {
                    println!(
                        "if you meant such a one: `sc branch --remove{flag} {n}`, then `sc branch --restore{flag} {n} --at {}`",
                        short(&e.tip)
                    );
                }
            } else {
                println!("removed {n}{there}, which was at {tip}");
                if done.only_there > 0 {
                    println!(
                        "{} commit(s) are on no branch{there} now, and stay in the repository",
                        done.only_there
                    );
                }
                println!("bring it back with `sc branch --restore{flag} {n}`");
            }
        }
        RepoCmd::Branch {
            name,
            remote,
            at,
            json,
            ..
        } => {
            if at.is_some() {
                return Err("--at goes with --remove or --restore".into());
            }
            if remote {
                return Err("--remote goes with --remove or --restore".into());
            }
            let r = here()?;
            match name {
                Some(n) => {
                    let id = r.create_branch(&n, None, &by)?;
                    println!(
                        "created branch {n} at {}. Switch with `sc switch {n}`",
                        short(&id)
                    );
                }
                None => {
                    let cur = r.current_branch()?;
                    let mut all = r.branches()?;
                    all.remove(sc::repo::SEALED);
                    if json {
                        println!("{}", json!({ "current": cur, "branches": all }));
                    } else if all.is_empty() {
                        println!("* {cur} (no commits yet)");
                    } else {
                        for (b, id) in all {
                            let mark = if b == cur { "*" } else { " " };
                            println!("{mark} {b}  {}", short(&id));
                        }
                    }
                }
            }
        }
        RepoCmd::Switch { name, create } => {
            let r = here()?;
            let v = vault_opt()?;
            r.switch(&name, v.as_ref(), create, &by)?;
            println!("switched to {name}");
        }
        RepoCmd::Merge {
            branch,
            abort,
            preview,
            allow_exposure,
            json,
        } => {
            let r = here_with(allow_exposure)?;
            let v = vault_opt()?;
            if abort {
                r.merge_abort(v.as_ref())?;
                println!("merge abandoned; tracked files restored");
                return Ok(ExitCode::SUCCESS);
            }
            let branch = branch.expect("clap requires it");
            let res = if preview {
                r.merge_preview(&branch, v.as_ref())?
            } else {
                r.merge(&branch, &by, v.as_ref()).map_err(|e| {
                    // One that only moves the branch cannot be answered here.
                    let named = r.secrets_found().iter().any(|f| f.name.is_some());
                    match named {
                        true => SecretArgs::default().after(
                            e,
                            &r.secrets_found(),
                            Hint::Command("sc commit"),
                        ),
                        false => e,
                    }
                })?
            };
            say_opened(&r);
            if json {
                println!("{}", serde_json::to_string(&res)?);
            } else {
                match res.outcome {
                    "up-to-date" => println!("already up to date with {branch}"),
                    "fast-forward" => println!(
                        "fast-forwarded to {}",
                        short(res.commit.as_deref().unwrap_or(""))
                    ),
                    "merged" => println!(
                        "merged {branch}: {}",
                        short(res.commit.as_deref().unwrap_or(""))
                    ),
                    "would-fast-forward" => println!("would fast-forward to {branch}"),
                    "would-merge" => println!("would merge {branch} cleanly"),
                    "needs-vault" => println!(
                        "cannot be told: merging {branch} needs private files that you cannot open here. To open them: {OPEN_VAULT}"
                    ),
                    "same-name" => {
                        println!("would be refused: these names differ only in case");
                        for c in &res.conflicts {
                            println!("  {c}");
                        }
                    }
                    "would-conflict" => {
                        println!("would conflict in {} file(s):", res.conflicts.len());
                        for c in &res.conflicts {
                            println!("  {c}");
                        }
                    }
                    _ => {
                        println!(
                            "{} conflict(s). See them with `sc conflicts`; settle each with `sc resolve <path> --take ours|theirs|both` or by editing; then `sc commit` (or `sc merge --abort`):",
                            res.conflicts.len()
                        );
                        for c in &res.conflicts {
                            println!("  {c}");
                        }
                    }
                }
                for a in &res.auto {
                    println!(
                        "  settled automatically, worth a look: {} ({})",
                        a.path, a.detail
                    );
                }
            }
            match res.outcome {
                "conflicts" | "would-conflict" | "same-name" => return Ok(ExitCode::from(1)),
                "needs-vault" => return Ok(ExitCode::from(2)),
                _ => {}
            }
        }
        RepoCmd::Overlap { branch, json } => {
            let r = here()?;
            let v = vault_opt()?;
            let f = r.overlap_of(branch.as_deref(), v.as_ref())?;
            if json {
                println!("{}", serde_json::to_string(&f)?);
            } else if f.is_empty() {
                println!("no other branches");
            } else {
                for b in &f {
                    let what = match b.outcome {
                        "up-to-date" => "already merged here".to_string(),
                        "would-fast-forward" => "ahead of this branch, merges cleanly".to_string(),
                        "would-merge" => format!(
                            "merges cleanly ({} file(s) changed on both sides)",
                            b.shared_files.len()
                        ),
                        "needs-vault" => {
                            "cannot be told: it needs private files that you cannot open here"
                                .to_string()
                        }
                        "same-name" => format!(
                            "WOULD BE REFUSED: rename one of {}, whose names differ only in case",
                            b.conflicts.join(" and ")
                        ),
                        _ => format!("WOULD CONFLICT in {}", b.conflicts.join(", ")),
                    };
                    println!("{:<24} {}  [{}]", b.branch, what, b.by);
                }
            }
            let some = |what| f.iter().any(|b| b.outcome == what);
            if !json && some("needs-vault") {
                println!("To open private files: {OPEN_VAULT}");
            }
            if some("would-conflict") || some("same-name") {
                return Ok(ExitCode::from(1));
            }
            if some("needs-vault") {
                return Ok(ExitCode::from(2));
            }
        }
        RepoCmd::Conflicts { json } => {
            let r = here()?;
            let c = r.conflicts_now()?;
            if json {
                println!("{}", serde_json::to_string(&c)?);
            } else if c.is_empty() {
                println!("no recorded conflicts");
            } else {
                for now in &c {
                    let c = &now.conflict;
                    let by_hand = if now.edited && !now.marks {
                        ", edited: `sc commit` takes it as it is"
                    } else {
                        ""
                    };
                    println!("{} ({}{by_hand})", c.path, c.kind);
                    println!("  {}", c.hint);
                    for (side, list) in [("ours", &c.ours_by), ("theirs", &c.theirs_by)] {
                        for i in list.iter() {
                            println!(
                                "  {side}: {} by {}: {}",
                                short(&i.commit),
                                clean_line(&i.by),
                                title(&i.message)
                            );
                        }
                    }
                    let n = c
                        .pieces
                        .iter()
                        .filter(|p| matches!(p, merge::Piece::Conflict { .. }))
                        .count();
                    if n > 0 {
                        println!(
                            "  {n} conflicting region(s); `--json` has each one's base, ours and theirs"
                        );
                    }
                }
            }
            if !c.is_empty() {
                return Ok(ExitCode::from(1));
            }
        }
        RepoCmd::Resolve { path, take } => {
            let r = here()?;
            let v = vault_opt()?;
            let take = match take.as_str() {
                "ours" => merge::Take::Ours,
                "theirs" => merge::Take::Theirs,
                "both" => merge::Take::Both,
                _ => return Err("--take must be ours, theirs or both".into()),
            };
            let rel = repo_path(&r, &path);
            let left = r.resolve_conflict(&rel, take, v.as_ref())?;
            if left == 0 {
                println!("settled; no conflicts left. Finish with `sc commit -m \"...\"`");
            } else {
                println!("settled; {left} file(s) still in conflict (`sc conflicts`)");
            }
        }
        RepoCmd::Undo {
            allow_exposure,
            json,
        } => {
            let r = here_with(allow_exposure)?;
            let v = vault_opt()?;
            let e = r.undo(&by, v.as_ref())?;
            say_opened(&r);
            if json {
                println!(
                    "{}",
                    json!({ "branch": e.branch, "now": e.old, "was": e.new, "undid": e.action })
                );
            } else {
                println!(
                    "undid {} on {}: now at {} (was {}). Files were not touched; `sc status` shows what that commit held. Run `sc undo` again to redo.",
                    e.action,
                    e.branch,
                    e.old.as_deref().map_or("no commits", short),
                    e.new.as_deref().map_or("none", short)
                );
            }
        }
        RepoCmd::Journal { limit, json } => {
            let r = here()?;
            let mut j = r.journal_entries()?;
            let skip = j.len().saturating_sub(limit);
            j.drain(..skip);
            if json {
                println!("{}", serde_json::to_string(&j)?);
            } else {
                for e in j.iter().rev() {
                    println!(
                        "{}  {:<12} {:<14} {} -> {}  {}",
                        time(e.time),
                        e.action,
                        e.branch,
                        e.old.as_deref().map_or("-", short),
                        e.new.as_deref().map_or("-", short),
                        e.by.display()
                    );
                    for f in &e.secrets_allowed {
                        println!(
                            "      let through though it looks like a secret: {}",
                            note_shown(f)
                        );
                    }
                    for y in &e.yes_brought {
                        println!(
                            "      brought another's yes to making files public: commit {}",
                            sc::access::clean_line(y)
                        );
                    }
                }
            }
        }
        RepoCmd::Why { path, json } => {
            // Inside a repository the path is read from the current folder,
            // as `sc add` reads it.
            let (root, rel) = match here() {
                Ok(r) => (r.root().to_path_buf(), repo_path(&r, &path)),
                Err(_) => (
                    PathBuf::from("."),
                    path.replace('\\', "/").trim_start_matches("./").to_string(),
                ),
            };
            if outside_repo(&rel) {
                return refuse_outside(&rel, json);
            }
            let pol = policy::Policy::load(&root)?;
            let e = pol.explain(&rel);
            if json {
                println!("{}", serde_json::to_string(&e)?);
            } else {
                println!("{}: {:?}", e.path, e.class);
                println!("  because: {}", e.reason);
                if let Some(rule) = &e.rule {
                    println!("  rule:    {rule}");
                }
                if !e.overridden.is_empty() && e.source != "default" {
                    let lines: Vec<String> = e.overridden.iter().map(|l| l.to_string()).collect();
                    println!(
                        "  also matched, but overridden: line(s) {}",
                        lines.join(", ")
                    );
                }
            }
        }
        RepoCmd::Who { path, limit, json } => {
            let r = here()?;
            let v = vault_opt()?;
            let path = repo_path(&r, &path);
            let hits = r.who(&path, limit, v.as_ref())?;
            if json {
                let out: Vec<_> = hits
                    .iter()
                    .map(|(id, c, ch)| json!({ "id": id, "change": ch, "by": c.by, "time": c.time, "message": c.message }))
                    .collect();
                println!("{}", serde_json::to_string(&out)?);
            } else if hits.is_empty() {
                println!("no commit changed {path}");
            } else {
                for (id, c, ch) in hits {
                    println!(
                        "{}  {:<8} {}  {}  {}",
                        short(&id),
                        ch,
                        time(c.time),
                        named(&c.by),
                        title(&c.message)
                    );
                }
            }
        }
        RepoCmd::Leaks { json } => {
            let r = here()?;
            let leaks = r.leaks()?;
            if json {
                println!("{}", json!({ "ok": leaks.is_empty(), "leaks": leaks }));
            } else if leaks.is_empty() {
                println!("no secrets found in any public file in history");
            } else {
                for l in &leaks {
                    for f in &l.findings {
                        println!(
                            "LEAK {} in commit {}: {} at {}:{}",
                            l.path,
                            short(&l.commit),
                            f.kind,
                            f.line,
                            f.column
                        );
                    }
                    if l.more > 0 {
                        let c = short(&l.commit);
                        println!("LEAK {} in commit {c}: and {} more", l.path, l.more);
                    }
                }
                println!(
                    "These are already public in history. Rotate each secret now (assume it is known), then store the new one with `sc vault put`."
                );
            }
            if !leaks.is_empty() {
                return Ok(ExitCode::from(1));
            }
        }
        RepoCmd::Integrity { rev, base, json } => {
            let r = here()?;
            let v = vault_opt()?;
            let findings = match rev {
                Some(rev) => {
                    let to = r.resolve(&rev)?;
                    let from = match base {
                        Some(b) => Some(r.resolve(&b)?),
                        None => None,
                    };
                    r.integrity_of(from.as_deref(), &to, v.as_ref())?
                }
                None => r.integrity_working(v.as_ref())?,
            };
            let blocking = findings
                .iter()
                .filter(|f| f.level == sc::integrity::Level::Block)
                .count();
            if json {
                println!("{}", json!({ "ok": blocking == 0, "findings": findings }));
            } else if findings.is_empty() {
                println!("no sign of weakened tests");
            } else {
                print_findings(&findings);
                if blocking > 0 {
                    println!(
                        "{blocking} blocking: an agent cannot commit these, and on a protected branch they need a person's approval."
                    );
                }
            }
            if blocking > 0 {
                return Ok(ExitCode::from(1));
            }
        }
        RepoCmd::Verify {
            rev,
            into,
            name,
            runner_key,
            json,
        } => {
            let r = here()?;
            let v = vault_opt()?;
            let key_path =
                runner_key.or_else(|| std::env::var_os("SC_RUNNER_KEY_FILE").map(PathBuf::from));
            let seed = match (&name, key_path) {
                (Some(_), Some(p)) => Some(config::load_key_kind(&p, config::KeyKind::Runner)?),
                (Some(_), None) => {
                    return Err("--as needs --runner-key or SC_RUNNER_KEY_FILE".into());
                }
                (None, _) => None,
            };
            let runner = name.as_deref().zip(seed.as_ref());
            let res = r.verify(&rev, &into, runner, &by, v.as_ref())?;
            let rec = &res.record;
            if json {
                println!("{}", serde_json::to_string(&res)?);
            } else {
                println!("commit {} for {into}", short(&rec.commit));
                for c in &rec.checks {
                    println!(
                        "  {} {:<12} {:>7} ms  `{}`",
                        if c.ok { "PASS" } else { "FAIL" },
                        c.name,
                        c.ms,
                        c.command
                    );
                }
                match rec.replay.as_str() {
                    "not-needed" => {
                        println!("  replay: not needed (no existing test was edited or deleted)")
                    }
                    "passed" => println!(
                        "  replay: PASS. The original versions of {} edited test file(s) still pass on the new code.",
                        res.restored.len()
                    ),
                    _ => {
                        println!(
                            "  replay: FAIL. With these test files put back as they were, the checks fail: {}",
                            res.restored.join(", ")
                        );
                        println!(
                            "  So the tests were changed to fit the code. If the behaviour was meant to change, a person approves it (`sc approve`)."
                        );
                    }
                }
                for (name, tail) in &res.output {
                    let failed = rec
                        .checks
                        .iter()
                        .chain(&rec.replay_checks)
                        .any(|c| !c.ok && name.ends_with(&c.name));
                    if failed && !tail.trim().is_empty() {
                        println!("--- end of output: {name} ---\n{}", tail.trim_end());
                    }
                }
                if let Some(rep) = &res.audits {
                    println!(
                        "audits (the record keeps only how many findings each audit had at each severity):"
                    );
                    print_audits(rep);
                    if rep.blocking > 0 {
                        println!(
                            "  So a merge into a protected branch needs a person's approval (`sc approve`), like a protected path."
                        );
                    }
                }
                match &rec.runner {
                    Some(n) => println!("signed by runner {n}"),
                    None => println!("not signed (no runner key given)"),
                }
            }
            let audit_blocked = res.audits.as_ref().is_some_and(|r| r.blocking > 0);
            if !rec.passed() || rec.replay == "failed" || audit_blocked {
                return Ok(ExitCode::from(1));
            }
        }
        RepoCmd::Audits {
            rev,
            into,
            only,
            json,
        } => {
            let r = here()?;
            let v = vault_opt()?;
            let rep = r.run_audits(&rev, &into, only.as_deref(), v.as_ref())?;
            if json {
                println!("{}", serde_json::to_string(&rep)?);
            } else {
                print_audits(&rep);
            }
            if rep.blocking > 0 {
                return Ok(ExitCode::from(1));
            }
        }
        RepoCmd::Runner {
            cmd: ApproverCmd::Keygen { path, name },
        } => {
            if !sc::gov::check_person_name(&name) {
                return Err(
                    format!("bad name {name:?}: letters, digits, '.', '_', '-', '@'").into(),
                );
            }
            let k = config::write_new_key_kind(&path, config::KeyKind::Runner)?;
            let pk = sc::gov::public_key_hex(&k)?;
            println!(
                "wrote the runner key to {} (owner-only). Give it to CI or keep it yourself: never to an agent, never in a repository.",
                path.display()
            );
            println!("Add this line to .sc-governance (it is safe to publish):\n");
            println!("runner {name} {pk}");
        }
        RepoCmd::Guard { json } => return guard(json),
        RepoCmd::Hook {
            cmd: HookCmd::Install { force },
        } => {
            use std::io::Write as _;
            let dir = git(&["rev-parse", "--git-path", "hooks"])?;
            let dir = PathBuf::from(String::from_utf8_lossy(&dir).trim());
            std::fs::create_dir_all(&dir)?;
            let hook = dir.join("pre-commit");
            if std::fs::symlink_metadata(&hook).is_ok() && !force {
                return Err(format!(
                    "{} already exists; add `sc guard` to it yourself, or pass --force to replace it",
                    hook.display()
                )
                .into());
            }
            let exe = std::env::current_exe()?
                .to_string_lossy()
                .replace('\\', "/");
            let body = format!(
                "#!/bin/sh\n# Installed by `sc hook install`: blocks secrets and key files before they reach Git.\nexec \"{}\" guard\n",
                exe.replace('"', "\\\"")
            );
            if std::fs::symlink_metadata(&hook).is_ok_and(|m| m.is_symlink()) {
                // The link goes, not what it leads to.
                std::fs::remove_file(&hook)?;
            }
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&hook)?
                .write_all(body.as_bytes())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755))?;
            }
            println!(
                "installed {}: every `git commit` now runs `sc guard` first",
                hook.display()
            );
        }
        RepoCmd::Approver {
            cmd: ApproverCmd::Keygen { path, name },
        } => {
            if !sc::gov::check_person_name(&name) {
                return Err(
                    format!("bad name {name:?}: letters, digits, '.', '_', '-', '@'").into(),
                );
            }
            let k = config::write_new_key_kind(&path, config::KeyKind::Approver)?;
            let pk = sc::gov::public_key_hex(&k)?;
            println!(
                "wrote your approver key to {} (owner-only). Keep it to yourself: never give it to an agent, never commit it.",
                path.display()
            );
            println!("Add this line to .sc-governance (it is safe to publish):\n");
            println!("approver {name} {pk}");
        }
        RepoCmd::Approve {
            rev,
            into,
            name,
            key,
            override_freeze,
            note,
            json,
        } => {
            let r = here()?;
            let key = match key {
                Some(k) => k,
                None => config::path_var("SC_APPROVER_KEY_FILE")?,
            };
            let seed = config::load_key_kind(&key, config::KeyKind::Approver)?;
            let v = vault_opt()?;
            let commit = r.resolve(&rev)?;
            let c = r.read_commit(&commit)?;
            let parent = c.parents.first().cloned();
            let changes = r
                .diff(parent.as_deref(), &commit, v.as_ref())
                .unwrap_or_default();
            let into = match into {
                Some(b) => b,
                None => r.current_branch()?,
            };
            let findings = r
                .integrity_for_merge(&commit, &into, v.as_ref())
                .unwrap_or_default();
            if !json && !findings.is_empty() {
                println!("You are approving a change that touches its own tests or checks:");
                print_findings(&findings);
            }
            let a = r.approve(&commit, &into, &seed, &name, override_freeze, &note, &by)?;
            if json {
                println!("{}", serde_json::to_string(&a)?);
            } else {
                println!(
                    "approved {} ({}) as {name}",
                    short(&commit),
                    title(&c.message)
                );
                println!("by {}; last commit changes:", named(&c.by));
                changes_text(&changes);
                if override_freeze {
                    println!("this approval lets it through a freeze window");
                }
            }
        }
        RepoCmd::Rules { path, branch, json } => {
            let r = here()?;
            let v = vault_opt()?;
            let branch = match branch {
                Some(b) => b,
                None => r.current_branch()?,
            };
            let at = r.branches()?.get(&branch).cloned();
            let g = r.branch_rules(&branch, at.as_deref(), v.as_ref())?;
            let rel = repo_path(&r, &path);
            if outside_repo(&rel) {
                return refuse_outside(&rel, json);
            }
            let named = g.files().iter().filter_map(|g| g.owners_of(&rel));
            let owners = named.map(|(o, _)| o.to_vec()).reduce(|mut a, b| {
                a.extend(b.into_iter().filter(|o| !a.contains(o)).collect::<Vec<_>>());
                a
            });
            let protection = g.protection(&rel);
            let agent = by.agent.clone();
            let denied = agent.as_deref().and_then(|a| g.agent_denied(a, &rel));
            let pol = policy::Policy::load(r.root())?;
            let vis = pol.explain(&rel);
            if json {
                println!(
                    "{}",
                    json!({
                        "path": rel, "branch": branch, "protected_branch": g.is_protected_branch(&branch),
                        "visibility": vis, "owners": owners, "needs_approval": protection,
                        "approvals_required": g.min_approvals, "agent": agent, "agent_denied_line": denied,
                    })
                );
            } else {
                println!(
                    "{rel} on {branch}{}",
                    if g.is_protected_branch(&branch) {
                        " (protected branch)"
                    } else {
                        ""
                    }
                );
                println!("  visibility: {:?} ({})", vis.class, vis.reason);
                match &owners {
                    Some(o) => println!("  owners:     {}", o.join(", ")),
                    None => println!("  owners:     none listed"),
                }
                match (&protection, g.is_protected_branch(&branch)) {
                    (Some(why), true) => {
                        println!("  changes:    need {} approval(s): {why}", g.min_approvals)
                    }
                    (Some(why), false) => println!(
                        "  changes:    free here; need approval to reach a protected branch: {why}"
                    ),
                    (None, _) => println!("  changes:    no approval needed"),
                }
                if let Some(a) = &agent {
                    match denied {
                        Some(l) => println!("  agent {a}:  may NOT change it (line {l})"),
                        None => println!("  agent {a}:  may change it"),
                    }
                }
            }
        }
        RepoCmd::Audit { json } => {
            let r = here()?;
            let a = r.audit()?;
            if json {
                println!("{}", serde_json::to_string(&a)?);
            } else if a.ok {
                println!("journal intact: {} entries, chain tip {}", a.entries, a.tip);
                println!(
                    "Record the tip somewhere outside this machine; a later `sc audit` can then prove nothing before it changed."
                );
            } else {
                for p in &a.problems {
                    println!("problem: {p}");
                }
            }
            if !a.ok {
                return Ok(ExitCode::from(1));
            }
        }
        RepoCmd::Evidence { branch, since, out } => {
            let r = here()?;
            let v = vault_opt()?;
            let branch = match branch {
                Some(b) => b,
                None => r.current_branch()?,
            };
            let since = match since {
                Some(d) => {
                    let day = sc::gov::parse_day(&d).ok_or("--since must be YYYY-MM-DD")?;
                    u64::try_from(day * 86_400).unwrap_or(0)
                }
                None => 0,
            };
            let e = r.evidence(&branch, since, v.as_ref())?;
            let text = serde_json::to_string_pretty(&e)?;
            match out {
                Some(p) => {
                    std::fs::write(&p, text)?;
                    eprintln!(
                        "evidence for {branch} written to {}: {} change(s), {} violation(s), audit chain {}",
                        p.display(),
                        e.summary.changes,
                        e.summary.violations,
                        if e.audit.ok { "intact" } else { "BROKEN" }
                    );
                }
                None => println!("{text}"),
            }
            if !e.ok {
                return Ok(ExitCode::from(1));
            }
        }
        RepoCmd::Fsck { json } => {
            let r = here()?;
            let bad = r.fsck()?;
            if json {
                println!("{}", json!({ "ok": bad.is_empty(), "problems": bad }));
            } else if bad.is_empty() {
                println!(
                    "repository healthy: every object matches its id and every branch is complete"
                );
            } else {
                for b in &bad {
                    println!("problem: {b}");
                }
            }
            if !bad.is_empty() {
                return Ok(ExitCode::from(1));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Keeps the changes to `paths`; no paths keeps them all.
fn only(r: &Repo, changes: &mut Vec<sc::repo::Change>, paths: &[String]) {
    if !paths.is_empty() {
        let changed = |p: &String| changes.iter().any(|c| c.path == *p);
        // First as it is named: that file may be a link by now, and what the
        // link leads to is another file.
        let want: Vec<String> = paths
            .iter()
            .map(|p| {
                as_named(r, p)
                    .filter(changed)
                    .unwrap_or_else(|| repo_path(r, p))
            })
            .collect();
        changes.retain(|c| want.contains(&c.path));
    }
}

/// A path as typed, from the current directory, as a repository path with no
/// link inside the repository followed. The way to the repository may lead
/// through links, and need not be written as the system writes it. None
/// outside the repository.
fn as_named(r: &Repo, p: &str) -> Option<String> {
    let cwd = std::env::current_dir().ok()?;
    let root = std::fs::canonicalize(r.root()).ok()?;
    let named = lexical(&cwd.join(p.replace('\\', "/")));
    // The outermost: further in, a link may lead back to the repository.
    let top = named
        .ancestors()
        .filter(|a| std::fs::canonicalize(a).is_ok_and(|a| a == root))
        .last()?;
    named.strip_prefix(top).ok().map(slash_join)
}

/// The changes as data, each with its lines when `patch` asks for them.
fn changes_json(
    r: &Repo,
    from: Option<&str>,
    to: Option<&str>,
    changes: &[sc::repo::Change],
    patch: bool,
    v: Option<&vault::Vault>,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut all = Vec::with_capacity(changes.len());
    for c in changes {
        let mut j = serde_json::to_value(c)?;
        if patch {
            match patch_of(r, from, to, c, v) {
                Ok(text) if text.len() > MAX_JSON_PATCH => j["no_patch"] = "too-long".into(),
                Ok(text) => j["patch"] = text.into(),
                Err(why) => j["no_patch"] = why.into(),
            }
        }
        all.push(j);
    }
    Ok(all.into())
}

/// The changes as one patch.
pub fn patches(
    r: &Repo,
    from: Option<&str>,
    to: Option<&str>,
    changes: &[sc::repo::Change],
    v: Option<&vault::Vault>,
) -> String {
    let mut out = String::new();
    for c in changes {
        out.push_str(&match patch_of(r, from, to, c, v) {
            Ok(text) => text,
            Err(TOO_LARGE) => format!("file too large to compare {} {}\n", c.path, c.change),
            Err(UNREADABLE) => format!("could not read {} {}\n", c.path, c.change),
            Err(_) => format!("binary file {} {}\n", c.path, c.change),
        });
    }
    out
}

/// A longer patch would only stall whoever parses the whole answer.
const MAX_JSON_PATCH: usize = 1 << 20;
const TOO_LARGE: &str = "too-large";
const UNREADABLE: &str = "unreadable";
const BINARY: &str = "binary";

/// One changed file's line diff, or why it has none.
fn patch_of(
    r: &Repo,
    from: Option<&str>,
    to: Option<&str>,
    c: &sc::repo::Change,
    v: Option<&vault::Vault>,
) -> Result<String, &'static str> {
    // A side too large to hold is no text to compare, not an empty file; nor
    // is one that cannot be read.
    let stored = |rev: &str| {
        r.read_file(rev, &c.path, v).map_err(|e| match e {
            RepoError::TooLarge(..) => TOO_LARGE,
            _ => UNREADABLE,
        })
    };
    let old = match from {
        Some(f) if c.change != "added" => stored(f)?,
        _ => Vec::new(),
    };
    let new = match to {
        _ if c.change == "deleted" => Vec::new(),
        Some(t) => stored(t)?,
        None => r
            .read_working(&c.path, MAX_IN_MEMORY)
            .map_err(|_| UNREADABLE)?
            .ok_or(TOO_LARGE)?,
    };
    let text = |b: Vec<u8>| {
        if b.contains(&0) {
            return Err(BINARY);
        }
        String::from_utf8(b).map_err(|_| BINARY)
    };
    let (old, new) = (text(old)?, text(new)?);
    let (a, b) = (format!("a/{}", c.path), format!("b/{}", c.path));
    Ok(merge::unified(&old, &new, &a, &b))
}

fn git(args: &[&str]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let out = sc::started::program("git")
        .args(args)
        .output()
        .map_err(|e| format!("could not run git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    Ok(out.stdout)
}

/// `sc guard`: the policy and secret scan over what Git is about to commit
/// (the staged contents, not the working files).
fn guard(json: bool) -> Res {
    let names = git(&[
        "diff",
        "--cached",
        "--name-only",
        "-z",
        "--diff-filter=ACMR",
    ])?;
    let policy_text = git(&["show", &format!(":{}", policy::POLICY_FILE)]).ok();
    let has_policy = policy_text.is_some();
    let pol = policy::Policy::parse(&String::from_utf8_lossy(&policy_text.unwrap_or_default()))?;
    let mut blocked = Vec::new();
    let mut warned = Vec::new();
    for name in names.split(|&b| b == 0).filter(|n| !n.is_empty()) {
        let path = String::from_utf8_lossy(name).into_owned();
        let data = git(&["show", &format!(":{path}")])?;
        let r = policy::check_file(&pol, &path, Some(&data));
        // In Git everything is plaintext, so judge each file as if public,
        // except that never-stored files are refused outright.
        let as_public =
            policy::check_file(&policy::Policy::parse("public **")?, &path, Some(&data));
        match (r.class, as_public.verdict) {
            // Left by a checkout that was cut off. Its name says nothing of
            // the file it was to be, which may be a private one.
            _ if path.split('/').any(policy::is_staged) => blocked.push(json!({ "path": path, "reason": "half-written by an sc command that was cut off, and may be private: never commit it. The next sc command that changes the repository removes it" })),
            (policy::Class::Never, _) => blocked.push(json!({ "path": path, "reason": "key, .env or credential file: never commit it" })),
            (_, policy::Verdict::Block) => blocked.push(json!({ "path": path, "reason": as_public.reason, "findings": as_public.findings, "more": as_public.more })),
            (policy::Class::Private, _) if has_policy => warned.push(json!({ "path": path, "reason": ".sc-visibility marks it private, but Git stores it in plaintext" })),
            _ => {}
        }
    }
    if json {
        println!(
            "{}",
            json!({ "ok": blocked.is_empty(), "blocked": blocked, "warnings": warned })
        );
    } else {
        for b in &blocked {
            println!(
                "BLOCK  {}: {}",
                b["path"].as_str().unwrap_or(""),
                b["reason"].as_str().unwrap_or("")
            );
            if let Some(fs) = b["findings"].as_array() {
                for f in fs {
                    println!(
                        "         {} at {}:{}",
                        f["kind"].as_str().unwrap_or(""),
                        f["line"],
                        f["column"]
                    );
                }
            }
        }
        for w in &warned {
            println!(
                "WARN   {}: {}",
                w["path"].as_str().unwrap_or(""),
                w["reason"].as_str().unwrap_or("")
            );
        }
        if blocked.is_empty() {
            println!("sc guard: staged files look safe to commit");
        } else {
            println!(
                "sc guard: commit stopped. Unstage with `git restore --staged <file>`, move secrets to `sc vault put`, then commit again."
            );
        }
    }
    Ok(if blocked.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn print_audits(rep: &sc::repo::AuditReport) {
    println!(
        "commit {} for {}: {} changed path(s){}",
        short(&rep.commit),
        rep.into,
        rep.changed,
        if rep.private_skipped > 0 {
            format!(
                ", {} private file(s) left out (no vault)",
                rep.private_skipped
            )
        } else {
            String::new()
        }
    );
    for a in &rep.audits {
        let state = if a.blocking > 0 {
            "BLOCK"
        } else if a
            .findings
            .iter()
            .any(|f| f.severity > sc::audit::Severity::Info)
        {
            "NOTE "
        } else {
            "CLEAN"
        };
        let block = match a.block {
            Some(s) => format!("blocks at {s}"),
            None => "never blocks".into(),
        };
        println!(
            "  {state} {:<12} {:>7} ms  {} finding(s), {block}  `{}`",
            a.name,
            a.ms,
            a.findings.len(),
            a.command
        );
        for f in &a.findings {
            let at = match (&f.path, f.line) {
                (Some(p), Some(l)) => format!(" {p}:{l}"),
                (Some(p), None) => format!(" {p}"),
                _ => String::new(),
            };
            println!("    {:<8} {}{at}  {}", f.severity, f.rule, f.message);
        }
        if !a.completed && !a.tail.trim().is_empty() {
            // Every line marked, so what the audit printed cannot pass for
            // sc's own lines (RT AU-17).
            println!("    end of what `{}` printed:", a.name);
            for l in a.tail.trim_end().lines() {
                println!("    | {l}");
            }
        }
    }
    if rep.blocking > 0 {
        println!(
            "{} finding(s) reach their audit's block level.",
            rep.blocking
        );
    }
}

fn print_findings(findings: &[sc::integrity::Finding]) {
    for f in findings {
        let level = match f.level {
            sc::integrity::Level::Block => "BLOCK",
            sc::integrity::Level::Warn => "warn ",
        };
        match f.line {
            Some(l) => println!("{level} {}:{l}  {}: {}", f.path, f.rule, f.detail),
            None => println!("{level} {}  {}: {}", f.path, f.rule, f.detail),
        }
    }
}

/// The vault that travels with a remote: `<remote>/vault`, opened with the
/// same key as the local one. It holds only ciphertext. Created on the
/// first push when the local vault is configured.
pub(crate) fn remote_vault(
    remote: &Path,
    create: bool,
) -> Result<Option<vault::Vault>, Box<dyn std::error::Error>> {
    if std::env::var_os(config::VAULT_DIR).is_none() && config::vault_dir().is_err() {
        return Ok(None);
    }
    let key = config::vault_key_from_env()?;
    let dir = remote.join("vault");
    if dir.join("vault.json").is_file() {
        Ok(Some(config::remember(vault::Vault::open(&dir, &key)?)?))
    } else if create {
        Ok(Some(config::remember(vault::Vault::init(&dir, &key)?)?))
    } else {
        Ok(None)
    }
}

/// What came with something that failed and would not be said again.
pub(crate) fn or_notes<T, E>(host: &Remote, done: Result<T, E>) -> Result<T, E> {
    if done.is_err() {
        for n in host.notes() {
            eprintln!("{n}");
        }
    }
    done
}

/// The first line of a commit's message. Whoever made the commit wrote it, and
/// whatever program they used: it must not act on the terminal of who reads it.
fn title(message: &str) -> String {
    clean_line(message.lines().next().unwrap_or(""))
}

/// Who made a commit, likewise.
fn named(by: &By) -> String {
    clean_line(&by.display())
}

fn sync_report(
    res: &sc::repo::SyncResult,
    json: bool,
    word: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if json {
        println!("{}", serde_json::to_string(res)?);
        return Ok(());
    }
    let tip = res.tip.as_deref().map_or("-", short);
    match res.outcome {
        "up-to-date" => println!("{} is up to date ({tip})", res.branch),
        "diverged" => println!(
            "{} moved both here and on the remote. Your commits are safe. Either merge your work on a branch, or run `sc pull --take-remote` to take the remote's {} here (your version is kept as a backup/ branch).",
            res.branch, res.branch
        ),
        o => println!(
            "{o} {} {word} the remote: {} commit(s), {} object(s); now at {tip}",
            res.branch, res.commits, res.objects
        ),
    }
    for why in res.notes.iter().chain(&res.locked) {
        println!("  {why}");
    }
    if res.no_place > 0 {
        println!(
            "  {} approval(s) or check result(s) were NOT kept there: no rules name whose they are, and the commit has too many of that kind already",
            res.no_place
        );
    }
    if res.private > 0 {
        println!(
            "  {} private item(s) sent or taken over, encrypted all the way",
            res.private
        );
    }
    if res.private_skipped > 0 {
        println!(
            "  {} commit(s) have private files that were NOT copied: set SC_VAULT_DIR and the key on this side and sync again",
            res.private_skipped
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(all: &[Listed], answer: &str) -> (bool, String) {
        let mut out = Vec::new();
        let yes = agrees(all, &mut out, &mut answer.as_bytes()).unwrap();
        (yes, String::from_utf8(out).unwrap())
    }

    /// T44: only `yes` is one, and the question says how many it is about.
    #[test]
    fn t44_only_yes_lets_a_list_in() {
        let all = ["c:a.py:1:1", "c:b.py:2:3"].map(|n| Listed::from(n.to_string()));
        for (said, is) in [
            ("yes\n", true),
            ("yes\r\n", true),
            (" yes ", true),
            ("", false),
            ("\n", false),
            ("y\n", false),
            ("YES\n", false),
            ("yes and no\n", false),
            ("no\nyes\n", false),
        ] {
            let (yes, out) = asked(&all, said);
            assert_eq!(yes, is, "{said:?}");
            assert!(
                out.contains("sc:   c:a.py:1:1\nsc:   c:b.py:2:3\n"),
                "{out}"
            );
            assert!(out.trim_end().ends_with("to let all 2 in:"), "{out}");
        }
        let long = format!("{}yes\n", " ".repeat(64));
        assert!(!asked(&all, &long).0);
    }

    /// The lines after the yes show a name as the question did.
    #[test]
    fn t44_a_note_shows_the_same_name() {
        let blob = "ab".repeat(32);
        for (name, is) in [
            ("c:a.py:1:1", "c:a.py:1:1"),
            ("c:a\u{fe0f} (jwt).py:1:1", r#""c:a\u{fe0f} (jwt).py:1:1""#),
        ] {
            assert_eq!(
                note_shown(&format!("{name} (jwt, pem) (contents {blob})")),
                format!("{is} (jwt, pem) (contents abababababab)")
            );
        }
        assert_eq!(note_shown("a\u{1b}[2Kb"), "a [2Kb");
    }

    /// T44: no name wipes another from the screen, passes for what stands
    /// around it, or looks like another one.
    #[test]
    fn t44_names_in_the_question_are_what_they_are() {
        for (name, is) in [
            ("c:a/b-c_1.py:1:1", "c:a/b-c_1.py:1:1"),
            ("\u{1b}[1A\u{1b}[2Kx", r#""\u{1b}[1A\u{1b}[2Kx""#),
            ("a\rb", r#""a\rb""#),
            ("\u{202e}yp", r#""\u{202e}yp""#),
            ("a\u{fe0f}.py", r#""a\u{fe0f}.py""#),
            ("a\u{3164}.py", r#""a\u{3164}.py""#),
            ("a\u{338}.py", r#""a\u{338}.py""#),
            ("a\u{a0}b", r#""a\u{a0}b""#),
            ("a  b", r#""a \u{20}b""#),
            ("m\u{430}de.py", "\"m\u{430}de.py\""),
            ("h\u{e9}.py", "\"h\u{e9}.py\""),
            (r#"a"b"#, r#""a\"b""#),
            (
                "m.py (jwt), the same as t.py",
                "\"m.py (jwt), the same as t.py\"",
            ),
        ] {
            assert_eq!(shown(name), is, "{name:?}");
            // Everywhere a line of the list says something.
            let l = Listed {
                name: name.into(),
                what: Some(format!("jwt, {name}")),
                same_as: Some(name.into()),
                ..Default::default()
            };
            let page = Listed {
                page: Some(name.into()),
                ..Listed::from("x".to_string())
            };
            let out = asked(&[l, page], "").1;
            let odd = |c: char| c != '\n' && (c.is_control() || sc::text::is_invisible(c));
            assert!(!out.contains(odd), "{out:?}");
            // Kinds are apart by a comma, so each part of it is in quotes there.
            let times = if name.contains(", ") { 3 } else { 4 };
            assert_eq!(out.matches(is).count(), times, "{out}");
        }
    }
}
