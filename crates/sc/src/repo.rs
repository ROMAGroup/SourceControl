//! Repository history: snapshots, commits, branches, merging, and the safety
//! net around them. Design: `docs/design.md` ("History").
//!
//! Layout of `.sc/` at the repository root:
//!
//! ```text
//! config.json     format and a random repository id
//! refs.json       current branch and every branch's commit (one atomic file)
//! journal.jsonl   every branch move ever made, appended, never rewritten
//! objects/ab/cd…  public objects (blobs, trees, commits), named by BLAKE3
//! local/          client-only state; never synced (private hashes, merge state)
//! lock            OS-locked while a command changes anything (never deleted)
//! ```
//!
//! Public files are stored here as plaintext. Private files go to the vault
//! (encrypted) together with a manifest of their paths, so the public history
//! shows neither their contents nor their names: a commit only carries a
//! random token naming that manifest. `never` files are not stored at all.

use crate::audit;
use crate::crypto;
use crate::gov::{self, Approval, CheckRecord, CheckRun, Governance, IntegrityMode};
use crate::integrity::{self, Finding, LazyChange, Level};
use crate::policy::{self, Class, Policy, Verdict};
use crate::vault::{self, Vault, VaultError};
use crate::within::Folder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

mod answered;
use answered::{Alike, Secrets};
pub use answered::{Listed, LooksSecret, SecretsAsked, note_text, read_list, write_list};
mod brought;
mod chain;
mod git;
pub(crate) use git::{for_git, git as git_command};
mod graph;
mod held;
mod kept;
mod known;
mod lander;
mod locks;
mod moves;
mod parcel;
mod queue;
mod readable;
mod records;
mod removed;
mod restore;
mod sealed;
mod shape;
mod spelling;
mod stream;
mod unseen;
mod whole;
pub(crate) use git::Mirror;
pub use git::{BridgedBranch, ExportResult, GitOrigin, ImportOpts, ImportResult, tidy};
use held::Before;
pub use lander::{Far, Lander, LanderOpts, Step};
pub use locks::{FileLock, LockEvent};
use moves::{Cleared, Pretend, Refs, Way};
pub use parcel::{Incoming, Outgoing};
pub use queue::{
    Blocked, Clash, Entry as QueueEntry, Live, QueueEvent, QueueState, QueueStatus, Trying, Why,
};
pub use records::{Named, Outbound, Records};
pub use removed::{Ended, Removed};
pub use restore::Restored;
pub use sealed::{Absorbed, Accept, Elsewhere, SEALED, Sent};
use spelling::{AnyCase, Folders, Names, respell, under_any_case};
use stream::{ChangedFile, Target, To, Was};
use unseen::{Private, Whose};
pub use whole::ids_in;

/// Directory holding repository data, at the repository root.
pub const DIR: &str = ".sc";
/// Repository format written by this build.
///
/// 3: the repository lock is an OS lock on `.sc/lock`, and the file stays.
/// Format 2 treated that file's existence as the lock, so an older `sc`
/// must refuse a format 3 repository instead of racing with this one.
pub const FORMAT: u32 = 3;
/// Largest object read into memory. Files can be larger: they are streamed
/// ([`stream`]), and only what needs one whole (a diff, a merge of text,
/// `sc cat`) stops here. (Both limits are small in this crate's own unit
/// tests, which so need no huge files.)
const MAX_OBJECT: u64 = if cfg!(test) { 2 << 20 } else { 1 << 31 };
/// Largest file shown or compared, for callers.
pub const MAX_IN_MEMORY: u64 = MAX_OBJECT;
/// Largest file a commit stores, public or private. A private file this
/// size has a vault manifest of about 35 MiB, well under what the vault
/// reads back (64 MiB).
pub const MAX_FILE: u64 = if cfg!(test) { 6 << 20 } else { 1 << 39 };
/// Largest public blob object: such a file and its `sc-blob\n` header.
const MAX_BLOB: u64 = MAX_FILE + BLOB_HEAD.len() as u64;
/// Largest metadata file read (refs, config, local state).
const MAX_META: u64 = 64 << 20;
/// Largest approval or check record sent to another repository, in bytes.
/// Real records are well under 4 KiB.
const MAX_RECORD: usize = 64 << 10;

/// Errors from repository operations. [`RepoError::exit_code`] maps them to
/// the CLI's exit codes: 1 means "refused for a reason you can fix", 2 means
/// usage or setup.
#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    /// File system error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// Vault error.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// Policy error.
    #[error(transparent)]
    Policy(#[from] policy::PolicyError),
    /// Stored data failed its check.
    #[error("repository data is corrupt: {0}. Run `sc fsck` to see everything that is damaged")]
    Corrupt(String),
    /// Something this computer could not do, whatever it was asked to test.
    #[error("{0}")]
    Computer(String),
    /// A lander that would run what nobody read without a sandbox (T210).
    #[error(
        "no lander is started: the tests of every branch in line would run with all that your account may do, the shared repository included, because {0}. A person can start it with --whole-computer to allow that, where everyone who can put a branch in line is trusted (docs/queue.md, \"Limits\"){1}"
    )]
    NoSandbox(String, &'static str),
    /// Not inside a repository, or one already exists.
    #[error("{0}")]
    Setup(String),
    /// Another command kept the repository locked for the whole wait.
    #[error(
        "another sc command is still changing the repository ({0}) after waiting SC_LOCK_WAIT seconds (default 60). It is running: a command that stops releases the lock by itself. Retry, or set SC_LOCK_WAIT higher"
    )]
    Locked(PathBuf),
    /// A stored file is too large for a command that needs it in memory.
    #[error(
        "{0} is {1} bytes, too large to read into memory here (over {MAX_OBJECT}). Commit, clone, switch, push and pull work with it; showing, diffing and merging it as text do not"
    )]
    TooLarge(String, u64),
    /// A file changed between being checked and being stored.
    #[error("commit refused: {0} changed while it was being committed; run it again")]
    Changed(String),
    /// Bad argument (unknown branch, bad name...).
    #[error("{0}")]
    Usage(String),
    /// Public files contain secrets.
    #[error("commit refused: {} public file(s) contain what looks like a secret: {}. Move the secret to `sc vault put`, or make the file private in .sc-visibility", .0.len(), all_of(.0))]
    Blocked(Vec<String>),
    /// Commits made elsewhere bring public files with secrets.
    #[error("{0}")]
    Secrets(String),
    /// A policy change would make files public.
    #[error("commit refused: this makes {} file(s) public that were not, by name or by contents: {}. Mark them `private` or `never` in .sc-visibility, or a person must confirm with --allow-exposure{}", .0.len(), all_of(.0), .0.also)]
    Exposure(Asked),
    /// The rules would let everyone read what they kept closed.
    #[error("commit refused: .sc-visibility now makes public {}. The next file there would be for everyone to read. Put the rule back, or a person must confirm with --allow-exposure", .0.join(", "))]
    RulesOpen(Vec<String>),
    /// A branch would get rules that let everyone read what its rules kept
    /// closed, by another way than a commit here.
    #[error("refused: this gives {branch} rules that make public {}, and no commit it brings says that a person agreed, or that was taken back since. {} {}", .opens.join(", "), if *.is_new { format!("There is no {branch} yet, and none was made.") } else { format!("{branch} stays as it is.") }, if *.served { "A host takes no flag for this, only what is in a commit: a person who agrees puts the rule back in one commit, makes the change again in the next with `sc commit --allow-exposure`, and pushes both" } else if *.agent { "A person has to run this, with --allow-exposure if they agree" } else { "If you agree, run it again with --allow-exposure" })]
    RulesArrive {
        /// Which branch.
        branch: String,
        /// It was not here before.
        is_new: bool,
        /// Each rule that kept something closed, and the one that opens it.
        opens: Vec<String>,
        /// An agent asked for it, who cannot agree.
        agent: bool,
        /// A host says so, to whoever sent it.
        served: bool,
    },
    /// Public files an agent would take away from everyone.
    #[error("commit refused: .sc-visibility here takes {} file(s) out of what is public: {}. This commit would delete them for everyone who takes it. A person makes this change (with the vault open, private files are kept)", .0.len(), .0.join(", "))]
    Hidden(Vec<String>),
    /// A policy change would take private files out of the repository.
    #[error("commit refused: .sc-visibility now says `never` for {} private file(s) this repository holds: {}. Later versions of them would be kept nowhere. Change the rule, or a person confirms with --allow-exposure{}", .0.len(), all_of(.0), .0.also)]
    Dropped(Asked),
    /// The commit would store files that were never to be stored.
    #[error("commit refused: {} file(s) that were never stored would go into the vault: {}. Mark them `never` in .sc-visibility, or a person must confirm with --allow-exposure{}", .0.len(), all_of(.0), .0.also)]
    NoLongerNever(Asked),
    /// What an import brings in is closed here, by name or by contents.
    #[error("import refused: it opens {} file(s) that are private here or never stored, by name or by contents: {}. Nothing was brought in. Mark them `private` or `never` in .sc-visibility, or {}", .files.len(), all_of(.files), if *.agent { "leave this import to a person: an agent cannot agree to it" } else { "a person must confirm with --allow-exposure" })]
    ImportOpens {
        /// Each with the Git commit that has it.
        files: Vec<String>,
        /// An agent asked.
        agent: bool,
    },
    /// The commit has private files but no vault is configured. Only where
    /// `--skip-private` is a way on; elsewhere [`RepoError::OnlyInVault`].
    #[error(
        "{0} private file(s) need the vault: `sc private setup` makes one (docs/private-files.md), or set SC_VAULT_DIR and SC_VAULT_KEY_FILE, or pass --skip-private to leave them out of this commit"
    )]
    NeedVault(usize),
    /// The same for the commit that ends a merge, which has no such option.
    #[error(
        "the files are merged, but the commit needs private files that you cannot open here. Leave those as they are with `sc commit --skip-private`, or drop the merge with `sc merge --abort`. To open them: {OPEN_VAULT}. Then run `sc commit`, or, if the other side changed some of them, drop the merge and merge again"
    )]
    MergeNeedsVault,
    /// The merge in progress began when nobody here could read the private
    /// files, so what comes out lacks what the other side did to them.
    #[error(
        "this merge began when the private files could not be read here, and the other side changed some of them. Run `sc merge --abort` and merge again: now it takes them in. Copy elsewhere what you settled by hand"
    )]
    MergeAgain,
    /// The last look at a new commit ([`Repo::new_commit`]).
    #[error(
        "refused: this would take away private files of commit {}, and nothing says that somebody who can read them deleted them. No branch was changed. Leave them as they are with `sc commit --skip-private`; or, to delete them: {OPEN_VAULT}. Then run it again", &.0[..12]
    )]
    WouldLose(String),
    /// The same for the commit of a merge, where a person can look first.
    #[error(
        "the files are merged, but not committed: what came out has fewer private files than commit {}, and nobody deleted those. Perhaps one side moved a file that the other made private. `sc status` names them. `sc commit` goes on with what is in the folder, `sc merge --abort` goes back", &.0[..12]
    )]
    MergeDrops(String),
    /// The same in an import, for a commit of Git's.
    #[error(
        "refused: the commit {} of Git would take away private files here. It deleted them, or they were left out for want of the vault. No branch was changed. To go on: {OPEN_VAULT}. Then import again", &.0[..12]
    )]
    ImportWouldLose(String),
    /// What this has to read or write is only in the vault.
    #[error("this needs private files that are only in the vault: {OPEN_VAULT}. Then run it again")]
    OnlyInVault,
    /// A commit to go to has other private files than the ones here (so
    /// many), and without the vault nothing says which.
    #[error(
        "the private files of {0} differ from the {1} here, and only the vault tells how. Nothing was changed. To go on: {OPEN_VAULT}. Then run it again"
    )]
    PrivateDiffer(String, usize),
    /// This vault does not have the private files of a commit. `true`: this
    /// person can read others of the repository.
    #[error(
        "the private files of commit {} are locked for you: {}", &.0[..12], lets_in(*.1)
    )]
    NotShared(String, bool),
    /// The same for a commit, where `--skip-private` is a way on.
    #[error(
        "the private files of commit {} are locked for you: {}. To commit public files next to them all the same: --skip-private", &.0[..12], lets_in(*.1)
    )]
    CommitLocked(String, bool),
    /// One side of a merge has private files that this person cannot open.
    /// Taken for deleted, they would go from the other side as well.
    #[error(
        "the private files of commit {} are locked for you, so this merge would take yours away: {}. {}Nothing was changed", &.0[..12], lets_in(*.2), .1.as_ref().map_or_else(String::new, |b| format!("That commit is on {b}: run it there (`sc switch {b}`), then merge again. "))
    )]
    MergesLocked(String, Option<String>, bool),
    /// Nothing changed.
    #[error("nothing to commit: the working tree matches {0}")]
    NothingToCommit(String),
    /// Uncommitted changes would be lost.
    #[error("refused: uncommitted changes in {}. Commit them first", .0.join(", "))]
    Dirty(Vec<String>),
    /// A governance rule refused the action.
    #[error("refused by .sc-governance: {0}")]
    Governance(String),
    /// A file lock refused the action (docs/locks.md).
    #[error("refused: {0}")]
    FileLocked(String),
    /// The change weakens the tests.
    #[error("commit refused: this change weakens the tests in {} place(s): {}. An agent cannot commit this. If it is intended, a person makes the commit (no --agent or SC_AGENT), and on a protected branch a person approves it. See `sc integrity`", .0.len(), .0.iter().map(|f| match f.line { Some(l) => format!("{}:{l} {} ({})", f.path, f.rule, f.detail), None => format!("{} {} ({})", f.path, f.rule, f.detail) }).collect::<Vec<_>>().join("; "))]
    Integrity(Vec<Finding>),
    /// A check (build or tests) failed or is missing.
    #[error("{0}")]
    Checks(String),
    /// The remote has commits this side lacks.
    #[error("{0}")]
    Behind(String),
    /// Private text was given out there since what is pushed was judged.
    #[error(
        "private text was given out in the shared repository meanwhile, so the merge has to be looked at again; no branch moved"
    )]
    GivenOut,
    /// The remote will not land this by itself; merge on your own side.
    #[error(
        "the remote cannot land this by itself: {0}. Merge on your side instead: `sc pull`, `sc merge <branch>`, `sc push`"
    )]
    NeedsLocalMerge(String),
    /// A merge has conflicts to resolve.
    #[error("merge has {} conflict(s): {}. Fix the files, then `sc commit`; or `sc merge --abort`", .0.len(), .0.join(", "))]
    Conflicts(Vec<String>),
    /// The host with the shared repository says no, in its words.
    #[error("the host says: {0}")]
    Host(String),
    /// It is out of reach just now; nobody here is at fault.
    #[error("{0}")]
    Away(String),
    /// Told to end before it was done (`sc queue run`): it decided nothing.
    #[error("stopped before it was done; nothing was decided")]
    Stopped,
}

/// How somebody comes to read private files that they cannot open here.
pub const OPEN_VAULT: &str = "`sc private setup` makes a vault, or set SC_VAULT_DIR and SC_VAULT_KEY_FILE; if you were not let in yet, someone who can read them runs `sc private share` for you, and you run `sc pull` (docs/private-files.md)";

/// What gets a person the private files of a commit that their vault cannot
/// open. `reads`: they can open others of the repository.
fn lets_in(reads: bool) -> &'static str {
    if reads {
        return CANNOT_OPEN;
    }
    "`sc pull` once someone who can read them ran `sc private share` for you (docs/private-files.md)"
}

/// What a person who can read a repository's private files does about a commit
/// whose private files they cannot open.
pub(crate) const CANNOT_OPEN: &str = "either someone took you out of those who can read them, and you ask for `sc private share`; or whoever made that commit (`sc log`) sent something else in their place, and `sc private restore` goes on from the last ones you can read (docs/private-files.md)";

impl RepoError {
    /// What is wrong with this computer, when that is what this says and
    /// not something about what was asked. Names no place on it.
    fn computers(&self) -> Option<String> {
        match self {
            RepoError::Io(e) | RepoError::Vault(VaultError::Io(e)) => out_of(e).map(String::from),
            RepoError::Computer(why) => Some(why.clone()),
            _ => None,
        }
    }

    /// Whether its text can quote lines of `.sc-visibility`, which may be
    /// private. A new error that does belongs here.
    fn quotes_rules(&self) -> bool {
        matches!(
            self,
            RepoError::Exposure(_)
                | RepoError::Dropped(_)
                | RepoError::NoLongerNever(_)
                | RepoError::RulesOpen(_)
                | RepoError::RulesArrive { .. }
                | RepoError::Policy(_)
        )
    }

    /// CLI exit code: 1 for refusals the caller can fix, 2 otherwise.
    pub fn exit_code(&self) -> u8 {
        match self {
            RepoError::Blocked(_)
            | RepoError::Secrets(_)
            | RepoError::Exposure(_)
            | RepoError::Hidden(_)
            | RepoError::Dropped(_)
            | RepoError::NoLongerNever(_)
            | RepoError::RulesOpen(_)
            | RepoError::RulesArrive { .. }
            | RepoError::ImportOpens { .. }
            | RepoError::NothingToCommit(_)
            | RepoError::Dirty(_)
            | RepoError::Changed(_)
            | RepoError::Conflicts(_)
            | RepoError::Integrity(_)
            | RepoError::Behind(_)
            | RepoError::GivenOut
            | RepoError::NeedsLocalMerge(_)
            | RepoError::Checks(_)
            | RepoError::Governance(_)
            | RepoError::Host(_)
            | RepoError::MergesLocked(..)
            | RepoError::FileLocked(_) => 1,
            _ => 2,
        }
    }
}

type Result<T> = std::result::Result<T, RepoError>;

/// Who made a change. People and agents are recorded separately so it is
/// always clear which agent, which model and which person was responsible.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct By {
    /// The person responsible (who did it, or who the agent works for).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub person: Option<String>,
    /// The agent that made it, if any.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub agent: Option<String>,
    /// The agent's model, if any.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub model: Option<String>,
}

impl By {
    /// Short human form: "agent (model) for person".
    pub fn display(&self) -> String {
        let mut s = String::new();
        if let Some(a) = &self.agent {
            s.push_str(a);
            if let Some(m) = &self.model {
                s.push_str(&format!(" ({m})"));
            }
            if let Some(p) = &self.person {
                s.push_str(&format!(" for {p}"));
            }
        } else if let Some(p) = &self.person {
            s.push_str(p);
        } else {
            s.push_str("unknown");
        }
        s
    }
}

/// A commit as stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Commit {
    /// Format version.
    pub format: u32,
    /// Parent commit ids (two for a merge).
    pub parents: Vec<String>,
    /// Id of the public tree.
    pub tree: String,
    /// Names this commit's private manifest in the vault, and is a promise of
    /// what it lists (`repo/sealed.rs`); random in commits of before.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub private: Option<String>,
    /// Its maker says: every parent whose private files are not kept here had
    /// some that they could read (`repo/kept.rs`). Commits of before, and those
    /// that keep them, do not have it.
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub replaces_private: bool,
    /// Message.
    pub message: String,
    /// Who made it.
    pub by: By,
    /// Seconds since the Unix epoch.
    pub time: u64,
    /// Paths this commit made public through a policy change, confirmed by a
    /// person. Only the rules file: the rules open more, but no file yet.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub exposed: Vec<String>,
    /// The Git commit this one was imported from (`sc git import`).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub git: Option<GitOrigin>,
}

/// One directory of public files. Unchanged directories keep their id from
/// commit to commit, so a commit writes only the directories on the path to
/// what changed. (Format 1 stored one flat tree with whole paths as names;
/// it is still read.)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct Tree {
    /// File name to blob id.
    files: BTreeMap<String, String>,
    /// Directory name to tree id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    dirs: BTreeMap<String, String>,
}

impl Tree {
    /// In format 1: whole paths as names.
    fn is_flat(&self) -> bool {
        self.dirs.is_empty() && self.files.keys().any(|n| n.contains('/'))
    }
}

/// Deepest directory nesting read from a tree.
const MAX_DEPTH: usize = 128;

/// What the working tree looked like when it was last hashed, so unchanged
/// files (same size, modification time, change time and inode) are not read
/// again. Client-only.
#[derive(Debug, Default, Serialize, Deserialize)]
struct StatIndex {
    /// When the index was written, in nanoseconds since the Unix epoch.
    saved_ns: u128,
    /// BLAKE3 of the `.sc-visibility` text the classes below came from.
    #[serde(default)]
    policy: String,
    /// Path to what the file looked like. An index written before the
    /// change time and inode were kept holds 4-item entries, fails to
    /// parse and is rebuilt once: it is only a cache.
    files: BTreeMap<String, StatEntry>,
}

/// One file in the [`StatIndex`]: size, modification time in ns, change
/// time in ns, inode, is public, key. The change time and inode are 0 where
/// the OS has none (Windows); there the cache rests on size and
/// modification time alone, as before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StatEntry(u64, u128, u128, u64, bool, String);

/// How the file `p` of a listed tree looked, if that says anything.
fn seen_in(work: &[WorkEntry], p: &str) -> Option<Stamp> {
    let at = work.binary_search_by(|e| e.rel.as_str().cmp(p)).ok()?;
    work[at].seen
}

fn as_snapshot(work: impl IntoIterator<Item = WorkEntry>) -> Snapshot {
    let entry = |e: WorkEntry| {
        let (class, key) = (e.class, e.key);
        (e.rel, Entry { class, key })
    };
    work.into_iter().map(entry).collect()
}

/// A file in the working tree, hashed (or taken from the stat index).
#[derive(Clone)]
struct WorkEntry {
    rel: String,
    abs: PathBuf,
    class: Class,
    key: String,
    /// Size when it was listed.
    size: u64,
    /// How to tell without reading it that it still is what was listed.
    /// `None` when it was changed so recently that it cannot be told.
    seen: Option<Stamp>,
}

/// What the file system says about a file besides its contents: size,
/// modification time, change time and inode (as in [`WorkFile`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp(u64, u128, u128, u64);

impl Stamp {
    fn of(m: &fs::Metadata) -> Stamp {
        let mtime_ns = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let (ctime_ns, ino) = change_stamp(m);
        Stamp(m.len(), mtime_ns, ctime_ns, ino)
    }

    /// Whether any edit after `now_ns` must give another stamp: the times
    /// in this one are more than a tick of the file system's clock older.
    /// Times in whole seconds are taken to come from one that ticks every
    /// two (FAT); others tick at least every 16 ms.
    fn settled(&self, now_ns: u128) -> bool {
        let Stamp(_, mtime, ctime, _) = *self;
        let whole = |ns: u128| ns.is_multiple_of(1_000_000_000);
        let tick = if whole(mtime) && whole(ctime) {
            2_000_000_000
        } else {
            50_000_000
        };
        mtime != 0 && mtime.max(ctime) + tick < now_ns
    }
}

/// Runs `f` over `items` on a few threads, keeping order. Small inputs run inline.
fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    par_map_min(items, 8, f)
}

/// [`par_map`] that goes parallel from `min` items (for slow per-item work
/// such as flushing a file to disk).
///
/// Items are handed out a few at a time as threads become free, so one
/// thread is not left with all the large files. Of many, some hundreds at a
/// time: threads that work in one directory wait for each other.
fn par_map_min<T: Sync, R: Send>(items: &[T], min: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = crate::scan::cores().min(items.len().max(1));
    if items.len() < min || threads < 2 {
        return items.iter().map(f).collect();
    }
    let share = (items.len() / (threads * 16)).clamp(1, 512);
    let next = AtomicUsize::new(0);
    let work = || {
        let mut out: Vec<(usize, Vec<R>)> = Vec::new();
        loop {
            let at = next.fetch_add(share, Relaxed);
            let Some(rest) = items.get(at..).filter(|r| !r.is_empty()) else {
                return out;
            };
            out.push((at, rest.iter().take(share).map(&f).collect()));
        }
    };
    let mut parts: Vec<(usize, Vec<R>)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads).map(|_| s.spawn(work)).collect();
        hs.into_iter()
            .flat_map(|h| h.join().expect("worker thread panicked"))
            .collect()
    });
    parts.sort_unstable_by_key(|p| p.0);
    parts.into_iter().flat_map(|p| p.1).collect()
}

/// [`par_map_min`] for work that can fail: after one failure no new item is
/// started, and that error is returned.
fn try_par_map<T: Sync, R: Send>(
    items: &[T],
    min: usize,
    f: impl Fn(&T) -> Result<R> + Sync,
) -> Result<Vec<R>> {
    let failed = AtomicBool::new(false);
    let done = par_map_min(items, min, |t| {
        if failed.load(Relaxed) {
            return None;
        }
        let r = f(t);
        if r.is_err() {
            failed.store(true, Relaxed);
        }
        Some(r)
    });
    // Only items after a failure were skipped, so an error is in there.
    done.into_iter().flatten().collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PrivateManifest {
    /// Path to BLAKE3 of contents; contents live in the vault under [`blob_name`].
    files: BTreeMap<String, String>,
    /// With what the token of the commit is a promise of `files`
    /// (`repo/sealed.rs`). None in those of before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    salt: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Config {
    format: u32,
    id: String,
    /// No working tree is kept here: a place to push to and pull from.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    bare: bool,
}

/// A branch move for [`Repo::arrived_protected`]: old tip, new tip, and
/// `main`'s tip just before the move.
type Move = (Option<String>, String, Option<String>);

/// One line of the journal: a branch moved.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Seconds since the Unix epoch.
    pub time: u64,
    /// Branch that moved.
    pub branch: String,
    /// Commit before (none: the branch did not exist).
    pub old: Option<String>,
    /// Commit after (none: the branch was removed).
    pub new: Option<String>,
    /// What happened: commit, merge, branch, undo, approve...
    pub action: String,
    /// Who.
    pub by: By,
    /// BLAKE3 of the previous journal line: the chain that makes the
    /// journal tamper-evident (`sc audit`).
    #[serde(default)]
    pub prev: String,
    /// Public files that look like they hold a secret, and that a person let
    /// in with this move: where each is, its kind and its contents' id.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets_allowed: Vec<String>,
    /// Commits that somebody else than `by` made, came with this move, and
    /// carry a yes to making something public: each with who said it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub yes_brought: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct LocalMerge {
    theirs: String,
    branch: String,
    /// Protected paths this merge was approved to change, with the approved
    /// content key (none: approved deletion).
    #[serde(default)]
    approved: BTreeMap<String, Option<String>>,
    /// An approval allows this merge through a freeze.
    #[serde(default)]
    freeze_override: bool,
    /// Conflicts still to settle, as data (`sc conflicts`, `sc resolve`).
    #[serde(default)]
    conflicts: Vec<Conflict>,
    /// The branch's checks must pass on the merged result before it commits.
    #[serde(default)]
    needs_checks: bool,
    /// Files that are private on a side the merge took them from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    from_private: Vec<String>,
    /// New files here that the merge gave other contents than theirs have.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    wrote: Snapshot,
    /// Before the merge the private files of this branch were not in the
    /// folder; and those of the merged one could not be read, so none came.
    #[serde(default)]
    unseen: (bool, bool),
    /// Where the merge leaves a folder in two spellings: the files in such
    /// folders, as it calls them ([`Folders`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    in_mixed: Vec<String>,
}

/// One file in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Visibility class when stored.
    pub class: Class,
    /// Public: blob id. Private: BLAKE3 of the contents.
    pub key: String,
}

/// A whole tree at one point: path to entry.
pub type Snapshot = BTreeMap<String, Entry>;

/// One changed path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// Path.
    pub path: String,
    /// `added`, `modified`, `deleted`, or `reclassified` (same contents, new class).
    pub change: &'static str,
    /// Class now (or before, for a deletion).
    pub class: Class,
}

/// Options for [`Repo::commit`].
#[derive(Debug, Clone, Default)]
pub struct CommitOpts {
    /// Message.
    pub message: String,
    /// Who.
    pub by: By,
    /// A person confirmed that a policy change may make files public.
    pub allow_exposure: bool,
    /// Leave private files out instead of failing without a vault.
    pub skip_private: bool,
}

/// What [`Repo::commit`] did.
#[derive(Debug, Clone, Serialize)]
pub struct CommitResult {
    /// New commit id.
    pub id: String,
    /// Branch it went on.
    pub branch: String,
    /// What changed against the first parent.
    pub changes: Vec<Change>,
    /// Public files a person should look at (not blocked).
    pub review: Vec<String>,
    /// Private files left out because of --skip-private.
    pub skipped_private: usize,
    /// Paths made public by a confirmed policy change.
    pub exposed: Vec<String>,
    /// What the rules open for files to come, confirmed by a person.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub opened: Vec<String>,
    /// Files that were never stored and now are, encrypted, confirmed by a
    /// person.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub no_longer_never: Vec<String>,
    /// Test-integrity findings in this change (a person may commit them;
    /// an agent may only commit warnings).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub integrity: Vec<Finding>,
}

/// What [`Repo::merge`] did (or, for a preview, would do).
#[derive(Debug, Clone, Serialize)]
pub struct MergeResult {
    /// `up-to-date`, `fast-forward`, `merged` or `conflicts`; a preview
    /// says `would-fast-forward`, `would-merge`, `would-conflict` or
    /// `needs-vault` ([`Forecast::outcome`]).
    pub outcome: &'static str,
    /// Commit now at the branch, when the merge finished.
    pub commit: Option<String>,
    /// Paths with conflicts, one line each, for people.
    pub conflicts: Vec<String>,
    /// The same conflicts as data: every region with base, ours and
    /// theirs, and who changed the file on each side and why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<Conflict>,
    /// What the merge settled by itself beyond plain line merging (a file
    /// one side moved, edits to different words of one line), so it can be
    /// checked rather than trusted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub auto: Vec<AutoNote>,
}

/// Why a commit touched a file: used to explain each side of a conflict.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Intent {
    /// Commit id.
    pub commit: String,
    /// Who (agent, model, person).
    pub by: String,
    /// The commit message.
    pub message: String,
}

/// One conflict, as data an agent can resolve without parsing markers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Conflict {
    /// Path.
    pub path: String,
    /// `text`, `binary`, `delete-vs-change` or `both-moved`; in a forecast
    /// also `same-name`: a merge refuses two such files.
    pub kind: String,
    /// For text: the merged file piece by piece (clean runs and conflicts).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pieces: Vec<crate::merge::Piece>,
    /// Commits on our side that changed this file, newest first.
    pub ours_by: Vec<Intent>,
    /// Commits on their side that changed this file, newest first.
    pub theirs_by: Vec<Intent>,
    /// What was left in the working tree, and how to settle it.
    pub hint: String,
}

/// Whether [`Repo::touched`] goes on where it cannot read which private files
/// a commit has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Blind {
    No,
    /// Where this vault was not let in.
    Unshared,
    /// Always: it is asked about public files only.
    Public,
}

impl Blind {
    fn may(self, e: &RepoError) -> bool {
        match e {
            RepoError::NotShared(..) => self != Blind::No,
            RepoError::OnlyInVault => self == Blind::Public,
            _ => false,
        }
    }
}

/// A conflict of the merge in progress, and how its file stands now.
#[derive(Debug, Clone, Serialize)]
pub struct ConflictNow {
    /// What the merge recorded.
    #[serde(flatten)]
    pub conflict: Conflict,
    /// The merge's marks are still in the file: `sc commit` refuses it.
    pub marks: bool,
    /// The file is no longer what the merge left (where that was no text with
    /// marks: nor either side's copy): someone worked on it, and `sc resolve`
    /// would replace that.
    pub edited: bool,
    /// Of a `delete-vs-change`, the side that deleted it: taking that one
    /// deletes the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_by: Option<&'static str>,
}

/// Something a merge settled by itself that a plain line merge would not.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoNote {
    /// Path (the new path, for a move).
    pub path: String,
    /// `moved` (one side moved the file, the other's edit followed it) or
    /// `words` (both edited the same lines, different words).
    pub how: String,
    /// Detail for people.
    pub detail: String,
}

/// How one other branch would merge into the current one right now.
#[derive(Debug, Clone, Serialize)]
pub struct Forecast {
    /// The other branch.
    pub branch: String,
    /// Its commit.
    pub tip: String,
    /// Who made its last commit.
    pub by: String,
    /// Where it left this branch: `sc diff <base> <tip>` is what it brings.
    /// None when they share no history.
    pub base: Option<String>,
    /// `up-to-date`, `would-fast-forward`, `would-merge`, `would-conflict`, or
    /// `needs-vault`: asked without the vault, and the merge would refuse
    /// without it before it changed anything. Conflicts that can be told all
    /// the same are: then it is `would-conflict`. Or `same-name`: it would
    /// refuse the two files in `conflicts`, one of which is to be renamed.
    pub outcome: &'static str,
    /// Files both branches changed since they split.
    pub shared_files: Vec<String>,
    /// Paths that would conflict.
    pub conflicts: Vec<String>,
}

/// A merge worked out in memory, before anything is written.
struct MergePlan {
    /// Entries taken as they are from one side.
    result: Snapshot,
    /// Files the merge wrote itself (merged text, possibly with markers).
    contents: BTreeMap<String, Vec<u8>>,
    conflicts: Vec<Conflict>,
    auto: Vec<AutoNote>,
    /// Files both sides changed since the base.
    shared: Vec<String>,
    /// Files that are private on a side they were taken from.
    from_private: Vec<String>,
}

const BINARY_CONFLICT: &str =
    "binary file changed on both sides: ours is kept; `sc resolve <path> --take theirs` for theirs";

/// Seconds since the Unix epoch as `YYYY-MM-DD HH:MM UTC`.
pub fn utc_time(t: u64) -> String {
    // UTC date and time without a date library (civil-from-days).
    let days = (t / 86400) as i64;
    let secs = t % 86400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        secs % 3600 / 60
    )
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn random_hex(n: usize) -> Result<String> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|_| io::Error::other("random failed"))?;
    Ok(crypto::hex(&b))
}

/// A new temporary name, never used twice.
fn temp_name() -> io::Result<String> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
    Ok(format!(".tmp-{}", crypto::hex(&rnd)))
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let f = vault::retry_io(|| fs::File::open(path))?;
    // Sized from the file, so a large object is read in one allocation
    // instead of growing (and briefly holding two copies) as it is read.
    let hint = f.metadata().map_or(0, |m| m.len().min(cap));
    let mut buf = Vec::new();
    // An error when there is not that much memory, not an abort.
    buf.try_reserve_exact(usize::try_from(hint).unwrap_or(0))
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    f.take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(RepoError::Corrupt(format!(
            "{} is larger than allowed",
            path.display()
        )));
    }
    Ok(buf)
}

/// A missing object file is damage to the repository, not an I/O fault.
fn missing(id: &str, e: io::Error) -> RepoError {
    if e.kind() == io::ErrorKind::NotFound {
        RepoError::Corrupt(format!("object {id} is missing"))
    } else {
        RepoError::Io(e)
    }
}

#[cfg(all(test, unix))]
thread_local! {
    /// Directories `sync_dirs` flushed on this thread, for tests: no other
    /// way to see a directory flush from inside the process.
    static FLUSHED: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Flushes directories, so the files just renamed into them survive a
/// crash. One flush per directory covers every rename in it.
fn sync_dirs(dirs: &[PathBuf]) -> io::Result<()> {
    #[cfg(unix)]
    for d in dirs {
        fs::File::open(d)?.sync_all()?;
        #[cfg(test)]
        FLUSHED.with(|f| f.borrow_mut().push(d.clone()));
    }
    #[cfg(not(unix))]
    let _ = dirs;
    Ok(())
}

/// The lines of `text` that a side with `have` takes from another. Only
/// well-formed records of a sane size travel, each once: a junk record cannot
/// fill the receiver's file until a real approval no longer fits (RF-17,
/// RF-18).
fn new_records(have: &str, text: &str) -> String {
    let mut have: HashSet<&str> = have.lines().collect();
    let mut add = String::new();
    for l in text.lines() {
        let ok = l.len() <= MAX_RECORD
            && (serde_json::from_str::<Approval>(l).is_ok()
                || serde_json::from_str::<CheckRecord>(l).is_ok());
        if ok && have.insert(l) {
            add.push_str(l);
            add.push('\n');
        }
    }
    add
}

pub(crate) fn is_id(s: &str) -> bool {
    s.len() == 64
        && s.as_bytes()
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Checks a branch name: letters, digits, `.`, `_`, `-`, `/` between parts.
pub fn check_branch_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 100
        && !name.starts_with('-')
        && name.split('/').all(|p| {
            !p.is_empty()
                && p != "."
                && p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        });
    if ok {
        Ok(())
    } else {
        Err(RepoError::Usage(format!(
            "invalid branch name {name:?}: use letters, digits, '.', '_', '-' and '/' between parts"
        )))
    }
}

/// Checks a stored path: relative, `/`-separated, no `.`/`..`/empty parts,
/// no control or invisible format characters, not inside `.sc`. Paths come
/// from trees another client wrote, so a hostile tree must not be able to
/// write outside the working tree.
pub(crate) fn check_stored_path(p: &str) -> Result<()> {
    let bad = p.is_empty()
        || p.len() > 4096
        || p.starts_with('/')
        || has_unstorable(p)
        || p.split('/').any(bad_component);
    if bad {
        Err(RepoError::Corrupt(format!("unsafe path in tree: {p:?}")))
    } else {
        Ok(())
    }
}

/// [`bad_component`] plus the characters no stored name may contain.
fn bad_name(c: &str) -> bool {
    bad_component(c) || c.len() > 255 || has_unstorable(c)
}

/// A character no stored path holds anywhere: `\`, `:`, and control and
/// format characters ([`check_stored_path`]). The policy's rule form check
/// reads `[...]` classes with it, so a `private` class padded with such a
/// character is read for what it can really match (red team of #68).
pub(crate) fn unstorable_char(c: char) -> bool {
    c == '\\' || c == ':' || c.is_control() || crate::text::is_format_char(c)
}

/// Whether one of them is in `s`. Asked about every path of every tree, and
/// nearly all are plain ASCII, where few bytes are such a character.
fn has_unstorable(s: &str) -> bool {
    if s.is_ascii() {
        return (s.as_bytes().iter()).any(|b| matches!(b, b'\\' | b':' | 0..=0x1f | 0x7f));
    }
    s.chars().any(unstorable_char)
}

/// A path part that is unsafe or would mean something else on some OS:
/// empty, `.`/`..`, `.sc`/`.git` in any case (and with Windows' ignored
/// trailing dots and spaces), a trailing dot or space, or a Windows device
/// name such as `CON` or `nul.txt`. Refused everywhere so a tree that is
/// safe on one OS is safe on all of them. A `private` rule that can only
/// match such names is refused (`policy::stored`).
pub(crate) fn bad_component(c: &str) -> bool {
    if c.is_empty() || c == "." || c == ".." || c.ends_with('.') || c.ends_with(' ') {
        return true;
    }
    if c.eq_ignore_ascii_case(DIR) || c.eq_ignore_ascii_case(".git") {
        return true;
    }
    // Windows 8.3 short names (`GIT~1` is `.git`) (RT-H3b).
    let b = c.as_bytes();
    if b.contains(&b'~') && b.windows(2).any(|w| w[0] == b'~' && w[1].is_ascii_digit()) {
        return true;
    }
    let stem = &b[..c.find('.').unwrap_or(b.len())];
    let is = |names: &[&str], s: &[u8]| names.iter().any(|n| s.eq_ignore_ascii_case(n.as_bytes()));
    match stem.len() {
        3 => is(&["con", "prn", "aux", "nul"], stem),
        4 => stem[3].is_ascii_digit() && is(&["com", "lpt"], &stem[..3]),
        _ => false,
    }
}

fn blob_name(repo_id: &str, hash: &str) -> String {
    format!("sc-repo/{repo_id}/blob/{hash}")
}

fn manifest_name(repo_id: &str, token: &str) -> String {
    format!("sc-repo/{repo_id}/snap/{token}")
}

/// The header in front of a public file's bytes in its blob object.
const BLOB_HEAD: &[u8] = b"sc-blob\n";

/// Object id of a public blob with these contents. Same as hashing
/// `framed("blob", data)`, without copying the data.
pub fn blob_id(data: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(BLOB_HEAD);
    h.update(data);
    crypto::hex(h.finalize().as_bytes())
}

/// The key of a working file, read in small pieces so memory stays flat
/// however large the file is: its blob id when public, else its content
/// hash. Gives exactly what [`blob_id`] or [`content_hash`] give for the
/// whole contents.
fn hash_file(path: &Path, public: bool) -> io::Result<String> {
    let mut h = blake3::Hasher::new();
    if public {
        h.update(BLOB_HEAD);
    }
    h.update_reader(policy::open_plain(path)?)?;
    Ok(crypto::hex(h.finalize().as_bytes()))
}

/// `fs::copy` of a working file, permissions too, that never waits for a
/// pipe put in its place.
fn copy_plain(e: &WorkEntry, to: &Path) -> io::Result<()> {
    let mut from = crate::within::read_below(&e.abs, &e.rel)?;
    let mut to = fs::File::create(to)?;
    io::copy(&mut from, &mut to)?;
    to.set_permissions(from.metadata()?.permissions())
}

/// A changed file's bytes, read once into a buffer that already starts
/// with the blob header, so the object written for a public file is this
/// same buffer rather than a second copy of the file. Derefs to the file's
/// own bytes.
struct FileBytes(Vec<u8>);

impl FileBytes {
    #[cfg(test)]
    fn read(path: &Path) -> io::Result<FileBytes> {
        Ok(FileBytes::read_up_to(&fs::File::open(path)?, u64::MAX - 1)?.expect("no limit"))
    }

    /// `None` when the file is longer than `cap`.
    fn read_up_to(f: &fs::File, cap: u64) -> io::Result<Option<FileBytes>> {
        let len = usize::try_from(f.metadata()?.len().min(cap)).unwrap_or(0);
        let mut buf = Vec::with_capacity(BLOB_HEAD.len().saturating_add(len));
        buf.extend_from_slice(BLOB_HEAD);
        f.take(cap + 1).read_to_end(&mut buf)?;
        Ok(((buf.len() - BLOB_HEAD.len()) as u64 <= cap).then_some(FileBytes(buf)))
    }

    /// The whole public blob object: header and contents.
    fn object(&self) -> &[u8] {
        &self.0
    }

    fn as_slice(&self) -> &[u8] {
        &self.0[BLOB_HEAD.len()..]
    }
}

impl std::ops::Deref for FileBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

fn framed(kind: &str, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(data.len() + 16);
    v.extend_from_slice(b"sc-");
    v.extend_from_slice(kind.as_bytes());
    v.push(b'\n');
    v.extend_from_slice(data);
    v
}

/// How many names a message gives before it only counts.
const SHOWN: usize = 20;

/// Names, for a message in which a person is to say yes to all of them.
/// [`rest_of`] says where those are that are too many to name.
fn all_of(names: &[String]) -> String {
    let shown = names[..names.len().min(SHOWN)].join(", ");
    match names.len().saturating_sub(SHOWN) {
        0 => shown,
        n => format!("{shown} and {n} more"),
    }
}

/// How many of the names that [`all_of`] only counts are in which folder.
fn rest_of(names: &[String]) -> Option<String> {
    let mut folders: BTreeMap<&str, usize> = BTreeMap::new();
    for n in names.iter().skip(SHOWN) {
        *folders
            .entry(n.rsplit_once('/').map_or("", |f| f.0))
            .or_default() += 1;
    }
    let each = folders.iter().map(|(f, n)| match *f {
        "" => format!("{n} at the top"),
        f => format!("{n} in {f}/"),
    });
    let each: Vec<_> = each.collect();
    (!each.is_empty()).then(|| each.join(", "))
}

/// What a person's yes is asked for: these files, and in words what the same
/// yes would let happen besides.
#[derive(Debug, Clone)]
pub struct Asked {
    files: Vec<String>,
    also: String,
}

impl std::ops::Deref for Asked {
    type Target = [String];
    fn deref(&self) -> &[String] {
        &self.files
    }
}

impl<const N: usize> PartialEq<[&str; N]> for Asked {
    fn eq(&self, other: &[&str; N]) -> bool {
        self.files == *other
    }
}

fn content_hash(data: &[u8]) -> String {
    crypto::hex(blake3::hash(data).as_bytes())
}

/// Where a commit keeps its rules (`.sc-governance`), as far as the public
/// tree shows.
#[derive(Debug, Clone, PartialEq)]
enum RulesAt {
    /// A public rules file: its blob id.
    Public(String),
    /// No public rules file, and no private files that could hold one.
    None,
    /// No public rules file, but private files: only a full read can tell.
    MaybePrivate,
}

/// What each branch tip's rules file is, remembered between commands in
/// `local/rules-index` (one `<commit> <blob>|-|?` per line). A commit's
/// tree never changes, so a line never goes stale. Without it, every push
/// of a new branch read every branch's commit and top directory from disk
/// (issue #30). The file holds only the current branch tips: it is
/// rewritten (atomically, under the repository lock) whenever it learns
/// something or holds dead tips, so it stays as small as `refs.json`
/// (RR-9 to RR-11). A torn or foreign line is ignored and worked out again.
struct RulesIndex {
    known: std::collections::HashMap<String, RulesAt>,
    changed: bool,
    lines_on_disk: usize,
}

impl RulesIndex {
    fn rules_of(&mut self, repo: &Repo, commit: &str) -> Result<RulesAt> {
        if let Some(r) = self.known.get(commit) {
            return Ok(r.clone());
        }
        let c = repo.read_commit(commit)?;
        let r = match repo.read_tree_node(&c.tree)?.files.get(gov::GOV_FILE) {
            Some(blob) => RulesAt::Public(blob.clone()),
            None if c.private.is_none() => RulesAt::None,
            None => RulesAt::MaybePrivate,
        };
        self.known.insert(commit.to_string(), r.clone());
        self.changed = true;
        Ok(r)
    }

    /// Rewrites the file with the live tips only, when it learned something
    /// or holds lines for tips that are gone. Best effort: losing it only
    /// costs time.
    fn save(&self, repo: &Repo, live: &BTreeMap<String, String>) {
        let wanted: BTreeSet<&String> = live
            .values()
            .filter(|c| self.known.contains_key(*c))
            .collect();
        if !self.changed && self.lines_on_disk <= wanted.len() {
            return;
        }
        let mut text = String::new();
        for c in wanted {
            let v = match &self.known[c] {
                RulesAt::Public(b) => b.as_str(),
                RulesAt::None => "-",
                RulesAt::MaybePrivate => "?",
            };
            text.push_str(&format!("{c} {v}\n"));
        }
        let _ = repo.put("local/rules-index", text.as_bytes());
    }
}

/// What an absent or empty rules file says: nothing is protected.
fn no_rules() -> Governance {
    Governance::parse("").expect("an empty file parses")
}

/// Objects one repository has and another lacks, with what is in the small
/// ones.
struct Missing {
    /// Newest first.
    commits: Vec<(String, Vec<u8>)>,
    /// Each after those in it.
    trees: Vec<(String, Vec<u8>)>,
    blobs: Vec<String>,
}

/// Lock held while a command changes the repository (`.sc/lock`; see
/// [`crate::lockfile`]).
type RepoLock = crate::lockfile::Held;

/// The last word on a push: called under the repository's lock with what moves
/// the branch, once everything else was judged. It does that, or says why not.
pub type Last =
    std::sync::Arc<dyn Fn(&mut dyn FnMut()) -> std::result::Result<(), RepoError> + Send + Sync>;

/// An open repository.
pub struct Repo {
    root: PathBuf,
    dir: PathBuf,
    id: String,
    /// Snapshots already read in this process, by commit id (public part).
    trees: std::sync::Mutex<shape::Kept<Snapshot>>,
    /// Commits already read (and checked against their id) in this process.
    commits: std::sync::Mutex<std::collections::HashMap<String, Commit>>,
    /// No working tree: only pushed to and pulled from.
    bare: bool,
    /// Directory objects already read (and checked) in this process.
    nodes: std::sync::Mutex<shape::Kept<Tree>>,
    /// Scripts found in whole directories ([`Repo::named_below`]).
    named: std::sync::Mutex<shape::Kept<Vec<(String, String)>>>,
    /// What is known of whole directories (`repo/shape.rs`).
    shapes: std::sync::Mutex<HashMap<String, shape::Shape>>,
    /// Commit generations (`repo/graph.rs`).
    graph: std::sync::Mutex<graph::Graph>,
    /// Rules files already parsed in this process, by content.
    rules: std::sync::Mutex<HashMap<String, Governance>>,
    /// Another repository's `objects/`, read when one is missing here. Only
    /// for a parcel (`repo/parcel.rs`), and never stored.
    also: Option<PathBuf>,
    /// The `.sc` of a parcel whose approvals and check results count here
    /// while it is judged ([`Repo::land_parcel`]). Never stored.
    brought: Option<(PathBuf, std::sync::Arc<records::Places>)>,
    /// A host's ([`Repo::served`]).
    served: bool,
    /// Set once nobody waits for a long scan any more ([`Repo::land_parcel`]).
    stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// Asked where a push would move a branch, see [`Last`].
    last: Option<Last>,
    /// [`Repo::confirm_exposure`] was called.
    exposure_ok: bool,
    /// [`Repo::opened`]; the same for the repository that this one sends to.
    opened: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    /// [`JournalEntry::yes_brought`] of what this one took in last.
    yes_brought: std::sync::Mutex<Vec<String>>,
    /// Limits on the checks this process runs here (the landing queue's).
    limits: Option<std::sync::Arc<CheckLimits>>,
    /// The repository this one merges for (the landing queue's bench): what
    /// is held there is held here too.
    merges_for: Option<PathBuf>,
    /// What was known there of private text that was given out when those
    /// merges were judged ([`Repo::held_name`]). A push stops at that side when
    /// it is something else by the time the branch would move.
    asked: Option<String>,
    /// Public blobs scanned in this process that hold no secret, and commits
    /// that brought none.
    clean: std::sync::Mutex<HashSet<String>>,
    /// [`Repo::allow_secrets`].
    let_through: answered::Names,
    /// What of that came in here; the same for the repository that this one
    /// sends to.
    let_in: std::sync::Arc<std::sync::Mutex<answered::LetIn>>,
    /// [`Repo::secrets_found`].
    found: std::sync::Arc<std::sync::Mutex<Vec<LooksSecret>>>,
}

/// Limits on checks for a caller that cannot wait for ever on one that
/// hangs (`sc queue run`). `sc verify` and `sc merge` have none.
struct CheckLimits {
    /// Longest one check may take.
    each: std::time::Duration,
    /// Set to end the running check and refuse the rest.
    stop: AtomicBool,
    /// Where copies to test and what checks print are put.
    scratch: PathBuf,
    /// What the commands may reach. `None`: all that this program may.
    walls: Option<crate::boxed::Walls>,
    /// Told the name of each check as it starts.
    started: Box<dyn Fn(&str) + Send + Sync>,
    /// The last run of checks here: the commands, and the name and output
    /// of the one that failed.
    last: std::sync::Mutex<Option<LastRun>>,
}

impl CheckLimits {
    /// An error when this computer has run out of something, or makes no
    /// sandbox any more: then a check that failed in `dir` says nothing.
    fn still_fit(&self, dir: &Path) -> Result<()> {
        room_left(dir)?;
        match self.walls.as_ref().and_then(|w| w.no_longer()) {
            Some(why) => Err(RepoError::Computer(format!(
                "the sandbox for the checks cannot be made any more: {why}"
            ))),
            None => Ok(()),
        }
    }
}

/// A new folder for a copy to test. It goes when this does.
pub(crate) struct Scratch {
    top: PathBuf,
    /// The copy.
    pub at: PathBuf,
    /// The sandbox that its commands run in, if they do.
    pub cell: Option<crate::boxed::Cell>,
}

impl Scratch {
    /// An empty copy in `top`, without a sandbox.
    #[cfg(all(test, unix))]
    pub fn new(top: PathBuf) -> Scratch {
        let at = top.join("copy");
        fs::create_dir_all(&at).unwrap();
        Scratch {
            top,
            at,
            cell: None,
        }
    }

    /// A place for a file that the commands of a sandbox cannot change.
    pub fn beside(&self, name: &str) -> PathBuf {
        self.top.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.top).is_err() {
            crate::agent::open_up(&self.top);
            let _ = fs::remove_dir_all(&self.top);
        }
    }
}

/// See [`CheckLimits::last`].
struct LastRun {
    checks: Vec<(String, String)>,
    failed: Option<(String, String)>,
}

/// A file in the working tree.
struct WorkFile {
    rel: String,
    abs: PathBuf,
    size: u64,
    /// Last modification, in ns since 1970.
    mtime_ns: u128,
    /// Inode change time in ns (0 where the OS has none). A copy that puts
    /// the old modification time back (`cp -p`, `touch -r`) cannot set it.
    ctime_ns: u128,
    /// Inode number (0 where the OS has none).
    ino: u64,
}

/// Change time and inode of a file, where the OS keeps them.
#[cfg(unix)]
fn change_stamp(meta: &fs::Metadata) -> (u128, u64) {
    use std::os::unix::fs::MetadataExt;
    let ns = u128::try_from(meta.ctime()).unwrap_or(0) * 1_000_000_000
        + u128::try_from(meta.ctime_nsec()).unwrap_or(0);
    (ns, meta.ino())
}

/// Change time and inode of a file, where the OS keeps them.
#[cfg(not(unix))]
fn change_stamp(_meta: &fs::Metadata) -> (u128, u64) {
    (0, 0)
}

impl Repo {
    /// Creates a repository at `root` with an empty `main` branch.
    pub fn init(root: &Path) -> Result<Repo> {
        let dir = root.join(DIR);
        if dir.exists() {
            return Err(RepoError::Setup(format!(
                "{} already exists: this is already a repository",
                dir.display()
            )));
        }
        fs::create_dir_all(root)?;
        let inner = Folder::open(root)?.make(DIR)?;
        inner.make("objects")?;
        inner.make("local")?;
        let id = random_hex(16)?;
        let cfg = serde_json::to_vec_pretty(&Config {
            format: FORMAT,
            id: id.clone(),
            bare: false,
        })
        .map_err(|e| RepoError::Corrupt(e.to_string()))?;
        inner.put("config.json", &cfg)?;
        let repo = Repo {
            root: root.to_path_buf(),
            dir,
            id,
            trees: Default::default(),
            commits: Default::default(),
            bare: false,
            nodes: Default::default(),
            named: Default::default(),
            shapes: Default::default(),
            graph: Default::default(),
            rules: Default::default(),
            also: None,
            brought: None,
            served: false,
            stop: None,
            last: None,
            limits: None,
            exposure_ok: false,
            opened: Default::default(),
            yes_brought: Default::default(),
            merges_for: None,
            asked: None,
            clean: Default::default(),
            let_through: Default::default(),
            let_in: Default::default(),
            found: Default::default(),
        };
        repo.write_refs(&Refs::new("main"))?;
        Ok(repo)
    }

    /// The folder of the repository containing `start`, also of one that is
    /// damaged and cannot be opened. An error when there is no telling.
    pub fn around(start: &Path) -> Result<Option<PathBuf>> {
        let abs = fs::canonicalize(start)?;
        for dir in abs.ancestors() {
            // (A person's own `~/.sc` has none of them.)
            for part in ["config.json", "refs.json", "objects"] {
                let at = dir.join(DIR).join(part);
                match fs::symlink_metadata(&at) {
                    Ok(_) => return Ok(Some(dir.to_path_buf())),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) => {}
                    Err(e) => {
                        return Err(RepoError::Setup(format!(
                            "cannot tell whether {} is a repository: {}: {e}",
                            dir.display(),
                            at.display()
                        )));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Opens the repository containing `start` (it or any parent directory).
    pub fn discover(start: &Path) -> Result<Repo> {
        let abs = fs::canonicalize(start)?;
        for dir in abs.ancestors() {
            if dir.join(DIR).join("config.json").is_file() {
                return Repo::open(dir);
            }
        }
        Err(RepoError::Setup(format!(
            "not inside a SourceControl repository ({} or any parent). Create one with `sc init`",
            start.display()
        )))
    }

    /// Opens the repository at `root`.
    pub fn open(root: &Path) -> Result<Repo> {
        let dir = root.join(DIR);
        let raw = read_capped(&dir.join("config.json"), MAX_META)?;
        let cfg: Config =
            serde_json::from_slice(&raw).map_err(|e| RepoError::Corrupt(format!("config: {e}")))?;
        if cfg.format > FORMAT {
            return Err(RepoError::Setup(format!(
                "this repository uses format {}, newer than this sc understands ({FORMAT}); update sc",
                cfg.format
            )));
        }
        if cfg.id.len() != 32 || !cfg.id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(RepoError::Corrupt("config: bad repository id".into()));
        }
        if cfg.format < FORMAT {
            // Format 2 writes one tree per directory. Mark the repository
            // so an older sc, which would misread those, refuses it.
            // Everything format 1 wrote is still read.
            let up = serde_json::to_vec_pretty(&Config {
                format: FORMAT,
                id: cfg.id.clone(),
                bare: cfg.bare,
            })
            .map_err(|e| RepoError::Corrupt(e.to_string()))?;
            Folder::open(root)?.at(DIR)?.put("config.json", &up)?;
        }
        Ok(Repo {
            root: root.to_path_buf(),
            dir,
            id: cfg.id,
            trees: Default::default(),
            commits: Default::default(),
            bare: cfg.bare,
            nodes: Default::default(),
            named: Default::default(),
            shapes: Default::default(),
            graph: Default::default(),
            rules: Default::default(),
            also: None,
            brought: None,
            served: false,
            stop: None,
            last: None,
            limits: None,
            exposure_ok: false,
            opened: Default::default(),
            yes_brought: Default::default(),
            merges_for: None,
            asked: None,
            clean: Default::default(),
            let_through: Default::default(),
            let_in: Default::default(),
            found: Default::default(),
        })
    }

    /// Opens the repository whose data is in `data`/.sc with its working
    /// files in `root`, another folder. Nothing in `root` is read as data:
    /// not even a `.sc` someone made there.
    pub fn open_apart(data: &Path, root: &Path) -> Result<Repo> {
        let mut r = Repo::open(data)?;
        r.root = root.to_path_buf();
        Ok(r)
    }

    /// The working folder, held: see [`crate::within`].
    pub(crate) fn top(&self) -> Result<Folder> {
        Ok(Folder::open(&self.root)?)
    }

    /// The `.sc` folder, held.
    pub(crate) fn inner(&self) -> Result<Folder> {
        Repo::inner_of(&self.dir)
    }

    fn inner_of(dir: &Path) -> Result<Folder> {
        // A parcel in a working copy: its folder is one in there, not where
        // a link leads that somebody put in its place.
        if let Some(sc) = dir.ancestors().nth(3)
            && dir.ends_with(Path::new(DIR).join(parcel::INCOMING).join(DIR))
            && let Some(top) = sc.parent()
        {
            return Ok(Folder::open(top)?.at(Path::new(DIR).join(parcel::INCOMING).join(DIR))?);
        }
        // Not always in the working folder ([`Repo::open_apart`]).
        let in_ = dir.parent().unwrap_or(Path::new("."));
        Ok(Folder::open(in_)?.at(DIR)?)
    }

    /// A path in `.sc`, from there.
    fn below<'a>(&self, p: &'a Path) -> &'a Path {
        p.strip_prefix(&self.dir).unwrap_or(p)
    }

    /// Writes a file in `.sc`, whole or not at all.
    pub(crate) fn put(&self, p: impl AsRef<Path>, data: &[u8]) -> Result<()> {
        Ok(self.inner()?.put(self.below(p.as_ref()), data)?)
    }

    /// Writes a file in `.sc` that costs only time when it is lost.
    fn cache(&self, p: impl AsRef<Path>, data: &[u8]) {
        let _ = self
            .inner()
            .map(|d| d.put_as(self.below(p.as_ref()), data, false, false));
    }

    /// Adds to the end of a file in `.sc`, and flushes it.
    fn append(&self, p: impl AsRef<Path>, data: &[u8]) -> Result<()> {
        let mut f = self.inner()?.append(self.below(p.as_ref()))?;
        f.write_all(data)?;
        Ok(f.sync_all()?)
    }

    /// Makes folders in `.sc`.
    fn make_folders(&self, dirs: &[PathBuf]) -> Result<()> {
        let inner = self.inner()?;
        for d in dirs {
            inner.make(self.below(d))?;
        }
        Ok(())
    }

    /// Repository root (the working tree).
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Loads `local/rules-index` (see [`RulesIndex`]). Lines that are not
    /// two well-formed ids are skipped, so a torn write costs only time.
    fn rules_index(&self) -> RulesIndex {
        let mut known = std::collections::HashMap::new();
        let mut lines_on_disk = 0;
        // Never more than a line per branch when this build wrote it; a
        // file far past that is not ours to trust or worth parsing (RR-10,
        // RR-11): it is dropped and rewritten.
        if let Ok(raw) = read_capped(&self.dir.join("local").join("rules-index"), 16 << 20) {
            for l in String::from_utf8_lossy(&raw).lines() {
                lines_on_disk += 1;
                let Some((c, v)) = l.split_once(' ') else {
                    continue;
                };
                let r = match v {
                    "-" => RulesAt::None,
                    "?" => RulesAt::MaybePrivate,
                    b if is_id(b) => RulesAt::Public(b.to_string()),
                    _ => continue,
                };
                if is_id(c) {
                    known.insert(c.to_string(), r);
                }
            }
        }
        RulesIndex {
            known,
            changed: false,
            // A file too big to read counts as full of dead lines.
            lines_on_disk: if lines_on_disk == 0
                && fs::metadata(self.dir.join("local").join("rules-index"))
                    .is_ok_and(|m| m.len() > 0)
            {
                usize::MAX
            } else {
                lines_on_disk
            },
        }
    }

    /// Takes the repository lock, waiting up to `SC_LOCK_WAIT` seconds for
    /// another command to finish, and clears what a crashed one staged.
    pub(crate) fn lock(&self) -> Result<RepoLock> {
        let p = self.dir.join("lock");
        let held =
            crate::lockfile::lock(&p, crate::lockfile::wait()?)?.ok_or(RepoError::Locked(p))?;
        stream::sweep_stages(&self.root, &self.dir.join("local"));
        Ok(held)
    }

    // ---- refs and journal ----

    fn read_refs(&self) -> Result<Refs> {
        let raw = read_capped(&self.dir.join("refs.json"), MAX_META)?;
        let r: Refs =
            serde_json::from_slice(&raw).map_err(|e| RepoError::Corrupt(format!("refs: {e}")))?;
        check_branch_name(&r.head).map_err(|_| RepoError::Corrupt("refs: bad head".into()))?;
        for (name, id) in &r.branches {
            if check_branch_name(name).is_err() || !is_id(id) {
                return Err(RepoError::Corrupt(format!("refs: bad branch {name:?}")));
            }
        }
        Ok(r)
    }

    fn journal(&self, e: &JournalEntry) -> Result<()> {
        self.journal_all(std::slice::from_ref(e))
    }

    fn journal_all(&self, all: &[JournalEntry]) -> Result<()> {
        if all.is_empty() {
            return Ok(());
        }
        let path = self.dir.join("journal.jsonl");
        let len = fs::metadata(&path).map_or(0, |m| m.len());
        let (mut tip, ends_clean) = self.journal_tip(len)?;
        let mut line = Vec::new();
        for e in all {
            let mut e = e.clone();
            e.prev = tip;
            let one = serde_json::to_vec(&e).map_err(|e| RepoError::Corrupt(e.to_string()))?;
            tip = content_hash(&one);
            line.extend(one);
            line.push(b'\n');
        }
        // After a crash mid-append the file may end without a newline:
        // start on a fresh line so the torn entry stays on its own.
        if !ends_clean {
            line.insert(0, b'\n');
        }
        self.append("journal.jsonl", &line)?;
        // Remember the tip so the next append need not read the journal.
        self.cache(
            "local/journal-tip",
            format!("{} {tip}", len + line.len() as u64).as_bytes(),
        );
        Ok(())
    }

    /// Hash of the last complete journal line ("" for an empty journal) and
    /// whether the file ends with a newline. `len` is the journal's size;
    /// a cached tip is used only if it was recorded at exactly that size.
    fn journal_tip(&self, len: u64) -> Result<(String, bool)> {
        if len == 0 {
            return Ok((String::new(), true));
        }
        if let Ok(c) = fs::read_to_string(self.dir.join("local").join("journal-tip"))
            && let Some((l, h)) = c.split_once(' ')
            && l.parse() == Ok(len)
            && is_id(h)
        {
            return Ok((h.to_string(), true));
        }
        let raw = read_capped(&self.dir.join("journal.jsonl"), MAX_OBJECT)?;
        let tip = raw
            .split(|&b| b == b'\n')
            .rfind(|l| !l.is_empty() && serde_json::from_slice::<JournalEntry>(l).is_ok())
            .map_or(String::new(), content_hash);
        Ok((tip, raw.last() == Some(&b'\n')))
    }

    /// Checks the journal's hash chain: every line names the hash of the one
    /// before. Editing, deleting or reordering any past line breaks the
    /// chain from there on. Returns the tip hash and any problems.
    pub fn audit(&self) -> Result<Audit> {
        let p = self.dir.join("journal.jsonl");
        let raw = if p.exists() {
            read_capped(&p, MAX_OBJECT)?
        } else {
            vec![]
        };
        let mut prev = String::new();
        let mut problems = Vec::new();
        let mut entries = 0;
        let lines: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
        let last = lines.len().saturating_sub(1);
        for (i, l) in lines.iter().enumerate() {
            if l.is_empty() {
                continue;
            }
            match serde_json::from_slice::<JournalEntry>(l) {
                Ok(e) => {
                    if e.prev != prev {
                        problems.push(format!(
                            "line {}: chain broken (an earlier line was edited, removed or reordered)",
                            i + 1
                        ));
                    }
                    entries += 1;
                    prev = content_hash(l);
                }
                Err(_) if i == last => problems.push(format!(
                    "line {}: incomplete (a crash while writing); later entries chain past it",
                    i + 1
                )),
                Err(_) => problems.push(format!("line {}: not a journal entry", i + 1)),
            }
        }
        Ok(Audit {
            ok: problems.is_empty(),
            entries,
            tip: prev,
            problems,
        })
    }

    /// Every branch move, oldest first. A torn last line (crash while
    /// appending) is skipped, not an error.
    pub fn journal_entries(&self) -> Result<Vec<JournalEntry>> {
        let p = self.dir.join("journal.jsonl");
        if !p.exists() {
            return Ok(vec![]);
        }
        let raw = read_capped(&p, MAX_OBJECT)?;
        Ok(String::from_utf8_lossy(&raw)
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect())
    }

    /// True for the shared side: no working tree.
    pub fn is_bare(&self) -> bool {
        self.bare
    }

    /// In a repository that follows one on GitHub, `github/...` moves with
    /// GitHub alone: one commit or push of ours on it and it could never
    /// follow again (RV96-29). Nor is the branch with the encrypted files one
    /// to work on.
    fn check_not_followed(&self, branch: &str) -> Result<()> {
        if branch == SEALED {
            return Err(RepoError::Usage(format!(
                "{SEALED} holds encrypted private files for `sc` alone: `sc push` and `sc pull` see to it (docs/private-files.md)"
            )));
        }
        if branch.starts_with(crate::github::link::PREFIX)
            && crate::github::link::follows(&self.root)
        {
            return Err(RepoError::Usage(format!(
                "{branch} only follows GitHub: `sc github pull` moves it and nothing else does. Work on a branch of your own (`sc switch -c NAME` takes your changes along)"
            )));
        }
        Ok(())
    }

    /// Whether `branch` holds commit `id`.
    pub(crate) fn holds(&self, branch: &str, id: &str) -> Result<bool> {
        match self.read_refs()?.branches.get(branch) {
            Some(tip) => self.is_ancestor(id, tip),
            None => Ok(false),
        }
    }

    /// Whether `branch` holds a commit that `old` had and `new` has not: one
    /// that was dropped when a history was rewritten. Not for ids that are no
    /// commits here.
    pub(crate) fn has_dropped(&self, branch: &str, old: &str, new: &str) -> bool {
        let look = || -> Result<bool> {
            let Some(mine) = self.read_refs()?.branches.get(branch).cloned() else {
                return Ok(false);
            };
            let (had, has) = (self.ancestors(old)?, self.ancestors(new)?);
            let mine = self.ancestors(&mine)?;
            Ok(had.iter().any(|c| !has.contains(c) && mine.contains(c)))
        };
        look().unwrap_or(false)
    }

    /// Keeps `old`, about to leave `branch`, on a backup branch and names it.
    /// A name already taken is never reused or skipped: a branch pushed under
    /// the expected name would otherwise leave the old commits on no branch
    /// (RH-13).
    fn back_up(&self, refs: &mut Refs, branch: &str, old: &str, by: &By) -> Result<String> {
        let base = format!("backup/{branch}-{}", &old[..8]);
        let mut name = base.clone();
        let mut n = 1;
        while let Some(t) = refs.branches.get(&name) {
            if t == old {
                return Ok(name);
            }
            n += 1;
            name = format!("{base}-{n}");
        }
        // (No vault: with `None` before it, there is nothing to compare.)
        let to = self.may_move(refs, &name, Some(old), Way::Backup, by, None)?;
        self.move_branch(refs, to, by)?;
        Ok(name)
    }

    /// Current branch name.
    pub fn current_branch(&self) -> Result<String> {
        Ok(self.read_refs()?.head)
    }

    /// Commit at the current branch, if it has any.
    pub fn head(&self) -> Result<Option<String>> {
        let r = self.read_refs()?;
        Ok(r.branches.get(&r.head).cloned())
    }

    /// Branches and their commits.
    pub fn branches(&self) -> Result<BTreeMap<String, String>> {
        Ok(BTreeMap::clone(&self.read_refs()?.branches))
    }

    /// Resolves a branch name, a full commit id or a unique id prefix (at
    /// least 6 characters) to a commit id. `HEAD` is the current commit.
    pub fn resolve(&self, rev: &str) -> Result<String> {
        let refs = self.read_refs()?;
        if rev == "HEAD" {
            return refs
                .branches
                .get(&refs.head)
                .cloned()
                .ok_or_else(|| RepoError::Usage("no commits yet".into()));
        }
        // A whole commit id is that commit, also where another client made
        // a branch of that name.
        if is_id(rev) && self.read_commit(rev).is_ok() {
            return Ok(rev.to_string());
        }
        if let Some(id) = refs.branches.get(rev) {
            return Ok(id.clone());
        }
        let lower = rev.to_ascii_lowercase();
        if lower.len() >= 6 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut found = Vec::new();
            let shard = self.dir.join("objects").join(&lower[..2]);
            if let Ok(rd) = fs::read_dir(&shard) {
                for e in rd.flatten() {
                    let id = format!("{}{}", &lower[..2], e.file_name().to_string_lossy());
                    if id.starts_with(&lower) && is_id(&id) && self.read_commit(&id).is_ok() {
                        found.push(id);
                    }
                }
            }
            match found.len() {
                1 => return Ok(found.remove(0)),
                n if n > 1 => {
                    return Err(RepoError::Usage(format!(
                        "{rev:?} matches {n} commits; give more characters"
                    )));
                }
                _ => {}
            }
        }
        Err(RepoError::Usage(format!(
            "no branch or commit named {rev:?}. List branches with `sc branch`"
        )))
    }

    // ---- objects ----

    fn object_path(&self, id: &str) -> PathBuf {
        self.dir.join("objects").join(&id[..2]).join(&id[2..])
    }

    /// Where to read an object: here or, for a parcel, where it is going.
    fn found_object_path(&self, id: &str) -> PathBuf {
        let own = self.object_path(id);
        match &self.also {
            Some(o) if !own.is_file() => o.join(&id[..2]).join(&id[2..]),
            _ => own,
        }
    }

    /// Writes a batch of prepared objects, each visible only after every one
    /// before it ([`Repo::write_in_order`]), and flushes their directories
    /// before this returns, so the caller may then build on them.
    fn write_batch<B: AsRef<[u8]> + Sync>(&self, batch: &[(String, B)]) -> Result<()> {
        let mut shards: Vec<PathBuf> = batch
            .iter()
            .filter(|(id, _)| !self.object_path(id).is_file())
            .map(|(id, _)| self.dir.join("objects").join(&id[..2]))
            .collect();
        shards.sort();
        shards.dedup();
        let written = self.write_in_order(batch);
        // Flush even when one object failed: the others are already renamed
        // into place, and a later write skips them as present.
        shards.retain(|d| d.is_dir());
        sync_dirs(&shards)?;
        written
    }

    /// Copies blobs from `from`, streamed in parallel and each checked
    /// against its id, then flushes their directories, also when one copy
    /// failed: the others are already in place, and a later push skips
    /// them as present, so an unflushed one would never be flushed.
    fn copy_blobs_from(&self, from: &Repo, blobs: &[String]) -> Result<()> {
        let mut shards: Vec<PathBuf> = blobs
            .iter()
            .map(|b| self.dir.join("objects").join(&b[..2]))
            .collect();
        shards.sort();
        shards.dedup();
        self.make_folders(&shards)?;
        let copied = par_map(blobs, |b| self.copy_object_from(from, "blob", b))
            .into_iter()
            .collect::<Result<Vec<()>>>();
        sync_dirs(&shards)?;
        copied?;
        Ok(())
    }

    /// Writes one object: `fill` writes its bytes to a new temporary file,
    /// which is flushed and then renamed into place, so a crash leaves the
    /// object whole or absent. The caller flushes the object's directory
    /// (once for a whole batch, with `sync_dirs`) before relying on it.
    fn put_object_file(
        &self,
        id: &str,
        fill: impl FnOnce(&mut fs::File) -> Result<()>,
    ) -> Result<()> {
        let dir = self.inner()?.at(Path::new("objects").join(&id[..2]))?;
        let tmp = temp_name()?;
        let result = (|| {
            let mut f = dir.create_new(&tmp, false)?;
            fill(&mut f)?;
            f.sync_all()?;
            drop(f);
            dir.rename(&tmp, &dir, &id[2..])?;
            Ok(())
        })();
        if result.is_err() {
            let _ = dir.remove_file(&tmp);
        }
        result
    }

    /// Copies one object from `from` into this repository, checking its
    /// id and kind as the bytes pass, without holding it in memory. A
    /// damaged or swapped object is an error and is never written.
    fn copy_object_from(&self, from: &Repo, kind: &str, id: &str) -> Result<()> {
        let cap = if kind == "blob" { MAX_BLOB } else { MAX_OBJECT };
        // Before a temporary file is made for it.
        fs::metadata(from.open_object_path(id)?).map_err(|e| missing(id, e))?;
        self.put_object_file(id, |dst| {
            from.stream_object(kind, id, cap, |b| Ok(dst.write_all(b)?))
        })
    }

    /// The path of an object that must be read: a well-formed id naming a
    /// plain file.
    fn open_object_path(&self, id: &str) -> Result<PathBuf> {
        if !is_id(id) {
            return Err(RepoError::Corrupt(format!("bad object id {id:?}")));
        }
        let path = self.found_object_path(id);
        if fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_file()) {
            return Err(RepoError::Corrupt(format!(
                "object {id} is not a plain file"
            )));
        }
        Ok(path)
    }

    /// Reads an object, checking its id and kind, so a damaged or swapped
    /// object is an error rather than wrong data.
    fn get_object(&self, kind: &str, id: &str) -> Result<Vec<u8>> {
        let mut full = self.get_framed(kind, id)?;
        // In place: a large blob is never held twice.
        full.drain(..kind.len() + 4);
        Ok(full)
    }

    /// Reads an object with its header, checked like `get_object`: the
    /// bytes stored on disk, ready to write elsewhere unchanged.
    fn get_framed(&self, kind: &str, id: &str) -> Result<Vec<u8>> {
        let path = self.open_object_path(id)?;
        if kind == "blob"
            && let Ok(m) = fs::metadata(&path)
            && m.len() > MAX_OBJECT
        {
            return Err(RepoError::TooLarge(format!("object {id}"), m.len()));
        }
        let full = read_capped(&path, MAX_OBJECT).map_err(|e| match e {
            RepoError::Io(io) => missing(id, io),
            other => other,
        })?;
        if crypto::hex(&crypto::public_id(&full)) != id {
            return Err(RepoError::Corrupt(format!(
                "object {id} does not match its id"
            )));
        }
        let prefix = format!("sc-{kind}\n");
        if !full.starts_with(prefix.as_bytes()) {
            return Err(RepoError::Corrupt(format!("object {id} is not a {kind}")));
        }
        Ok(full)
    }

    /// Reads a commit.
    pub fn read_commit(&self, id: &str) -> Result<Commit> {
        if let Some(c) = self.commits.lock().expect("cache lock").get(id) {
            return Ok(c.clone());
        }
        let c = self.read_commit_uncached(id)?;
        self.commits
            .lock()
            .expect("cache lock")
            .insert(id.to_string(), c.clone());
        Ok(c)
    }

    /// Its parents, without a copy of all it says: walks ask for nothing else.
    fn parents_of(&self, id: &str) -> Result<Vec<String>> {
        if let Some(c) = self.commits.lock().expect("cache lock").get(id) {
            return Ok(c.parents.clone());
        }
        Ok(self.read_commit(id)?.parents)
    }

    fn read_commit_uncached(&self, id: &str) -> Result<Commit> {
        let raw = self.get_object("commit", id)?;
        let c: Commit = serde_json::from_slice(&raw)
            .map_err(|e| RepoError::Corrupt(format!("commit {id}: {e}")))?;
        if c.parents.iter().any(|p| !is_id(p)) || !is_id(&c.tree) {
            return Err(RepoError::Corrupt(format!("commit {id}: bad ids")));
        }
        if c.private
            .as_deref()
            .is_some_and(|t| t.len() != 32 || !t.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(RepoError::Corrupt(format!(
                "commit {id}: bad private token"
            )));
        }
        Ok(c)
    }

    fn read_tree_node(&self, id: &str) -> Result<Tree> {
        Ok((*self.tree_node(id)?).clone())
    }

    /// The same, not copied.
    fn tree_node(&self, id: &str) -> Result<std::sync::Arc<Tree>> {
        if let Some(t) = self.nodes.lock().expect("cache lock").get(id) {
            return Ok(t.clone());
        }
        let raw = self.get_object("tree", id)?;
        let t: Tree = serde_json::from_slice(&raw)
            .map_err(|e| RepoError::Corrupt(format!("tree {id}: {e}")))?;
        if t.files.values().chain(t.dirs.values()).any(|b| !is_id(b)) {
            return Err(RepoError::Corrupt(format!("tree {id}: bad object id")));
        }
        let names = t.files.len() + t.dirs.len();
        let t = std::sync::Arc::new(t);
        self.nodes
            .lock()
            .expect("cache lock")
            .insert(id.to_string(), t.clone(), names);
        Ok(t)
    }

    /// Reads a whole tree as path to blob id, checking every path.
    fn read_tree(&self, id: &str) -> Result<BTreeMap<String, String>> {
        Ok(self.list_tree(id)?.into_iter().collect())
    }

    /// [`Repo::read_tree`], in the order of the paths. What is known of its
    /// directories ([`Repo::is_sound`]) saves looking at each path.
    fn list_tree(&self, id: &str) -> Result<Vec<(String, String)>> {
        match self.is_sound(id) {
            true => self.list_paths(id),
            false => self.list_checked(id),
        }
    }

    /// [`Repo::read_tree`], from the paths alone: it says what is wrong.
    fn list_checked(&self, id: &str) -> Result<Vec<(String, String)>> {
        let out = self.list_paths(id)?;
        for (p, _) in &out {
            check_stored_path(p)?;
        }
        check_checkout_paths(&format!("tree {id}"), out.iter().map(|(p, _)| p), false)
            .map_err(RepoError::Corrupt)?;
        Ok(out)
    }

    fn list_paths(&self, id: &str) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        self.read_tree_into(id, "", 0, &mut out)?;
        // Each directory's are in order already.
        out.sort();
        if out.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(RepoError::Corrupt(format!("tree {id}: duplicate path")));
        }
        Ok(out)
    }

    fn read_tree_into(
        &self,
        id: &str,
        prefix: &str,
        depth: usize,
        out: &mut Vec<(String, String)>,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(RepoError::Corrupt(format!("tree {id}: nested too deeply")));
        }
        let t = self.tree_node(id)?;
        for (name, blob) in &t.files {
            // A name is one path part, except in format-1 flat trees (which
            // have no `dirs`); a `/` inside a nested tree is refused.
            if name.contains('/') && (depth > 0 || !t.dirs.is_empty()) {
                return Err(RepoError::Corrupt(format!("tree {id}: bad name {name:?}")));
            }
            out.push(([prefix, name].concat(), blob.clone()));
        }
        for (name, sub) in &t.dirs {
            if name.contains('/') {
                return Err(RepoError::Corrupt(format!("tree {id}: bad name {name:?}")));
            }
            let before = out.len();
            self.read_tree_into(sub, &format!("{prefix}{name}/"), depth + 1, out)?;
            if out.len() == before {
                return Err(RepoError::Corrupt(format!("tree {id}: empty directory")));
            }
        }
        Ok(())
    }

    /// Writes the trees for `files` (path to blob id) and returns the root
    /// id. Directories that did not change already exist and cost nothing.
    fn write_tree<B: From<Vec<u8>>>(
        &self,
        files: &BTreeMap<String, String>,
        batch: &mut Vec<(String, B)>,
    ) -> Result<String> {
        if files.len() as u64 > shape::MOST_FILES {
            return Err(RepoError::Usage(format!(
                "{} files are too many for one commit: {} is the most",
                files.len(),
                shape::MOST_FILES
            )));
        }
        fn build<B: From<Vec<u8>>>(
            batch: &mut Vec<(String, B)>,
            items: &[(&str, &String)],
        ) -> Result<String> {
            let mut t = Tree::default();
            let mut i = 0;
            while i < items.len() {
                let (path, blob) = items[i];
                match path.split_once('/') {
                    None => {
                        t.files.insert(path.to_string(), blob.clone());
                        i += 1;
                    }
                    Some((dir, _)) => {
                        // Paths are sorted, so one directory's files are adjacent.
                        let mut j = i;
                        while j < items.len()
                            && items[j].0.split_once('/').is_some_and(|(d, _)| d == dir)
                        {
                            j += 1;
                        }
                        let sub: Vec<(&str, &String)> = items[i..j]
                            .iter()
                            .map(|(p, b)| (&p[dir.len() + 1..], *b))
                            .collect();
                        t.dirs.insert(dir.to_string(), build(batch, &sub)?);
                        i = j;
                    }
                }
            }
            let raw = serde_json::to_vec(&t).map_err(|e| RepoError::Corrupt(e.to_string()))?;
            let full = framed("tree", &raw);
            let id = crypto::hex(&crypto::public_id(&full));
            batch.push((id.clone(), full.into()));
            Ok(id)
        }
        // BTreeMap order puts `a/b` and `a/c` together but `a.txt` may sort
        // between `a/` entries' siblings; group by first component instead.
        let mut items: Vec<(&str, &String)> = files.iter().map(|(p, b)| (p.as_str(), b)).collect();
        items.sort_by(|x, y| x.0.split('/').cmp(y.0.split('/')));
        build(batch, &items)
    }

    // ---- local (client-only) state ----

    fn local_private_path(&self, commit: &str) -> PathBuf {
        self.dir.join("local").join("private").join(commit)
    }

    /// The list of a commit that somebody with the key only looked at here. It
    /// says nothing of whether its files came (`repo/unseen.rs`).
    fn looked_at_path(&self, commit: &str) -> PathBuf {
        self.local_private_path(&format!("{commit}.looked"))
    }

    /// The private files of `commit` as far as this folder knows them, and
    /// whether they came to it.
    fn list_here(&self, commit: &str) -> Option<(PrivateManifest, bool)> {
        let read = |p: PathBuf| serde_json::from_slice(&read_capped(&p, MAX_META).ok()?).ok();
        let came = read(self.local_private_path(commit)).map(|m| (m, true));
        came.or_else(|| read(self.looked_at_path(commit)).map(|m| (m, false)))
    }

    /// Keeps the list of `commit` here. `came`: its files are, or were, in the
    /// folder.
    fn save_local_private(&self, commit: &str, m: &PrivateManifest, came: bool) -> Result<()> {
        // A bare repository is the shared side: it never holds private
        // names or hashes in plaintext, not even as a cache. Nor does one
        // that only judges what may be refused.
        if self.bare || self.brought.is_some() {
            return Ok(());
        }
        let looked = self.looked_at_path(commit);
        let p = match came {
            true => self.local_private_path(commit),
            false => looked.clone(),
        };
        let data = serde_json::to_vec(m).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        // A cache of what the vault holds: written whole then renamed, but
        // not flushed (after a crash it is read from the vault again).
        self.inner()?.put_as(self.below(&p), &data, false, false)?;
        if came && looked.exists() {
            let dir = self.inner()?.at("local/private")?;
            let _ = dir.remove_file(&format!("{commit}.looked"));
        }
        Ok(())
    }

    fn read_private(
        &self,
        c: &Commit,
        commit_id: &str,
        v: Option<&Vault>,
    ) -> Result<PrivateManifest> {
        let Some(token) = &c.private else {
            return Ok(PrivateManifest::default());
        };
        if let Some((m, _)) = self.list_here(commit_id) {
            return Ok(m);
        }
        // The same token names the same private files: a commit made without
        // the vault, as an agent's, carries its parent's. Those of the
        // current commit are at hand.
        if let Some(h) = self.head()?
            && h != commit_id
            && self.read_commit(&h)?.private.as_ref() == Some(token)
            && let Some((m, came)) = self.list_here(&h)
        {
            self.save_local_private(commit_id, &m, came)?;
            return Ok(m);
        }
        let v = v.ok_or(RepoError::OnlyInVault)?;
        let mut raw = Vec::new();
        match v.get(&manifest_name(&self.id, token), &mut raw) {
            // Only where they are shared by key is that nothing to worry
            // about. Anywhere else the vault lost them (RB-1).
            Err(VaultError::NotFound(_)) if self.maybe_not_let_in()? => {
                let reads = crate::ring::Kept::find(v, &self.id)?.is_some();
                return Err(RepoError::NotShared(commit_id.into(), reads));
            }
            r => r?,
        };
        let m: PrivateManifest = serde_json::from_slice(&raw)
            .map_err(|e| RepoError::Corrupt(format!("private manifest: {e}")))?;
        if !m.fits(token) {
            return Err(RepoError::Corrupt(format!(
                "the vault has other private files for commit {} than it was made with",
                &commit_id[..12.min(commit_id.len())]
            )));
        }
        for (p, h) in &m.files {
            check_stored_path(p)?;
            if !is_id(h) {
                return Err(RepoError::Corrupt("private manifest: bad hash".into()));
            }
        }
        // (That it is not kept here can be all that says that the files never
        // came.)
        if !self.never_seen(commit_id)? {
            self.save_local_private(commit_id, &m, false)?;
        }
        Ok(m)
    }

    fn save_merge_state(&self, m: &LocalMerge) -> Result<()> {
        let raw = serde_json::to_vec(m).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        self.seal_merge(&raw);
        self.put("local/merge.json", &raw)
    }

    fn drop_merge_state(&self) -> Result<()> {
        self.inner()?.at("local")?.remove_file("merge.json")?;
        if let Some((seal, _)) = self.merge_seal() {
            let _ = fs::remove_file(seal);
        }
        Ok(())
    }

    /// Where the person's own folder says which merge is in progress here,
    /// and the path that it is named after.
    fn merge_seal(&self) -> Option<(PathBuf, PathBuf)> {
        let at = fs::canonicalize(&self.dir).ok()?;
        let name = blake3::hash(at.as_os_str().as_encoded_bytes()).to_hex();
        let home = crate::access::home().ok()?;
        Some((home.join("merges").join(&name[..32]), at))
    }

    /// Notes in the person's own folder what the merge state is. Whoever can
    /// write in the project can write the state itself, and it decides
    /// whether a commit runs the branch's checks and what was approved.
    fn seal_merge(&self, raw: &[u8]) {
        if let Some((seal, at)) = self.merge_seal() {
            // The state before this one too: a crash may leave either.
            let was = fs::read_to_string(&seal).unwrap_or_default();
            let was = was.lines().skip(1).last().unwrap_or_default();
            if let Some(all) = seal.parent() {
                let _ = fs::create_dir_all(all);
                // Of folders that are gone. The path is for this alone.
                let gone = |p: &Path| {
                    let s = fs::read_to_string(p).unwrap_or_default();
                    !Path::new(s.lines().next().unwrap_or_default()).exists()
                };
                sweep(all, |p| gone(p).then(|| fs::remove_file(p)));
            }
            let text = format!("{}\n{was}\n{}\n", at.display(), content_hash(raw));
            let _ = vault::write_atomic(&seal, text.as_bytes());
        }
    }

    /// The merge in progress, for a commit that ends it: only one that `sc`
    /// started here, for this account, and whose state nobody changed since.
    fn sealed_merge_state(&self) -> Result<Option<LocalMerge>> {
        let raw = match read_capped(&self.dir.join("local").join("merge.json"), MAX_META) {
            Ok(raw) => raw,
            Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let sealed = self
            .merge_seal()
            .and_then(|(p, _)| fs::read_to_string(p).ok())
            .is_some_and(|s| s.lines().skip(1).any(|l| l == content_hash(&raw)));
        if !sealed {
            return Err(RepoError::Usage(
                "refused: .sc/local/merge.json says that a merge is in progress, and it is not as `sc merge` left it for you here. Something else wrote it, or the folder was moved, or another account or an older sc started the merge. If you started none, delete that file. If you did, copy what you settled elsewhere, run `sc merge --abort`, and merge again".into(),
            ));
        }
        serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|e| RepoError::Corrupt(format!("merge.json: {e}")))
    }

    fn read_merge_state(&self) -> Option<LocalMerge> {
        let raw = read_capped(&self.dir.join("local").join("merge.json"), MAX_META).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    /// The branch being merged, if a merge with conflicts is in progress.
    pub fn merging(&self) -> Option<String> {
        self.read_merge_state().map(|m| m.branch)
    }

    /// Its commit: the branch itself may have moved on since.
    pub fn merging_commit(&self) -> Option<String> {
        self.read_merge_state().map(|m| m.theirs)
    }

    // ---- snapshots ----

    /// Snapshot of a commit. Private entries come from the local cache or,
    /// failing that, the vault.
    pub fn snapshot(&self, commit: &str, v: Option<&Vault>) -> Result<Snapshot> {
        let c = self.read_commit(commit)?;
        let mut s: Snapshot = (*self.public_snapshot(commit, &c)?).clone();
        for (p, h) in self.read_private(&c, commit, v)?.files {
            s.insert(
                p,
                Entry {
                    class: Class::Private,
                    key: h,
                },
            );
        }
        Ok(s)
    }

    /// The public files of a commit, read once per process.
    fn public_snapshot(&self, commit: &str, c: &Commit) -> Result<std::sync::Arc<Snapshot>> {
        if let Some(s) = self.trees.lock().expect("cache lock").get(commit) {
            return Ok(s.clone());
        }
        let s: Snapshot = self
            .list_tree(&c.tree)?
            .into_iter()
            .map(|(p, id)| {
                (
                    p,
                    Entry {
                        class: Class::Public,
                        key: id,
                    },
                )
            })
            .collect();
        let s = std::sync::Arc::new(s);
        self.trees
            .lock()
            .expect("cache lock")
            .insert(commit.to_string(), s.clone(), s.len());
        Ok(s)
    }

    /// The snapshot as far as this side can see it: everything with the
    /// vault (or a cached manifest); only the public files without. For
    /// work that must go on without the key. Checks that decide whether a
    /// change may land use [`Repo::snapshot`], which refuses instead.
    fn snapshot_visible(&self, commit: &str, v: Option<&Vault>) -> Result<Snapshot> {
        match self.snapshot(commit, v) {
            Err(RepoError::OnlyInVault | RepoError::NotShared(..)) => {
                let c = self.read_commit(commit)?;
                Ok((*self.public_snapshot(commit, &c)?).clone())
            }
            r => r,
        }
    }

    /// Two commits, to turn the working files of `from`, the current one, into
    /// those of `to`. Refuses what [`Repo::folder_keeps`] does.
    fn side_by_side(
        &self,
        from: Option<&str>,
        to: &str,
        v: Option<&Vault>,
    ) -> Result<(Snapshot, Snapshot)> {
        let a = match from {
            // Private files that never came here are not among the working
            // files: they could not be read when this commit was checked out.
            Some(f) if self.lacks_private()? => {
                (*self.public_snapshot(f, &self.read_commit(f)?)?).clone()
            }
            Some(f) => self.snapshot_visible(f, v)?,
            None => Snapshot::new(),
        };
        if let Some(f) = from {
            self.folder_keeps(&self.private_here(f, v)?, to, v)?;
        }
        Ok((a, self.snapshot_visible(to, v)?))
    }

    fn head_snapshot(&self, v: Option<&Vault>) -> Result<Snapshot> {
        match self.head()? {
            Some(h) => self.snapshot(&h, v),
            None => Ok(Snapshot::new()),
        }
    }

    /// Contents of `path` on branch `branch`, if both are there and can be
    /// read.
    pub(crate) fn read_file_at(
        &self,
        branch: &str,
        path: &str,
        v: Option<&Vault>,
    ) -> Option<Vec<u8>> {
        let commit = self.resolve(branch).ok()?;
        let s = self.snapshot_visible(&commit, v).ok()?;
        self.read_entry(s.get(path)?, v).ok()
    }

    /// A working file as it is now, never through a link. `None` when it is
    /// larger than `max`.
    pub fn read_working(&self, path: &str, max: u64) -> io::Result<Option<Vec<u8>>> {
        let f = crate::within::read_below(&self.root.join(path), path)?;
        let mut out = Vec::new();
        f.take(max.saturating_add(1)).read_to_end(&mut out)?;
        Ok((out.len() as u64 <= max).then_some(out))
    }

    /// Contents of one file in a commit.
    pub fn read_file(&self, commit: &str, path: &str, v: Option<&Vault>) -> Result<Vec<u8>> {
        let s = self.snapshot(commit, v)?;
        let e = s.get(path).ok_or_else(|| {
            RepoError::Usage(format!("{path:?} is not in commit {}", &commit[..12]))
        })?;
        self.read_entry(e, v).map_err(|e| match e {
            RepoError::TooLarge(_, n) => RepoError::TooLarge(path.to_string(), n),
            e => e,
        })
    }

    /// A stored file's contents, whole. For what needs them in memory;
    /// [`Repo::write_entry`] is for everything else.
    fn read_entry(&self, e: &Entry, v: Option<&Vault>) -> Result<Vec<u8>> {
        match e.class {
            Class::Public => self.get_object("blob", &e.key),
            _ => {
                let v = v.ok_or(RepoError::OnlyInVault)?;
                let from = v.open_entry(&blob_name(&self.id, &e.key));
                let mut from = from.map_err(|e| self.not_in_vault(e))?;
                let len = from.left();
                if len > MAX_OBJECT {
                    return Err(RepoError::TooLarge("a private file".into(), len));
                }
                let mut out = Vec::new();
                out.try_reserve_exact(len as usize)
                    .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
                from.read_to_end(&mut out).map_err(vault::from_read)?;
                if content_hash(&out) != e.key {
                    return Err(RepoError::Corrupt(
                        "private blob does not match its hash".into(),
                    ));
                }
                Ok(out)
            }
        }
    }

    /// Every regular file under the root, sorted by path. Directories are
    /// listed level by level, several at a time. Symlinks and other special
    /// files are not stored.
    fn walk(&self) -> Result<Vec<WorkFile>> {
        type Listing = (Vec<WorkFile>, Vec<PathBuf>);
        let list = |dir: &PathBuf| -> Result<Listing> {
            let mut files = Vec::new();
            let mut dirs = Vec::new();
            for e in fs::read_dir(dir)? {
                let e = e?;
                let ft = e.file_type()?;
                let name = e.file_name().to_string_lossy().into_owned();
                if policy::is_staged(&name) {
                    continue;
                }
                if ft.is_dir() {
                    let skip = policy::SKIP_ANYWHERE.contains(&name.as_str())
                        || (*dir == self.root && policy::SKIP_AT_ROOT.contains(&name.as_str()));
                    if !skip {
                        dirs.push(e.path());
                    }
                } else if ft.is_file() {
                    let abs = e.path();
                    let rel = abs
                        .strip_prefix(&self.root)
                        .unwrap_or(&abs)
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    let Stamp(size, mtime_ns, ctime_ns, ino) = Stamp::of(&e.metadata()?);
                    files.push(WorkFile {
                        rel,
                        abs,
                        size,
                        mtime_ns,
                        ctime_ns,
                        ino,
                    });
                }
            }
            Ok((files, dirs))
        };
        let mut out = Vec::new();
        let mut level = vec![self.root.clone()];
        while !level.is_empty() {
            let mut next = Vec::new();
            for r in par_map_min(&level, 4, list) {
                let (files, dirs) = r?;
                out.extend(files);
                next.extend(dirs);
            }
            level = next;
        }
        if Names::new(&self.root).are_one_here() {
            self.call_as_known(&mut out)?;
        }
        out.sort_by(|a, b| a.rel.cmp(&b.rel));
        Ok(out)
    }

    /// Where a commit, or the merge in progress, has a folder in two spellings
    /// that are one folder here, the files in it keep the names they have
    /// there ([`Folders`]). Any other name is as the disk has it, so a rename
    /// in case is seen.
    fn call_as_known(&self, files: &mut [WorkFile]) -> Result<()> {
        let names: Vec<String> = match (self.read_merge_state(), self.head()?) {
            (Some(merge), _) => merge.in_mixed,
            (None, Some(id)) => self.snapshot_visible(&id, None)?.into_keys().collect(),
            (None, None) => return Ok(()),
        };
        let Some(known) = Folders::new(names.iter().map(String::as_str)) else {
            return Ok(());
        };
        for f in files {
            if let Some(name) = known.name_of(&f.rel) {
                f.rel = name.to_string();
            }
        }
        Ok(())
    }

    /// After a commit or an undo, which leave the files as they are: a folder
    /// that `was` had in two spellings gets the name it has in `now`, where the
    /// disk has it under one of them. Only the folders: a file in another case
    /// is a change to see. What cannot be renamed shows up in `sc status`.
    fn call_folders<'a>(&self, was: impl Iterator<Item = &'a String> + Clone, now: &Snapshot) {
        if self.bare || !Names::new(&self.root).are_one_here() {
            return;
        }
        if let Some(mixed) = Folders::new(was.map(String::as_str))
            && let Ok(top) = self.top()
        {
            let paths = now.keys().map(String::as_str).filter(|p| mixed.holds(p));
            let folders: BTreeSet<&str> =
                paths.filter_map(|p| Some(p.rsplit_once('/')?.0)).collect();
            respell(&self.root, &top, folders.into_iter());
        }
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join("local").join("index.json")
    }

    fn read_index(&self) -> StatIndex {
        read_capped(&self.index_path(), MAX_OBJECT)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    }

    /// Every storable file in the working tree with its class and key.
    /// A file whose size, modification time, change time and inode match the
    /// stat index is not read again. The index is only trusted for files
    /// last modified and last changed more than two seconds before it was
    /// saved, so an edit in the same clock tick as the save is never missed.
    fn working_entries(&self, pol: &Policy) -> Result<Vec<WorkEntry>> {
        self.list_working(pol, u64::MAX)
    }

    /// [`Repo::working_entries`] for a commit: a file too large to store and
    /// read back would break every clone, pull and switch of this history,
    /// so it is refused, before any file is read.
    fn entries_to_commit(&self, pol: &Policy) -> Result<Vec<WorkEntry>> {
        self.list_working(pol, MAX_FILE)
    }

    fn list_working(&self, pol: &Policy, max: u64) -> Result<Vec<WorkEntry>> {
        const SLACK_NS: u128 = 2_000_000_000;
        // The cache vouches for files as they were when we started looking,
        // not when hashing finished: with one-second file times and a slow
        // tree, an edit in the second a file was read would otherwise look
        // two seconds old by the time the cache is saved.
        let started_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let index = self.read_index();
        let policy_hash = content_hash(pol.text().as_bytes());
        let same_policy = index.policy == policy_hash;
        let mut files = Vec::new();
        for f in self.walk()? {
            // Same policy text, same path: same class, and the name was
            // already checked.
            if same_policy && let Some(e) = index.files.get(&f.rel) {
                let class = if e.4 { Class::Public } else { Class::Private };
                files.push((f, class));
                continue;
            }
            let class = pol.classify(&f.rel);
            if class == Class::Never {
                continue;
            }
            if check_stored_path(&f.rel).is_err() {
                return Err(RepoError::Usage(format!(
                    "{:?} cannot be stored: the name is not usable on every OS (Windows device names like CON, a trailing dot or space, ':' or '\\'). Rename it, or mark it `never` in .sc-visibility",
                    f.rel
                )));
            }
            files.push((f, class));
        }
        let too_large: Vec<&str> = files
            .iter()
            .filter(|(f, _)| f.size > max)
            .map(|(f, _)| f.rel.as_str())
            .collect();
        if !too_large.is_empty() {
            return Err(RepoError::Usage(format!(
                "too large to store (over {max} bytes): {}; files this large are not supported yet. Mark it `never` in .sc-visibility",
                too_large.join(", ")
            )));
        }
        let keys = par_map(&files, |(f, class)| -> Result<String> {
            let public = *class == Class::Public;
            if let Some(StatEntry(size, mtime, ctime, ino, was_public, key)) =
                index.files.get(&f.rel)
                && *size == f.size
                && *mtime == f.mtime_ns
                && *ctime == f.ctime_ns
                && *ino == f.ino
                && *was_public == public
                && f.mtime_ns != 0
                && f.mtime_ns + SLACK_NS < index.saved_ns
                && f.ctime_ns + SLACK_NS < index.saved_ns
            {
                return Ok(key.clone());
            }
            Ok(hash_file(&f.abs, public)?)
        });
        let mut out = Vec::with_capacity(files.len());
        let mut fresh = StatIndex {
            saved_ns: started_ns,
            policy: policy_hash,
            files: BTreeMap::new(),
        };
        let mut dirty = index.files.len() != files.len() || !same_policy;
        for ((f, class), key) in files.into_iter().zip(keys) {
            let key = key?;
            let entry = StatEntry(
                f.size,
                f.mtime_ns,
                f.ctime_ns,
                f.ino,
                class == Class::Public,
                key.clone(),
            );
            dirty |= index.files.get(&f.rel) != Some(&entry);
            fresh.files.insert(f.rel.clone(), entry);
            let seen = Stamp(f.size, f.mtime_ns, f.ctime_ns, f.ino);
            out.push(WorkEntry {
                seen: seen.settled(started_ns).then_some(seen),
                rel: f.rel,
                abs: f.abs,
                class,
                key,
                size: f.size,
            });
        }
        // A cache: losing it only costs a re-read, so no flush to disk.
        // Rewritten when something changed, or when recently edited files
        // have aged enough to be trusted next time.
        let aging = fresh
            .files
            .values()
            .any(|e| e.1.max(e.2) + SLACK_NS >= index.saved_ns);
        if (dirty || aging)
            && let Ok(raw) = serde_json::to_vec(&fresh)
        {
            self.cache(self.index_path(), &raw);
        }
        Ok(out)
    }

    fn working_snapshot(&self, pol: &Policy) -> Result<Snapshot> {
        Ok(as_snapshot(self.working_entries(pol)?))
    }

    /// Changes in the working tree against the current commit. Needs no
    /// vault: private hashes come from the local cache.
    pub fn status(&self) -> Result<Vec<Change>> {
        let (head, work) = self.head_and_working()?;
        Ok(diff_snapshots(&head, &as_snapshot(work)))
    }

    /// The current commit's files, and the working tree's in the same order.
    fn head_and_working(&self) -> Result<(Snapshot, Vec<WorkEntry>)> {
        let pol = Policy::load(&self.root)?;
        let head = self.head_here(None).or_else(|e| match e {
            RepoError::OnlyInVault => self.head_public_only(),
            e => Err(e),
        })?;
        Ok((head, self.working_entries(&pol)?))
    }

    /// Refuses unless the working tree is exactly the current commit. Gives
    /// the tree as it was found, for [`Repo::checkout`].
    fn refuse_dirty(&self) -> Result<Vec<WorkEntry>> {
        let (head, work) = self.head_and_working()?;
        let same = |((p, h), w): ((&String, &Entry), &WorkEntry)| {
            *p == w.rel && h.class == w.class && h.key == w.key
        };
        if head.len() == work.len() && head.iter().zip(&work).all(same) {
            return Ok(work);
        }
        let changes = diff_snapshots(&head, &as_snapshot(work.iter().cloned()));
        if changes.is_empty() {
            return Ok(work);
        }
        Err(RepoError::Dirty(
            changes.into_iter().map(|c| c.path).collect(),
        ))
    }

    /// True when the working tree holds a file that is not public: private
    /// ones, and those never stored (keys, `.env` files).
    pub fn has_private_files(&self) -> Result<bool> {
        if self.bare {
            return Ok(false);
        }
        let pol = Policy::load(&self.root)?;
        Ok(policy::any_not_public(&self.root, &pol)?)
    }

    /// True when any commit on any branch holds private files. They stay
    /// readable, with the vault, after they are deleted from the working
    /// tree.
    pub fn has_private_history(&self) -> Result<bool> {
        let mut seen = HashSet::new();
        let mut q: Vec<String> = self.branches()?.into_values().collect();
        while let Some(id) = q.pop() {
            if seen.insert(id.clone()) {
                let c = self.read_commit(&id)?;
                if c.private.is_some() {
                    return Ok(true);
                }
                q.extend(c.parents);
            }
        }
        Ok(false)
    }

    /// The current commit's files as they stand in the folder: without the
    /// private ones that never came here, since they could not be read then.
    fn head_here(&self, v: Option<&Vault>) -> Result<Snapshot> {
        match self.lacks_private()? {
            true => self.head_public_only(),
            false => self.head_snapshot(v),
        }
    }

    /// [`Repo::head_here`], as far as this side can see it.
    fn head_here_visible(&self, v: Option<&Vault>) -> Result<Snapshot> {
        match self.head_here(v) {
            Err(RepoError::OnlyInVault | RepoError::NotShared(..)) => self.head_public_only(),
            r => r,
        }
    }

    fn head_public_only(&self) -> Result<Snapshot> {
        let Some(h) = self.head()? else {
            return Ok(Snapshot::new());
        };
        let c = self.read_commit(&h)?;
        Ok((*self.public_snapshot(&h, &c)?).clone())
    }

    /// Changes from a commit to the working tree.
    pub fn diff_to_working(&self, from: &str, v: Option<&Vault>) -> Result<Vec<Change>> {
        let pol = Policy::load(&self.root)?;
        Ok(diff_snapshots(
            &self.snapshot(from, v)?,
            &self.working_snapshot(&pol)?,
        ))
    }

    /// Changes between two commits (`from` none: everything is added).
    pub fn diff(&self, from: Option<&str>, to: &str, v: Option<&Vault>) -> Result<Vec<Change>> {
        let a = match from {
            Some(f) => self.snapshot(f, v)?,
            None => Snapshot::new(),
        };
        Ok(diff_snapshots(&a, &self.snapshot(to, v)?))
    }

    /// Changes of the public files between two commits. Needs no vault.
    pub fn diff_public(&self, from: &str, to: &str) -> Result<Vec<Change>> {
        let at = |id: &str| self.public_snapshot(id, &self.read_commit(id)?);
        Ok(diff_snapshots(&*at(from)?, &*at(to)?))
    }

    /// The text of `.sc-visibility` in a commit's snapshot; empty without.
    fn policy_text(&self, s: &Snapshot, v: Option<&Vault>) -> Result<String> {
        Ok(match s.get(policy::POLICY_FILE) {
            Some(e) => String::from_utf8_lossy(&self.read_entry(e, v)?).into_owned(),
            None => String::new(),
        })
    }

    /// The text of `.sc-visibility` in a commit, as far as it can be seen.
    pub fn policy_at(&self, commit: &str, v: Option<&Vault>) -> Result<String> {
        self.policy_text(&self.snapshot_visible(commit, v)?, v)
    }

    /// True when a commit holds files as private that its own policy calls
    /// public or `never`: a policy change nobody was asked about. The next
    /// commit would publish them, or drop them from the repository.
    fn opens_private(&self, s: &Snapshot, v: Option<&Vault>) -> Result<bool> {
        if !s.values().any(|e| e.class == Class::Private) {
            return Ok(false);
        }
        let Ok(pol) = Policy::parse(&self.policy_text(s, v)?) else {
            return Ok(false);
        };
        Ok(s.iter()
            .any(|(p, e)| e.class == Class::Private && pol.classify(p) != Class::Private))
    }

    // ---- commit ----

    /// Records the working tree as a new commit on the current branch.
    pub fn commit(&self, opts: &CommitOpts, v: Option<&Vault>) -> Result<CommitResult> {
        self.only_noted(self.commit_as(opts, v, true, false))
    }

    /// As [`Repo::commit`], but never to end a merge: that commit runs the
    /// project's checks and audits, so whoever may not run programs here may
    /// not make it.
    pub fn commit_running_nothing(
        &self,
        opts: &CommitOpts,
        v: Option<&Vault>,
    ) -> Result<CommitResult> {
        self.only_noted(self.commit_as(opts, v, true, true))
    }

    /// `asked`: what a person allows ([`Repo::allow_secrets`]) is about this
    /// commit.
    fn commit_as(
        &self,
        opts: &CommitOpts,
        v: Option<&Vault>,
        asked: bool,
        runs_nothing: bool,
    ) -> Result<CommitResult> {
        if asked {
            self.may_allow_secrets(&opts.by)?;
        }
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        self.check_not_followed(&refs.head)?;
        let parent = refs.branches.get(&refs.head).cloned();
        let merge = self.sealed_merge_state()?;
        if runs_nothing && merge.is_some() {
            return Err(RepoError::Usage(
                "a merge is in progress, and the commit that ends it runs this project's checks, so a person makes it with `sc commit` (or drops the merge with `sc merge --abort`)".into(),
            ));
        }
        // "Blind": committing without the vault, leaving private files
        // alone. Private files this side cannot see are carried forward
        // unchanged, never dropped: the commit keeps its parent's private
        // manifest. This is how an agent without the key works next to
        // private files, including hidden tests.
        // A vault that does not have them is as good as none.
        if let Some(v) = v {
            // Before the folder is read: what can come now, does.
            self.fill(v)?;
        }
        let locked = match &parent {
            Some(p) if opts.skip_private && v.is_some() => {
                match self.commit_keeps(p, merge.as_ref(), v) {
                    Err(
                        RepoError::OnlyInVault | RepoError::NotShared(..) | RepoError::MergeAgain,
                    ) => true,
                    r => !r.and_then(|()| self.has_list(p, v))?,
                }
            }
            _ => false,
        };
        let v = v.filter(|_| !locked);
        let blind = v.is_none() && opts.skip_private;
        let pol = Policy::load(&self.root)?;
        let entries = self.entries_to_commit(&pol)?;
        let mut folded = HashSet::new();
        for e in &entries {
            if !folded.insert(e.rel.to_lowercase()) {
                return Err(RepoError::Usage(format!(
                    "{:?} differs from another file only in case; that is one file on Windows and macOS. Rename one of them",
                    e.rel
                )));
            }
        }
        // `X` next to a directory `x/` works here but not on Windows or
        // macOS, where it is one name.
        check_checkout_paths("working tree", entries.iter().map(|e| &e.rel), true).map_err(
            |e| RepoError::Usage(format!("{e} on Windows and macOS. Rename one of them")),
        )?;
        if entries
            .iter()
            .any(|e| e.rel == gov::GOV_FILE && e.class != Class::Public)
        {
            return Err(RepoError::Governance(format!(
                "{} must be public, so everyone the rules bind can read them (it holds only names and public keys). Add `public {}` to .sc-visibility",
                gov::GOV_FILE,
                gov::GOV_FILE
            )));
        }
        // What goes into the commit as its rules is what the files in it were
        // judged by, also when the file changes while this runs: as it was
        // listed, and below as it was read to be stored.
        let judged_by = |class: Class, key: &str| {
            let rules = pol.text().as_bytes();
            key == match class {
                Class::Public => blob_id(rules),
                _ => content_hash(rules),
            }
        };
        if let Some(e) = entries.iter().find(|e| e.rel == policy::POLICY_FILE)
            && !judged_by(e.class, &e.key)
        {
            return Err(RepoError::Changed(policy::POLICY_FILE.into()));
        }
        // A rules file nobody can read would stop every branch it binds,
        // and `main`'s binds them all.
        if entries.iter().any(|e| e.rel == gov::GOV_FILE) {
            self.own_rules(None, v)?;
        }
        let n_private = entries.iter().filter(|e| e.class == Class::Private).count();
        // (A blind commit asks for nothing that only the vault can tell.)
        let or_skip = |e| match e {
            RepoError::OnlyInVault => RepoError::NeedVault(n_private.max(1)),
            RepoError::NotShared(c, reads) => RepoError::CommitLocked(c, reads),
            e => e,
        };
        if let Some(p) = parent.as_deref().filter(|_| !blind) {
            self.commit_keeps(p, merge.as_ref(), v).map_err(or_skip)?;
        }
        let parent_commit = match &parent {
            Some(p) => Some(self.read_commit(p)?),
            None => None,
        };
        let parent_snap = match (&parent, &parent_commit) {
            (Some(p), Some(c)) if blind => (*self.public_snapshot(p, c)?).clone(),
            (Some(p), _) => match self.snapshot(p, v) {
                // What is merged goes on from it, and has private files that
                // can be read (see `merge_as`): nothing of it is lost.
                Err(RepoError::NotShared(..))
                    if let Some(m) = &merge
                        && self.is_ancestor(p, &m.theirs)?
                        && self.snapshot(&m.theirs, v).is_ok() =>
                {
                    self.snapshot_visible(p, v)?
                }
                s => s.map_err(or_skip)?,
            },
            _ => Snapshot::new(),
        };

        // Only files that differ from the parent are read: an unchanged
        // file was scanned and stored when it was committed. Everything
        // below judges what this first pass read: small files are kept, and
        // a file read again later must still be the same bytes ([`stream`]).
        let changed: Vec<&WorkEntry> = entries
            .iter()
            .filter(|e| {
                parent_snap
                    .get(&e.rel)
                    .is_none_or(|p| p.class != e.class || p.key != e.key)
            })
            .collect();
        // (Not a file that comes with a merge: it was committed there, maybe
        // before its patterns were looked at.)
        if let Some(e) = changed.iter().find(|e| e.rel == gov::GOV_FILE) {
            let from_them = match &merge {
                Some(m) => self
                    .snapshot_visible(&m.theirs, v)?
                    .get(&e.rel)
                    .is_some_and(|t| t.key == e.key),
                None => false,
            };
            if !from_them {
                let text = fs::read(&e.abs)?;
                Governance::check_new(&String::from_utf8_lossy(&text))
                    .map_err(|e| RepoError::Usage(e.to_string()))?;
            }
        }
        let conflicted: HashSet<&str> = merge
            .iter()
            .flat_map(|m| &m.conflicts)
            .filter(|c| c.kind == "text")
            .map(|c| c.path.as_str())
            .collect();
        let into = merge.as_ref().map_or("", |m| &m.branch);
        #[cfg(test)]
        stream::tests::keyed();
        let files = stream::judge_files(&changed, &conflicted, into)?;
        #[cfg(test)]
        stream::tests::judged();
        // The rules are read again to be stored. Swapped in between, they
        // would go in with nobody asked about them.
        if let Some(f) = files.iter().find(|f| f.rel == policy::POLICY_FILE)
            && !judged_by(f.class, f.key())
        {
            return Err(RepoError::Changed(policy::POLICY_FILE.into()));
        }
        let file_at: HashMap<&str, &ChangedFile> =
            files.iter().map(|f| (f.rel.as_str(), f)).collect();

        // A merge's own conflict markers left in a file it conflicted on:
        // committing would store them as the file. Settled by editing the
        // file or by `sc resolve`.
        if let Some(m) = &merge {
            let unsettled: Vec<&str> = m
                .conflicts
                .iter()
                .filter(|c| file_at.get(c.path.as_str()).is_some_and(|f| f.markers))
                .map(|c| c.path.as_str())
                .collect();
            if !unsettled.is_empty() {
                return Err(RepoError::Usage(format!(
                    "{} still hold{} conflict markers from merging {}: {}. Edit them, or run `sc resolve <path> --take ours|theirs|both`, then commit (or `sc merge --abort`)",
                    unsettled.len(),
                    if unsettled.len() == 1 { "s" } else { "" },
                    m.branch,
                    unsettled.join(", ")
                )));
            }
        }

        // Secrets in public files: refuse, naming every file.
        let mut blocked = Vec::new();
        let mut review = Vec::new();
        for f in &files {
            let Some(scan) = &f.scan else { continue };
            match policy::check_scanned(&pol, &f.rel, Some(scan.clone())).verdict {
                Verdict::Block => blocked.push((f, Secrets::of(scan))),
                Verdict::Review => review.push(f.rel.clone()),
                _ => {}
            }
        }
        let theirs = match &merge {
            Some(m) if !blocked.is_empty() => self.snapshot_visible(&m.theirs, v)?,
            _ => Snapshot::new(),
        };
        self.settle_secrets(blocked, &[&parent_snap, &theirs], asked)?;

        // Files that are public here and that the working policy takes out
        // of the tree: this commit would read as deleting them, and whoever
        // takes it loses them. With the vault, private ones are carried.
        // (A repository that came from Git may hold files of a kind never
        // stored here; that is not this change's doing.)
        if opts.by.agent.is_some() && parent.is_some() {
            let changed = self.policy_text(&parent_snap, v).map_err(or_skip)? != pol.text();
            let hidden: Vec<String> = parent_snap
                .iter()
                .filter(|(p, e)| {
                    e.class == Class::Public
                        && match pol.classify(p) {
                            Class::Public => false,
                            Class::Private => blind,
                            Class::Never => changed,
                        }
                        && self.root.join(p).exists()
                })
                .map(|(p, _)| p.clone())
                .collect();
            if !hidden.is_empty() {
                return Err(RepoError::Hidden(hidden));
            }
        }

        // Private files that are still here and are not to be stored any
        // more: this commit would read as deleting them, and later versions
        // would be lost. Asked, whoever wrote the rule.
        let dropped: Vec<String> = parent_snap
            .iter()
            .filter(|(p, e)| {
                e.class == Class::Private
                    && pol.classify(p) == Class::Never
                    && self.root.join(p).exists()
            })
            .map(|(p, _)| p.clone())
            .collect();
        // Storing a file more openly than it was needs a person.
        let before = Before {
            parent: parent.as_deref(),
            parent_snap: &parent_snap,
            merge: merge.as_ref(),
        };
        let more = self.more_open(&before, &pol, &files, v).map_err(or_skip)?;
        if !dropped.is_empty()
            && (!(opts.allow_exposure || self.exposure_ok) || opts.by.agent.is_some())
        {
            // One yes is for all of it, so all of it is in the question.
            let mut also = String::new();
            for (files, what) in [
                (&dropped, ""),
                (&more.public, "makes {} file(s) public that were not"),
                (
                    &more.vault,
                    "puts {} file(s) that were never stored into the vault",
                ),
            ] {
                if !what.is_empty() && !files.is_empty() {
                    let what = what.replace("{}", &files.len().to_string());
                    also += &format!(". That also {what}: {}", all_of(files));
                }
                if let Some(rest) = rest_of(files) {
                    also += &format!(". The files not named: {rest}");
                }
            }
            if !more.rules.is_empty() {
                also += &format!(
                    ". That yes would also let .sc-visibility make public {}, for every file to come",
                    more.rules.join(", ")
                );
            }
            let files = dropped;
            return Err(RepoError::Dropped(Asked { files, also }));
        }
        if !opts.allow_exposure && !self.exposure_ok {
            // One yes is for all of it, so all of it is in the question.
            let mut also = String::new();
            if !more.rules.is_empty() {
                also += &format!(
                    ". That yes would also let .sc-visibility make public {}, for every file to come",
                    more.rules.join(", ")
                );
            }
            if !more.public.is_empty() {
                if let Some(rest) = rest_of(&more.public) {
                    also += &format!(". The files not named: {rest}");
                }
                if !more.vault.is_empty() {
                    also += &format!(
                        ". It would also put {} file(s) that were never stored into the vault: {}",
                        more.vault.len(),
                        all_of(&more.vault)
                    );
                    if let Some(rest) = rest_of(&more.vault) {
                        also += &format!(" ({rest})");
                    }
                }
                let files = more.public;
                return Err(RepoError::Exposure(Asked { files, also }));
            }
            if !more.vault.is_empty() {
                if let Some(rest) = rest_of(&more.vault) {
                    also += &format!(". The files not named: {rest}");
                }
                let files = more.vault;
                return Err(RepoError::NoLongerNever(Asked { files, also }));
            }
            if !more.rules.is_empty() {
                return Err(RepoError::RulesOpen(more.rules));
            }
        }
        if !more.is_empty() && opts.by.agent.is_some() {
            return Err(RepoError::Governance(
                "an agent cannot confirm making files public, rules that open what was closed, or storing what was never stored; a person must run this commit".into(),
            ));
        }
        if !opts.allow_exposure {
            // By `sc merge --allow-exposure`: the commit's own output is not
            // shown then.
            self.say_opened(more.public.iter().map(|p| format!("the file {p}")));
            self.say_opened(more.rules.iter().cloned());
            let stored = more.vault.iter();
            self.say_opened(stored.map(|p| format!("{p}, never stored before, to the vault")));
        }

        if n_private > 0 && v.is_none() && !opts.skip_private {
            return Err(RepoError::NeedVault(n_private));
        }
        if let Some(p) = parent.as_deref().filter(|_| !blind) {
            let here: HashSet<&str> = entries.iter().map(|e| e.rel.as_str()).collect();
            let gone = parent_snap
                .iter()
                .filter(|(p, e)| e.class == Class::Private && !here.contains(p.as_str()));
            self.may_delete(p, gone.map(|(p, _)| p), merge.as_ref(), v)?;
        }

        // The new snapshot: unchanged files keep their key; changed files
        // are keyed from the bytes just read (not from the stat index).
        let mut new_snap = Snapshot::new();
        let mut skipped_private = 0;
        for e in &entries {
            if file_at.contains_key(e.rel.as_str()) {
                continue;
            }
            if e.class == Class::Private && v.is_none() {
                skipped_private += 1;
                continue;
            }
            new_snap.insert(
                e.rel.clone(),
                Entry {
                    class: e.class,
                    key: e.key.clone(),
                },
            );
        }
        // Objects are prepared in memory and written together, in parallel,
        // just before the branch moves. A public file's object is the buffer
        // it was read into, borrowed: no second copy. Files not kept in
        // memory are stored on their own, before that (`store_large`).
        let mut batch: Vec<(String, std::borrow::Cow<'_, [u8]>)> = Vec::new();
        let manifest_raw: Vec<u8>;
        let mut private_items: Vec<(String, vault::Source)> = Vec::new();
        for f in &files {
            if f.class == Class::Private {
                let Some(v) = v else {
                    skipped_private += 1;
                    continue;
                };
                let name = blob_name(&self.id, &f.plain);
                if !v.contains(&name)? {
                    private_items.push((name, f.source()));
                }
            } else if let Some(object) = f.kept_object() {
                batch.push((f.key().to_string(), object.into()));
            }
            new_snap.insert(
                f.rel.clone(),
                Entry {
                    class: f.class,
                    key: f.key().to_string(),
                },
            );
        }
        let mut manifest = PrivateManifest::default();
        let mut tree_files = BTreeMap::new();
        for (p, e) in &new_snap {
            match e.class {
                Class::Public => tree_files.insert(p.clone(), e.key.clone()),
                _ => manifest.files.insert(p.clone(), e.key.clone()),
            };
        }
        let changes = diff_snapshots(&parent_snap, &new_snap);
        if changes.is_empty() && merge.is_none() {
            return Err(RepoError::NothingToCommit(
                parent
                    .as_deref()
                    .map_or("an empty tree".into(), |p| p[..12].to_string()),
            ));
        }
        let gov = self.branch_rules(&refs.head, parent.as_deref(), v)?;
        let mut merged_checks: Option<Vec<CheckRun>> = None;
        if merge.as_ref().is_some_and(|m| m.needs_checks) {
            let copy = self.scratch("merged")?;
            for e in &entries {
                let to = copy.at.join(&e.rel);
                if let Some(d) = to.parent() {
                    fs::create_dir_all(d)?;
                }
                copy_plain(e, &to)?;
            }
            let run = self.run_checks(&copy, &gov.checks)?;
            drop(copy);
            let failed: Vec<String> = run
                .iter()
                .filter(|c| !c.ok)
                .map(|c| format!("{} (`{}`): {}", c.name, c.command, last_line(&c.tail)))
                .collect();
            if !failed.is_empty() {
                return Err(RepoError::Checks(format!(
                    "the merged result fails {} check(s): {}. The two sides merge as text but not as a program. Fix the files, then `sc commit` again; or `sc merge --abort`",
                    failed.len(),
                    failed.join("; ")
                )));
            }
            merged_checks = Some(run);
        }
        // Test integrity: read the change for moves that make tests pass
        // without making the code right.
        // In a merge, what their side brought was judged when it was
        // committed. What counts here is what the resolution itself wrote:
        // every path that ends up different from both sides (RT2-C01).
        let theirs_snap = match &merge {
            Some(m) => Some(self.snapshot_visible(&m.theirs, v)?),
            None => None,
        };
        let own_change = |c: &Change| match &theirs_snap {
            Some(t) => t.get(&c.path).map(|e| &e.key) != new_snap.get(&c.path).map(|e| &e.key),
            None => true,
        };
        let findings = if gov.integrity == IntegrityMode::Off || parent.is_none() {
            vec![]
        } else {
            // One file is in memory at a time. A file that changed since the
            // first pass refuses the commit: what is judged is what is stored.
            let failed = std::cell::RefCell::new(None);
            let lazy: Vec<LazyChange> = changes
                .iter()
                .filter(|c| own_change(c))
                .map(|c| LazyChange {
                    path: &c.path,
                    old: parent_snap.get(&c.path).and_then(|e| self.side(e, v)),
                    new: file_at.get(c.path.as_str()).map(|f| f.side(&failed)),
                })
                .collect();
            let found = test_findings(&gov, &lazy);
            drop(lazy);
            if let Some(e) = failed.into_inner() {
                return Err(e);
            }
            found
        };
        let blocking: Vec<Finding> = findings
            .iter()
            .filter(|f| f.level == Level::Block)
            .cloned()
            .collect();
        if !blocking.is_empty() && opts.by.agent.is_some() && gov.integrity == IntegrityMode::Strict
        {
            return Err(RepoError::Integrity(blocking));
        }
        // (c) The rules are changed by people. An agent that could edit
        // `.sc-governance` on its own branch could switch its own checks
        // off there (RT2-C02).
        if opts.by.agent.is_some()
            && parent.is_some()
            && changes
                .iter()
                .any(|c| c.path == gov::GOV_FILE && own_change(c))
        {
            return Err(RepoError::Governance(format!(
                "an agent cannot change {}; a person makes that commit",
                gov::GOV_FILE
            )));
        }
        // File locks (docs/locks.md): a change this commit makes itself to a
        // file someone else has locked is refused. What a merge brings from
        // the other side was committed under its author's lock.
        let own: Vec<&str> = changes
            .iter()
            .filter(|c| own_change(c))
            .map(|c| c.path.as_str())
            .collect();
        let held = self.locked_by_others(&own, &opts.by)?;
        if !held.is_empty() {
            return Err(RepoError::FileLocked(format!(
                "someone else has locked {}. Ask them to `sc unlock`, or keep your copy aside until they do (`sc locks`)",
                held.join(", ")
            )));
        }
        self.enforce_commit_rules(
            &refs,
            &gov,
            parent.as_deref(),
            &changes,
            &new_snap,
            &blocking,
            &opts.by,
            merge.as_ref(),
        )?;
        // A conflict resolution writes lines neither side had, and they
        // land with the merge commit itself, which no `sc verify` covers
        // before it lands. So the protected branch's audits read what the
        // resolution wrote here (R81-1). A verify after it lands audits the
        // same paths (`run_audits`, R81-2), but by then it is on the branch.
        if let (Some(m), Some(parent_id), Some(theirs_snap)) =
            (&merge, parent.as_deref(), theirs_snap.as_ref())
            && gov.is_protected_branch(&refs.head)
            && !gov.audits.is_empty()
            && !own.is_empty()
        {
            let own_changes: Vec<audit::ChangedPath> = changes
                .iter()
                .filter(|c| own_change(c))
                .map(|c| audit::ChangedPath {
                    change: c.change,
                    public: c.class == Class::Public,
                    path: c.path.clone(),
                })
                .collect();
            self.audit_resolution(
                &gov,
                &refs.head,
                m,
                parent_id,
                &parent_snap,
                theirs_snap,
                &own_changes,
                &entries,
                &file_at,
                v,
            )?;
        }

        // Large public files are read again here. If one changed, the commit
        // is refused while the vault still holds nothing of it.
        self.store_large(&files)?;

        // Then private data, all in one vault index write.
        let parent_private: BTreeMap<&String, &String> = parent_snap
            .iter()
            .filter(|(_, e)| e.class == Class::Private)
            .map(|(p, e)| (p, &e.key))
            .collect();
        let parent_token = parent_commit.as_ref().and_then(|c| c.private.clone());
        let token = if blind {
            match &merge {
                None => parent_token,
                // A blind merge can only keep one side's private files
                // whole: whichever side changed them since the base.
                Some(m) => {
                    let theirs = self.read_commit(&m.theirs)?.private;
                    let base = match self.merge_base(parent.as_deref().unwrap_or(""), &m.theirs) {
                        Ok(Some(b)) => self.read_commit(&b)?.private,
                        _ => None,
                    };
                    if theirs == parent_token || theirs == base {
                        parent_token
                    } else if parent_token == base {
                        theirs
                    } else {
                        return Err(RepoError::OnlyInVault);
                    }
                }
            }
        } else if manifest.files.is_empty() {
            None
        } else if parent_token.is_some()
            && merge.is_none()
            && manifest
                .files
                .iter()
                .eq(parent_private.iter().map(|(p, h)| (*p, *h)))
        {
            // Private files unchanged: the parent's manifest is this
            // commit's too, and the vault is not written at all.
            parent_token
        } else {
            let v = v.expect("checked above");
            let t = manifest.new_token()?;
            manifest_raw =
                serde_json::to_vec(&manifest).map_err(|e| RepoError::Corrupt(e.to_string()))?;
            private_items.push((
                manifest_name(&self.id, &t),
                vault::Source::Bytes(&manifest_raw),
            ));
            v.put_all(&private_items).map_err(stream::or_changed)?;
            Some(t)
        };

        let tree_id = self.write_tree(&tree_files, &mut batch)?;
        let mut parents: Vec<String> = parent.iter().cloned().collect();
        if let Some(m) = &merge {
            parents.push(m.theirs.clone());
        }
        let commit = Commit {
            format: FORMAT,
            replaces_private: self.replaces_private(&parents, token.as_ref(), v)?,
            parents,
            tree: tree_id,
            private: token,
            message: opts.message.clone(),
            by: opts.by.clone(),
            time: now(),
            // That a person said yes is known wherever this commit goes.
            // Where no file is open yet, the rules file stands for it.
            exposed: match more.public.is_empty() && !more.rules.is_empty() {
                true => vec![policy::POLICY_FILE.into()],
                false => more.public.clone(),
            },
            git: None,
        };
        let whose = match asked {
            true => Whose::Folder,
            false => Whose::Merge,
        };
        let (id, full) = self.new_commit(&commit, (!blind).then_some(&manifest.files), whose, v)?;
        // The commit object goes last: wherever a commit object exists on
        // disk, everything beneath it does too (push and pull rely on it).
        batch.push((id.clone(), full.into()));
        let branch = refs.head.clone();
        let action = if merge.is_some() { "merge" } else { "commit" };
        // The objects and the journal line are flushed at the same time;
        // the branch moves only after both are on disk. A crash in between
        // leaves a journal line for a move that did not happen, which
        // `undo` and `audit` already tolerate.
        let entry = JournalEntry {
            time: commit.time,
            branch: branch.clone(),
            old: parent.clone(),
            new: Some(id.clone()),
            action: action.to_string(),
            by: opts.by.clone(),
            prev: String::new(),
            secrets_allowed: self.note_let_in(),
            yes_brought: vec![],
        };
        let (wrote, journaled) = std::thread::scope(|s| {
            let w = s.spawn(|| self.write_in_order(&batch));
            let j = self.journal(&entry);
            (w.join().expect("writer thread panicked"), j)
        });
        wrote?;
        journaled?;
        if let Some(mut runs) = merged_checks {
            // The merged result was checked just above: keep that with the
            // merge commit, so a remote can ask for it (RT2-C08). Unsigned;
            // where the rules list runners, a runner still has to verify it.
            for c in &mut runs {
                c.tail.clear();
                c.output_hash.clear();
            }
            let rec = CheckRecord {
                format: 1,
                repository: self.id.clone(),
                commit: id.clone(),
                into: branch.clone(),
                base: parent.clone(),
                checks: runs,
                replay: "not-needed".into(),
                restored: vec![],
                held_out: 0,
                replay_checks: vec![],
                // Not audited here: where the rules name audits, this
                // record is not accepted, and `sc evidence` asks for an
                // `sc verify` of the merge commit (docs/audits.md).
                audits: vec![],
                time: commit.time,
                runner: None,
                key: None,
                sig: None,
            };
            let path = self.records_path("checks", &id);
            let mut line =
                serde_json::to_vec(&rec).map_err(|e| RepoError::Corrupt(e.to_string()))?;
            line.push(b'\n');
            self.append_lines(&path, &line)?;
        }
        if !manifest.files.is_empty() {
            self.save_local_private(&id, &manifest, true)?;
            // They are from this folder. (An `sc` of before may have left a
            // note there that takes any for missing.)
            if let Some(token) = &commit.private {
                self.note_came(token, true)?;
            }
        } else if blind && let Some(token) = &commit.private {
            // The other side's were out of sight when it was merged, or this
            // side's, so that the merge took theirs for deleted here.
            let away = merge.as_ref().is_some_and(|m| m.unseen.1) || self.merged_without()?;
            // It carries the private files of a parent, and which those are
            // must stay known here.
            for p in &commit.parents {
                let c = self.read_commit(p)?;
                if c.private.as_ref() == Some(token)
                    && let Some((m, _)) = self.list_here(p)
                {
                    let ours = parent.as_ref() == Some(p);
                    let came = !away && !(ours && self.lacks_private()?);
                    self.save_local_private(&id, &m, came)?;
                    break;
                }
            }
            if away {
                self.note_came(token, false)?;
            }
        }
        self.hold_for_commit(&before, &new_snap, &more, v)?;
        let to = Cleared::commit(&refs, &id, &more);
        self.set_tip(&mut refs, to)?;
        self.release(&id, &pol, &new_snap, &more, &files)?;
        if merge.is_some() {
            let _ = self.drop_merge_state();
        }
        match &merge {
            Some(m) => self.call_folders(m.in_mixed.iter(), &new_snap),
            None => self.call_folders(parent_snap.keys(), &new_snap),
        }
        Ok(CommitResult {
            id,
            branch,
            changes,
            review,
            skipped_private,
            exposed: more.public,
            opened: more.rules,
            no_longer_never: more.vault,
            integrity: findings,
        })
    }

    // ---- history ----

    /// Commits reachable from `start`, newest first, at most `limit`. A
    /// commit is never listed before one of its children, even when clocks
    /// disagree or commits share a second.
    pub fn log(&self, start: &str, limit: usize) -> Result<Vec<(String, Commit)>> {
        self.log_but(start, limit, &HashSet::new())
    }

    /// [`Repo::log`] without the commits in `known`, which has all that its
    /// own stand on.
    fn log_but(
        &self,
        start: &str,
        limit: usize,
        known: &HashSet<String>,
    ) -> Result<Vec<(String, Commit)>> {
        if known.contains(start) {
            return Ok(Vec::new());
        }
        let mut all: BTreeMap<String, Commit> = BTreeMap::new();
        let mut q = VecDeque::from([start.to_string()]);
        while let Some(id) = q.pop_front() {
            if all.contains_key(&id) || known.contains(&id) {
                continue;
            }
            let c = self.read_commit(&id)?;
            q.extend(c.parents.iter().cloned());
            all.insert(id, c);
        }
        let mut children: BTreeMap<&str, usize> = all.keys().map(|k| (k.as_str(), 0)).collect();
        for c in all.values() {
            for p in c.parents.iter().filter(|p| !known.contains(*p)) {
                *children.get_mut(p.as_str()).expect("parent was read") += 1;
            }
        }
        let mut ready: Vec<&str> = vec![start];
        let mut out = Vec::new();
        while out.len() < limit {
            let Some(i) = (0..ready.len()).max_by(|&x, &y| {
                (all[ready[x]].time, ready[x]).cmp(&(all[ready[y]].time, ready[y]))
            }) else {
                break;
            };
            let id = ready.swap_remove(i);
            let c = &all[id];
            for p in c.parents.iter().filter(|p| !known.contains(*p)) {
                let n = children.get_mut(p.as_str()).expect("parent was read");
                *n -= 1;
                if *n == 0 {
                    ready.push(p.as_str());
                }
            }
            out.push((id.to_string(), c.clone()));
        }
        Ok(out)
    }

    /// Whether `anc` is `desc` or one of its ancestors. Stops as soon as it
    /// meets `anc`, so checking a push that only adds commits reads just
    /// those commits, not the whole history.
    pub(crate) fn is_ancestor(&self, anc: &str, desc: &str) -> Result<bool> {
        self.is_ancestor_fast(anc, desc)
    }

    /// For `commit`, already on the branch at `into_tip`: the base it
    /// landed on. That is its own first parent if it sits on the branch's
    /// first-parent line, otherwise its merge base with the first parent
    /// of the commit that brought it in.
    fn base_when_landed(&self, into_tip: &str, commit: &str) -> Result<Option<String>> {
        let mut at = into_tip.to_string();
        loop {
            let parents = self.parents_of(&at)?;
            if at == commit {
                return Ok(parents.first().cloned());
            }
            let Some(p0) = parents.first() else {
                return Ok(None);
            };
            if !self.is_ancestor(commit, p0)? {
                return self.merge_base(p0, commit);
            }
            at = p0.clone();
        }
    }

    fn ancestors(&self, start: &str) -> Result<HashSet<String>> {
        let mut seen = HashSet::new();
        let mut q = VecDeque::from([start.to_string()]);
        while let Some(id) = q.pop_front() {
            if seen.insert(id.clone()) {
                q.extend(self.parents_of(&id)?);
            }
        }
        Ok(seen)
    }

    /// Best common ancestor: the common ancestor no other common ancestor descends from,
    /// newest first when there are several.
    fn merge_base(&self, a: &str, b: &str) -> Result<Option<String>> {
        self.merge_base_fast(a, b)
    }

    /// [`Repo::merge_base`] from the commits alone, reading both histories.
    fn merge_base_slow(&self, a: &str, b: &str) -> Result<Option<String>> {
        let aa = self.ancestors(a)?;
        let bb = self.ancestors(b)?;
        let common: HashSet<&String> = aa.intersection(&bb).collect();
        // A common ancestor reachable from another common ancestor is not
        // the best one: mark everything below any common ancestor's parents.
        let mut below: HashSet<String> = HashSet::new();
        let mut q: VecDeque<String> = VecDeque::new();
        for c in &common {
            q.extend(self.parents_of(c)?);
        }
        while let Some(id) = q.pop_front() {
            if below.insert(id.clone()) {
                q.extend(self.parents_of(&id)?);
            }
        }
        let best: Vec<&String> = common.into_iter().filter(|c| !below.contains(*c)).collect();
        self.newest_of(best)
    }

    /// Of several best common ancestors, the newest by commit time (then by
    /// id): one rule for both ways of finding them.
    fn newest_of<'a>(&self, cands: impl IntoIterator<Item = &'a String>) -> Result<Option<String>> {
        let mut best: Option<(u64, String)> = None;
        for c in cands {
            let cand = (self.read_commit(c)?.time, c.clone());
            if best.as_ref().is_none_or(|b| cand > *b) {
                best = Some(cand);
            }
        }
        Ok(best.map(|b| b.1))
    }

    /// Commits that changed `path`, newest first: who touched this file,
    /// which agent, which model, for whom.
    pub fn who(
        &self,
        path: &str,
        limit: usize,
        v: Option<&Vault>,
    ) -> Result<Vec<(String, Commit, &'static str)>> {
        let Some(head) = self.head()? else {
            return Ok(vec![]);
        };
        let mut out = Vec::new();
        for (id, c) in self.log(&head, usize::MAX)? {
            if out.len() >= limit {
                break;
            }
            let now = self.snapshot(&id, v)?.get(path).cloned();
            let before = match c.parents.first() {
                Some(p) => self.snapshot(p, v)?.get(path).cloned(),
                None => None,
            };
            let change = match (&before, &now) {
                (None, Some(_)) => "added",
                (Some(_), None) => "deleted",
                (Some(a), Some(b)) if a != b => "modified",
                _ => continue,
            };
            out.push((id, c, change));
        }
        Ok(out)
    }

    /// Re-scans every public file in history with today's scanner. Rules
    /// improve; a secret committed last month may only be caught now.
    pub fn leaks(&self) -> Result<Vec<Leak>> {
        let mut out = Vec::new();
        let mut seen_blobs = HashSet::new();
        let mut all = self.branches()?;
        // Nothing to read there, and a rule may take anything for a secret.
        all.remove(SEALED);
        let mut starts: Vec<String> = all.into_values().collect();
        starts.sort();
        starts.dedup();
        let mut seen_commits = HashSet::new();
        let mut seen_trees = HashSet::new();
        for s in starts {
            for (id, c) in self.log_but(&s, usize::MAX, &seen_commits)? {
                seen_commits.insert(id.clone());
                // A directory that did not change has nothing new in it.
                let mut files = Vec::new();
                let mut new_trees = Vec::new();
                let mut look = vec![(c.tree.clone(), String::new())];
                while let Some((t, at)) = look.pop() {
                    if seen_trees.contains(&t) {
                        continue;
                    }
                    let node = self.read_tree_node(&t)?;
                    files.extend(node.files.into_iter().map(|(n, b)| (format!("{at}{n}"), b)));
                    let inner = node.dirs.into_iter();
                    look.extend(inner.map(|(n, t)| (t, format!("{at}{n}/"))));
                    new_trees.push(t);
                }
                seen_trees.extend(new_trees);
                files.sort_unstable();
                for (path, blob) in files {
                    if !seen_blobs.insert(blob.clone()) {
                        continue;
                    }
                    let scan = self.scan_blob(&blob)?;
                    let findings: Vec<_> =
                        scan.findings.into_iter().filter(answered::blocks).collect();
                    if !findings.is_empty() {
                        out.push(Leak {
                            commit: id.clone(),
                            path,
                            findings,
                            more: scan.more.block,
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    /// Checks every object, ref and reachable commit. Empty means healthy.
    pub fn fsck(&self) -> Result<Vec<String>> {
        let mut bad = Vec::new();
        if let Err(e) = self.read_held() {
            bad.push(e.to_string());
        }
        let mut found: Vec<(String, PathBuf)> = Vec::new();
        let mut shards = Vec::from_iter(fs::read_dir(self.dir.join("objects"))?);
        if let Some(also) = &self.also {
            shards.extend(fs::read_dir(also)?);
        }
        for shard in shards {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                bad.push(format!(
                    "objects/{}: not a directory",
                    shard.file_name().to_string_lossy()
                ));
                continue;
            }
            for obj in fs::read_dir(shard.path())? {
                let obj = obj?;
                let name = format!(
                    "{}{}",
                    shard.file_name().to_string_lossy(),
                    obj.file_name().to_string_lossy()
                );
                if obj.file_name().to_string_lossy().starts_with(".tmp-") {
                    continue; // left by a crash mid-write; harmless
                }
                if !is_id(&name) || !obj.file_type()?.is_file() {
                    bad.push(format!("objects/{name}: unexpected entry"));
                    continue;
                }
                found.push((name, obj.path()));
            }
        }
        // Every object is read and hashed once, in parallel.
        // Read in small pieces: memory stays flat however large an object is.
        let checked = par_map(&found, |(name, path)| {
            (|| -> io::Result<bool> {
                let f = policy::open_plain(path)?;
                if f.metadata()?.len() > MAX_BLOB {
                    return Ok(false);
                }
                let mut h = blake3::Hasher::new();
                h.update_reader(f)?;
                Ok(crypto::hex(h.finalize().as_bytes()) == *name)
            })()
            .unwrap_or(false)
        });
        let mut good: HashSet<&str> = HashSet::new();
        for ((name, _), ok) in found.iter().zip(checked) {
            if ok {
                good.insert(name);
            } else {
                bad.push(format!("object {name}: contents do not match its id"));
            }
        }
        let refs = match self.read_refs() {
            Ok(r) => r,
            Err(e) => {
                bad.push(e.to_string());
                return Ok(bad);
            }
        };
        // Then every branch must reach only objects that passed.
        let mut seen = HashSet::new();
        let mut trees_seen: HashSet<String> = HashSet::new();
        for (branch, id) in &refs.branches {
            let mut q = VecDeque::from([id.clone()]);
            while let Some(c) = q.pop_front() {
                if !seen.insert(c.clone()) {
                    continue;
                }
                match self.read_commit(&c) {
                    Ok(commit) => {
                        let mut stack = vec![commit.tree.clone()];
                        while let Some(t) = stack.pop() {
                            if !trees_seen.insert(t.clone()) {
                                continue;
                            }
                            match self.read_tree_node(&t) {
                                Ok(node) => {
                                    for (name, b) in &node.files {
                                        if !good.contains(b.as_str()) {
                                            bad.push(format!(
                                                "{name} in commit {}: object {b} is missing or damaged",
                                                &c[..12]
                                            ));
                                        }
                                    }
                                    stack.extend(node.dirs.into_values());
                                }
                                Err(e) => bad.push(format!("commit {}: {e}", &c[..12])),
                            }
                        }
                        if let Err(e) = self.check_tree(&commit.tree) {
                            bad.push(format!("commit {}: {e}", &c[..12]));
                        }
                        q.extend(commit.parents);
                    }
                    Err(e) => bad.push(format!("branch {branch}: {e}")),
                }
            }
        }
        bad.sort();
        bad.dedup();
        Ok(bad)
    }

    // ---- branches ----

    /// Creates a branch at `at` (default: the current commit).
    pub fn create_branch(&self, name: &str, at: Option<&str>, by: &By) -> Result<String> {
        check_branch_name(name)?;
        if name.len() >= 6 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
            // It would shadow commits whose id starts with it (RT-H9).
            return Err(RepoError::Usage(format!(
                "{name:?} looks like a commit id; pick a branch name with a letter outside a-f"
            )));
        }
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        if refs.branches.contains_key(name) {
            return Err(RepoError::Usage(format!("branch {name:?} already exists")));
        }
        self.check_not_followed(name)?;
        let id = match at {
            Some(r) => self.resolve(r)?,
            None => refs.branches.get(&refs.head).cloned().ok_or_else(|| {
                RepoError::Usage("commit something first: a branch needs a commit".into())
            })?,
        };
        self.check_rules_parse(name, &id, None)?;
        self.check_new_protected_branch(&refs, name, &id)?;
        // In the repository that holds the locks, a branch at a commit no
        // branch has (an undone one, say) is checked like a push (RV-6).
        if self.remote().is_none() {
            self.check_received_locks(&refs, None, &id)?;
        }
        let to = self.may_move(&refs, name, Some(&id), Way::Branch, by, None)?;
        self.move_branch(&mut refs, to, by)?;
        Ok(id)
    }

    /// Switches the working tree to another branch. Refuses with uncommitted
    /// changes, and never overwrites a file the repository does not track.
    pub fn switch(&self, name: &str, v: Option<&Vault>, create: bool, by: &By) -> Result<()> {
        if create {
            self.create_branch(name, None, by)?;
        }
        if name == SEALED {
            self.check_not_followed(name)?;
        }
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        let target = refs.branches.get(name).cloned().ok_or_else(|| {
            RepoError::Usage(format!(
                "no branch named {name:?}; create it with `sc switch -c {name}`"
            ))
        })?;
        if self.read_merge_state().is_some() {
            return Err(RepoError::Usage(
                "a merge is in progress: commit or `sc merge --abort` first".into(),
            ));
        }
        // Same commit (for example a branch just made here): nothing in the
        // working tree changes, so uncommitted work simply comes along.
        if refs.branches.get(&refs.head) == Some(&target) {
            refs.head = name.to_string();
            return self.write_refs(&refs);
        }
        let work = self.refuse_dirty()?;
        // Without the vault, private files are left exactly as they are.
        let (cur, next) = self.side_by_side(self.head()?.as_deref(), &target, v)?;
        self.checkout(&cur, &next, &BTreeMap::new(), &work, v)?;
        self.note_next(&target, &next)?;
        refs.head = name.to_string();
        self.write_refs(&refs)?;
        self.landed(&next)
    }

    /// Whether the changed files `dirty` are already as `next` has them: what
    /// a move to `next` leaves when it is stopped before the branch moves.
    /// Going on then loses nothing.
    fn already_there(&self, dirty: &[String], next: &Snapshot) -> Result<bool> {
        for p in dirty {
            check_stored_path(p)?;
            let abs = self.root.join(p);
            let there = match (next.get(p), fs::symlink_metadata(&abs)) {
                (Some(e), Ok(m)) => {
                    m.is_file() && hash_file(&abs, e.class == Class::Public)? == e.key
                }
                (None, Err(e)) => e.kind() == io::ErrorKind::NotFound,
                _ => false,
            };
            if !there {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// [`Repo::refuse_dirty`], unless a move to `next` was stopped on its way
    /// and everything changed is already as it will be. `cur` becomes what
    /// was found, for [`Repo::checkout`].
    fn clean_or_going_on(&self, cur: &mut Snapshot, next: &Snapshot) -> Result<Vec<WorkEntry>> {
        let dirty = match self.refuse_dirty() {
            Err(RepoError::Dirty(d)) => d,
            r => return r,
        };
        if !self.already_there(&dirty, next)? {
            return Err(RepoError::Dirty(dirty));
        }
        for p in dirty {
            match next.get(&p) {
                Some(e) => cur.insert(p, e.clone()),
                None => cur.remove(&p),
            };
        }
        Ok(self.head_and_working()?.1)
    }

    /// Makes the working tree go from `cur`, which it was found to be, to
    /// `next`: writes changed files, removes files `next` does not have.
    /// `work` is the tree as [`Repo::refuse_dirty`] found it.
    /// `texts` are contents to write in place of what `next` says (merged
    /// files). Checks everything before the first working file changes.
    /// Files of one's own that the rules in `next` would open are held first,
    /// and so is what is private in `next`, until the caller has written down
    /// where the tree is now and says [`Repo::landed`] (`repo/held.rs`).
    fn checkout(
        &self,
        cur: &Snapshot,
        next: &Snapshot,
        texts: &BTreeMap<String, Vec<u8>>,
        work: &[WorkEntry],
        v: Option<&Vault>,
    ) -> Result<()> {
        // Two paths that differ only in case are one file on Windows and
        // macOS: refuse such a tree everywhere (RT-H12b).
        if let Some((_, p)) = same_but_case(next) {
            return Err(RepoError::Corrupt(format!(
                "two paths differ only in case ({p:?}); they would be one file on Windows and macOS"
            )));
        }
        let was = |p: &str, e| Was::Holds(e, seen_in(work, p));
        // What goes, by its folded name: it may come back in another case.
        let mut goes: HashMap<String, (&String, &Entry)> = HashMap::new();
        for (p, e) in cur.iter().filter(|(p, _)| !next.contains_key(*p)) {
            goes.insert(fold_name(p), (p, e));
        }
        let mut names = Names::new(&self.root);
        // Old names of files that such a disk has under their new one already.
        let mut respelled: HashSet<&str> = HashSet::new();
        // Every old name that comes back in another case, on any disk.
        let mut back: HashSet<&str> = HashSet::new();
        let mut targets: Vec<Target> = Vec::new();
        for (p, e) in next {
            check_stored_path(p)?;
            let text = texts.get(p);
            let old = cur.get(p);
            if old == Some(e) && text.is_none() {
                continue;
            }
            let to = text.map_or(To::Stored(e), |t| To::Text(t));
            if let Some(old) = old {
                targets.push(Target::new(&self.root, p, to, was(p, old)));
                continue;
            }
            let abs = self.root.join(p);
            let before = if goes.is_empty() {
                None
            } else {
                goes.get(&fold_name(p))
            };
            back.extend(before.map(|(before, _)| before.as_str()));
            if let Some((before, old)) = before
                && names.are_one_file(before, p)
            {
                // Windows and macOS: that is the tracked file, under the name
                // it had. It is replaced as any other, never removed (RT-H12c).
                respelled.insert(before);
                if *old != e || text.is_some() {
                    targets.push(Target::new(&self.root, p, to, was(before, old)));
                }
                continue;
            }
            // (A directory there, not a link to one, is refused by `place`.)
            let dir = || fs::symlink_metadata(&abs).is_ok_and(|m| m.is_dir());
            if abs.exists() && !dir() {
                // Untracked file in the way: only fine if identical.
                let public = e.class == Class::Public;
                let there = match hash_file(&abs, public) {
                    // A link, or gone again.
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    there => Some(there?),
                };
                // (A merged text is always for a file that is tracked.)
                if text.is_some() || there.as_ref() != Some(&e.key) {
                    return Err(RepoError::Usage(format!(
                        "refused: {p} is not tracked here and would be overwritten. Move it away first"
                    )));
                }
                continue;
            }
            let was = Was::now(&abs)?;
            targets.push(Target::new(&self.root, p, to, was));
        }
        let writes = targets.len();
        for (p, e) in cur {
            if !next.contains_key(p) && !respelled.contains(p.as_str()) {
                check_stored_path(p)?;
                targets.push(Target::new(&self.root, p, To::Gone, was(p, e)));
            }
        }
        // Everything is read, checked against its id and written beside its
        // place before any working file changes, so a damaged object or a
        // full disk stops the switch with the files untouched.
        let gone: HashSet<&Path> = targets[writes..].iter().map(|t| &*t.abs).collect();
        self.hold(
            Some(next),
            None,
            // (What comes back in another case is held by its name: here the
            // one name is private, there the other may be public.)
            &|p| next.contains_key(p) || (gone.contains(&*self.root.join(p)) && !back.contains(p)),
            true,
            v,
        )?;
        self.place(&targets, v)?;
        let top = self.top()?;
        if names.are_one_here() {
            // One that `cur` spells in two ways has either of them here, also
            // around files that stay.
            let mixed = Folders::new(cur.keys().map(String::as_str)).is_some();
            let new = next.keys().filter(|p| mixed || !cur.contains_key(*p));
            respell(&self.root, &top, new.map(String::as_str));
        }
        for t in &targets[writes..] {
            top.prune(Path::new(t.path()).parent().unwrap_or(Path::new("")));
        }
        Ok(())
    }

    // ---- merge ----

    /// Refuses when the current branch is no longer at `ours`: another
    /// command moved it after this one read it and before it took the lock
    /// (RA-7). Acting on the old tip would drop that command's commit.
    fn still_at(&self, refs: &Refs, ours: &str) -> Result<()> {
        if refs.branches.get(&refs.head).map(String::as_str) == Some(ours) {
            Ok(())
        } else {
            Err(RepoError::Usage(format!(
                "{} moved while this merge was being worked out (another command committed). Nothing was changed; run the merge again",
                refs.head
            )))
        }
    }

    /// Merges `branch` into the current branch. Clean merges commit at once;
    /// conflicts are written into the files with markers and wait for a
    /// `sc commit`.
    pub fn merge(&self, branch: &str, by: &By, v: Option<&Vault>) -> Result<MergeResult> {
        self.merge_as(branch, branch, &format!("Merge {branch}"), by, v)
    }

    /// [`Repo::merge`] of any revision, under a name and a message of the
    /// caller's: the landing queue merges the exact commit it was given.
    fn merge_as(
        &self,
        rev: &str,
        branch: &str,
        message: &str,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<MergeResult> {
        let theirs = self.resolve(rev)?;
        let ours = self
            .head()?
            .ok_or_else(|| RepoError::Usage("commit something first".into()))?;
        self.check_not_followed(&self.current_branch()?)?;
        if branch == SEALED {
            self.check_not_followed(branch)?;
        }
        if self.read_merge_state().is_some() {
            return Err(RepoError::Usage(
                "a merge is already in progress: commit or `sc merge --abort`".into(),
            ));
        }
        let mut found = self.head_here_visible(v)?;
        let work = if self.is_ancestor(&ours, &theirs)? {
            self.clean_or_going_on(&mut found, &self.snapshot_visible(&theirs, v)?)?
        } else {
            self.refuse_dirty()?
        };
        if self.ancestors(&ours)?.contains(&theirs) {
            return Ok(MergeResult {
                outcome: "up-to-date",
                commit: Some(ours),
                conflicts: vec![],
                details: vec![],
                auto: vec![],
            });
        }
        let base = self.merge_base(&ours, &theirs)?;
        let here = self.current_branch()?;
        let (_, t) = self.side_by_side(Some(&ours), &theirs, v)?;
        let gov = self.branch_rules(&here, Some(&ours), v)?;
        let protected_branch = gov.is_protected_branch(&here);
        let goes_on = base.as_deref() == Some(ours.as_str());
        let had = self.private_here(&ours, v)?;
        let keeps =
            |may_move| self.merge_keeps((&ours, &theirs, branch), &had, (goes_on, may_move), v);
        keeps(!protected_branch)?;
        // Agent rules and freezes apply to every branch; approvals of
        // protected paths only on protected ones (RT-H6, RT-H8).
        let (approved_paths, freeze_override) = self.check_merge(
            &gov,
            &here,
            &ours,
            &theirs,
            base.as_deref(),
            protected_branch,
            v,
        )?;
        // In the repository that holds the locks, what a merge brings in is
        // checked like a push: no push will check it later (a commit made
        // before the lock would otherwise land through a merge here).
        if self.remote().is_none() {
            self.check_received_locks(&self.read_refs()?, Some(&ours), &theirs)?;
        }
        let approved: BTreeMap<String, Option<String>> = approved_paths
            .into_iter()
            .map(|p| {
                let k = t.get(&p).map(|e| e.key.clone());
                (p, k)
            })
            .collect();
        // A protected branch always gets a merge commit, so its first-parent
        // history shows every change that landed and the approvals for it.
        // ...and so does a frozen one, so a remote can bind what lands to
        // the approved commit.
        let frozen_here = gov.frozen(&here, (now() / 86_400) as i64).is_some();
        // One whose policy opens private files is made as a commit too: a
        // commit asks a person before it publishes them (T173).
        if base.as_deref() == Some(ours.as_str())
            && !protected_branch
            && !frozen_here
            && !self.opens_private(&t, v)?
        {
            self.check_rules_parse(&here, &theirs, v)?;
            let public = |s: &Snapshot| -> Vec<(String, String)> {
                let public = s.iter().filter(|(_, e)| e.class == Class::Public);
                public.map(|(p, e)| (p.clone(), e.key.clone())).collect()
            };
            let had = self.public_snapshot(&ours, &self.read_commit(&ours)?)?;
            self.check_files_brought(&here, &had, public(&t).iter().map(|(p, b)| (p, b)))?;
            let _lock = self.lock()?;
            let mut refs = self.read_refs()?;
            self.still_at(&refs, &ours)?;
            let to = self.may_move(&refs, &refs.head, Some(&theirs), Way::FastForward, by, v)?;
            self.checkout(&found, &t, &BTreeMap::new(), &work, v)?;
            self.note_next(&theirs, &t)?;
            self.move_branch(&mut refs, to, by)?;
            self.landed(&t)?;
            return Ok(MergeResult {
                outcome: "fast-forward",
                commit: Some(theirs),
                conflicts: vec![],
                details: vec![],
                auto: vec![],
            });
        }
        keeps(false)?;
        let plan = self.plan_merge(&ours, &theirs, base.as_deref(), branch, v)?;
        let lines: Vec<String> = plan.conflicts.iter().map(conflict_line).collect();
        let _lock = self.lock()?;
        self.still_at(&self.read_refs()?, &ours)?;
        let o = self.snapshot_visible(&ours, v)?;
        let mut wrote = Snapshot::new();
        for (p, e) in &plan.result {
            if o.contains_key(p) {
                continue;
            }
            let entry = match plan.contents.get(p) {
                Some(text) => Entry {
                    class: Class::Private,
                    key: content_hash(text),
                },
                None => e.clone(),
            };
            if t.get(p) != Some(&entry) {
                wrote.insert(p.clone(), entry);
            }
        }
        if let Some((a, z)) = same_but_case(&plan.result) {
            let side = |p| if o.contains_key(p) { "here" } else { "there" };
            return Err(RepoError::Usage(format!(
                "{a:?} ({}) and {z:?} ({}) are two files whose names differ only in case; they would be one file on Windows and macOS. Rename one of them, then merge again. Nothing was changed",
                side(a),
                side(z)
            )));
        }
        let mut unseen = (
            self.lacks_private()? || self.private_seen(&ours, v)?.is_none(),
            self.private_seen(&theirs, v)?.is_none(),
        );
        let alike = self.alike_and_away(&ours, &theirs, base.as_deref(), v)?;
        if alike {
            // As if nobody had looked.
            unseen = (true, true);
        }
        // Write the merged tree.
        self.checkout(&found, &plan.result, &plan.contents, &work, v)?;
        let state = LocalMerge {
            theirs: theirs.clone(),
            branch: branch.to_string(),
            approved,
            freeze_override,
            conflicts: plan.conflicts.clone(),
            from_private: plan.from_private.clone(),
            wrote,
            unseen,
            in_mixed: Folders::new(plan.result.keys().map(String::as_str))
                .map(|f| f.files().map(String::from).collect())
                .unwrap_or_default(),
            // Both sides brought changes: text that merges cleanly can
            // still break the build, so the result itself is checked.
            needs_checks: protected_branch
                && gov.needs_record()
                && base.as_deref() != Some(ours.as_str()),
        };
        self.save_merge_state(&state)?;
        // (Those of this branch that could be read came with it.)
        if !alike && self.private_seen(&ours, v)?.is_some() {
            self.they_came(&ours, v)?;
        }
        self.landed(&plan.result)?;
        drop(_lock);
        if !plan.conflicts.is_empty() {
            return Ok(MergeResult {
                outcome: "conflicts",
                commit: None,
                conflicts: lines,
                details: plan.conflicts,
                auto: plan.auto,
            });
        }
        let c = self.commit_as(
            &CommitOpts {
                message: message.to_string(),
                by: by.clone(),
                allow_exposure: false,
                skip_private: false,
            },
            v,
            false,
            false,
        );
        let c = c.map_err(|e| match e {
            RepoError::NeedVault(_)
            | RepoError::OnlyInVault
            | RepoError::NotShared(..)
            | RepoError::CommitLocked(..) => RepoError::MergeNeedsVault,
            RepoError::WouldLose(c) => RepoError::MergeDrops(c),
            e => e,
        })?;
        Ok(MergeResult {
            outcome: "merged",
            commit: Some(c.id),
            conflicts: vec![],
            details: vec![],
            auto: plan.auto,
        })
    }

    /// Works out a merge in memory. Beyond a line merge it follows files
    /// one side moved, and settles edits to different words of one line.
    fn plan_merge(
        &self,
        ours: &str,
        theirs: &str,
        base: Option<&str>,
        branch: &str,
        v: Option<&Vault>,
    ) -> Result<MergePlan> {
        let mut o = self.snapshot_visible(ours, v)?;
        let mut t = self.snapshot_visible(theirs, v)?;
        let mut b = match base {
            Some(b) => self.snapshot_visible(b, v)?,
            None => Snapshot::new(),
        };
        // As much as is known of each, or it would count as deleted.
        let ids: Vec<&str> = [ours, theirs].into_iter().chain(base).collect();
        let known = self.lists(&ids, v)?;
        for (s, files) in [&mut o, &mut t, &mut b].into_iter().zip(&known) {
            let private = |(p, key): (&String, &String)| {
                let (class, key) = (Class::Private, key.clone());
                (p.clone(), Entry { class, key })
            };
            s.extend(files.iter().flatten().map(private));
        }
        if self.alike_and_away(ours, theirs, base, v)? {
            for s in [&mut o, &mut t, &mut b] {
                s.retain(|_, e| e.class != Class::Private);
            }
        }
        let unsure = match (&known[..], base) {
            ([Some(o), Some(t), None], Some(base)) => {
                self.not_told(base, [(ours, o), (theirs, t)], v)?
            }
            _ => BTreeSet::new(),
        };
        let mixed = |s: &Snapshot| -> BTreeMap<String, [String; 2]> {
            let folders = Folders::new(s.keys().map(String::as_str));
            let mixed = folders.map(|f| f.mixed).unwrap_or_default();
            let own = |(k, two): (String, [&str; 2])| (k, two.map(String::from));
            mixed.into_iter().map(own).collect()
        };
        let had = [mixed(&o), mixed(&t)];
        let mut auto = Vec::new();
        let mut conflicts: Vec<Conflict> = Vec::new();
        // Moves: if one side moved a file and the other still has it at the
        // old path, read the other side (and the base) as if it had moved
        // too, so its edits land in the moved file instead of reviving the
        // old path.
        // Empty and tiny files are identical all over a tree, so equal
        // contents say nothing about them (RT2-M01).
        let weighty = |e: &Entry| match e.class {
            Class::Public => {
                fs::metadata(self.object_path(&e.key)).is_ok_and(|m| m.len() >= 8 + 24)
            }
            _ => e.key != content_hash(b""),
        };
        let moved_o = moves(&b, &o, &weighty);
        let moved_t = moves(&b, &t, &weighty);
        // One side moved a file the other deleted: a person decides (RT2-M02).
        for (from, to, who) in moved_o
            .iter()
            .filter(|(from, _)| !t.contains_key(*from) && !moved_t.contains_key(*from))
            .map(|(f, t)| (f, t, "we"))
            .chain(
                moved_t
                    .iter()
                    .filter(|(from, _)| !o.contains_key(*from) && !moved_o.contains_key(*from))
                    .map(|(f, t)| (f, t, "they")),
            )
        {
            conflicts.push(Conflict {
                path: to.clone(),
                kind: "delete-vs-change".into(),
                pieces: vec![],
                ours_by: vec![],
                theirs_by: vec![],
                hint: format!(
                    "{who} moved {from} here and the other side deleted {from}: the moved file is kept; delete it if it should go"
                ),
            });
        }
        for (from, to) in &moved_o {
            match moved_t.get(from) {
                // One name, maybe spelled in two new ways: ours. Both sides'
                // edits are to the file as it was.
                Some(their_to) if fold_name(their_to) == fold_name(to) => {
                    if let Some(e) = t.remove(their_to) {
                        t.insert(to.clone(), e);
                    }
                    if let Some(e) = b.remove(from) {
                        b.insert(to.clone(), e);
                    }
                }
                Some(their_to) if their_to != to => conflicts.push(Conflict {
                    path: from.clone(),
                    kind: "both-moved".into(),
                    pieces: vec![],
                    ours_by: vec![],
                    theirs_by: vec![],
                    hint: format!(
                        "moved to {to} on our side and to {their_to} on theirs: both copies are kept; delete one"
                    ),
                }),
                Some(_) => {}
                None if t.contains_key(from) && !t.contains_key(to) && !b.contains_key(to) => {
                    let e = t.remove(from).expect("checked");
                    let changed = Some(&e) != b.get(from);
                    t.insert(to.clone(), e);
                    let be = b.remove(from).expect("a moved file was in the base");
                    b.insert(to.clone(), be);
                    if changed {
                        auto.push(AutoNote {
                            path: to.clone(),
                            how: "moved".into(),
                            detail: format!("we moved {from} here; their edit to {from} was applied to it"),
                        });
                    }
                }
                None => {}
            }
        }
        for (from, to) in &moved_t {
            if !moved_o.contains_key(from)
                && o.contains_key(from)
                && !o.contains_key(to)
                && !b.contains_key(to)
            {
                let e = o.remove(from).expect("checked");
                let changed = Some(&e) != b.get(from);
                o.insert(to.clone(), e);
                let be = b.remove(from).expect("a moved file was in the base");
                b.insert(to.clone(), be);
                if changed {
                    auto.push(AutoNote {
                        path: to.clone(),
                        how: "moved".into(),
                        detail: format!(
                            "they moved {from} here; our edit to {from} was applied to it"
                        ),
                    });
                }
            }
        }
        let mut result = o.clone();
        let mut contents: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut shared = Vec::new();
        let mut from_private = Vec::new();
        let paths: BTreeSet<&String> = o.keys().chain(t.keys()).chain(b.keys()).collect();
        for p in paths {
            let (eb, eo, et) = (b.get(p), o.get(p), t.get(p));
            if eb != eo && eb != et {
                shared.push(p.clone());
            }
            // Whose copy ends up here: private there, private here, whatever
            // the rules that win say (RV96-17). `sc resolve` can still take
            // either of two that both changed.
            let from: &[Option<&Entry>] = if eo == et || eb == et {
                &[eo]
            } else if eb == eo {
                &[et]
            } else {
                &[eo, et]
            };
            if from.iter().flatten().any(|e| e.class == Class::Private) {
                from_private.push(p.clone());
            }
            // On one side only, and nothing tells whether the base had it.
            let unsure = unsure.contains(p) && eo.is_none() != et.is_none();
            if (eo == et || eb == et) && !unsure {
                continue; // same on both sides, or only ours changed
            }
            if eb == eo && !unsure {
                // Only theirs changed: take theirs.
                match et {
                    Some(e) => {
                        result.insert(p.clone(), e.clone());
                    }
                    None => {
                        result.remove(p);
                    }
                }
                continue;
            }
            // Both changed differently.
            let conflict = |kind: &str, pieces, hint: String| Conflict {
                path: p.clone(),
                kind: kind.into(),
                pieces,
                ours_by: vec![],
                theirs_by: vec![],
                hint,
            };
            match (eo, et) {
                // Large and binary on some side: known without holding any
                // of them.
                (Some(x), Some(y))
                    if [Some(x), Some(y), eb]
                        .into_iter()
                        .flatten()
                        .map(|e| self.large_binary(e, v))
                        .collect::<Result<Vec<_>>>()?
                        .contains(&true) =>
                {
                    conflicts.push(conflict("binary", vec![], BINARY_CONFLICT.into()));
                }
                (Some(x), Some(y)) => {
                    let bo = match eb {
                        Some(e) => self.read_entry(e, v)?,
                        None => vec![],
                    };
                    let xo = self.read_entry(x, v)?;
                    let yo = self.read_entry(y, v)?;
                    let text = |d: &[u8]| {
                        std::str::from_utf8(d)
                            .ok()
                            .filter(|_| !d.contains(&0))
                            .map(str::to_string)
                    };
                    match (text(&bo), text(&xo), text(&yo)) {
                        (Some(bs), Some(xs), Some(ys)) => {
                            let m = crate::merge::merge_pieces(&bs, &xs, &ys);
                            if m.word_merges > 0 {
                                auto.push(AutoNote {
                                    path: p.clone(),
                                    how: "words".into(),
                                    detail: format!(
                                        "{} place(s) where both sides edited the same lines but different words",
                                        m.word_merges
                                    ),
                                });
                            }
                            let text = crate::merge::render(
                                &m.pieces,
                                branch,
                                crate::merge::Take::Markers,
                            );
                            if m.conflicts() > 0 {
                                conflicts.push(conflict(
                                    "text",
                                    m.pieces,
                                    "conflict markers are in the file; edit it, or `sc resolve <path> --take ours|theirs|both`".into(),
                                ));
                            }
                            contents.insert(p.clone(), text.into_bytes());
                        }
                        _ => conflicts.push(conflict("binary", vec![], BINARY_CONFLICT.into())),
                    }
                }
                _ if unsure => conflicts.push(conflict(
                    "delete-vs-change",
                    vec![],
                    "new on one side, or deleted on the other: the private files of the commit that both go on from cannot be opened here, so nothing tells which. It is kept; delete the file if it should go".into(),
                )),
                _ => conflicts.push(conflict(
                    "delete-vs-change",
                    vec![],
                    "deleted on one side, changed on the other: the changed copy is kept; delete the file if it should go".into(),
                )),
            }
            if eo.is_none()
                && let Some(e) = et
            {
                result.insert(p.clone(), e.clone());
            }
        }
        // The files keep the names that the rules of each side were checked
        // for (T238), so this only says so.
        for (dir, [a, b]) in mixed(&result) {
            if !had.iter().any(|h| h.contains_key(&dir)) {
                auto.push(AutoNote {
                    detail: format!(
                        "{a}/ and {b}/ are both in the result, and one folder on Windows and macOS: all files are kept; give it one name when you can, on Linux"
                    ),
                    path: a,
                    how: "folder-case".into(),
                });
            }
        }
        // Say who touched each conflicting file on each side, and why.
        if !conflicts.is_empty() {
            let blind = if self.told_in_public(ours, theirs, base, &conflicts, [&o, &t])? {
                Blind::Public
            } else if !unsure.is_empty() {
                Blind::Unshared
            } else {
                Blind::No
            };
            let ours_by = self.touched(theirs, ours, blind, v)?;
            let theirs_by = self.touched(ours, theirs, blind, v)?;
            for c in &mut conflicts {
                c.ours_by = ours_by.get(&c.path).cloned().unwrap_or_default();
                c.theirs_by = theirs_by.get(&c.path).cloned().unwrap_or_default();
            }
        }
        Ok(MergePlan {
            result,
            contents,
            conflicts,
            auto,
            shared,
            from_private,
        })
    }

    /// For each path, the commits `tip` has that `other` lacks which
    /// changed it, newest first (at most five per path). `blind`: what may
    /// stay unsaid of private files.
    fn touched(
        &self,
        other: &str,
        tip: &str,
        blind: Blind,
        v: Option<&Vault>,
    ) -> Result<BTreeMap<String, Vec<Intent>>> {
        let mut commits: Vec<(String, Commit)> = Vec::new();
        for id in self.range(other, tip)? {
            let c = self.read_commit(&id)?;
            commits.push((id, c));
        }
        commits.sort_by(|a, b| (b.1.time, &b.0).cmp(&(a.1.time, &a.0)));
        let mut out: BTreeMap<String, Vec<Intent>> = BTreeMap::new();
        for (id, c) in commits {
            let before = match c.parents.first() {
                Some(p) => self.snapshot(p, v),
                None => Ok(Snapshot::new()),
            };
            let changes = match before.and_then(|b| Ok(diff_snapshots(&b, &self.snapshot(&id, v)?)))
            {
                // Not for this person to know what it did to private files.
                Err(e) if blind.may(&e) => match c.parents.first() {
                    Some(p) => self.diff_public(p, &id)?,
                    None => vec![],
                },
                r => r?,
            };
            for ch in changes {
                let list = out.entry(ch.path).or_default();
                if list.len() < 5 {
                    list.push(Intent {
                        commit: id.clone(),
                        by: c.by.display(),
                        message: c.message.clone(),
                    });
                }
            }
        }
        Ok(out)
    }

    /// What merging `branch` would do, without touching anything.
    pub fn merge_preview(&self, branch: &str, v: Option<&Vault>) -> Result<MergeResult> {
        let theirs = self.resolve(branch)?;
        let ours = self
            .head()?
            .ok_or_else(|| RepoError::Usage("commit something first".into()))?;
        if branch == SEALED {
            self.check_not_followed(branch)?;
        }
        let simple = |outcome| MergeResult {
            outcome,
            commit: None,
            conflicts: vec![],
            details: vec![],
            auto: vec![],
        };
        if self.ancestors(&ours)?.contains(&theirs) {
            return Ok(simple("up-to-date"));
        }
        let base = self.merge_base(&ours, &theirs)?;
        let (outcome, plan) = self.foresee(
            &ours,
            &theirs,
            base.as_deref(),
            branch,
            self.judged_here(&ours)?,
            v,
        )?;
        let Some(plan) = plan else {
            return Ok(simple(outcome));
        };
        Ok(MergeResult {
            outcome,
            commit: None,
            conflicts: plan.conflicts.iter().map(conflict_line).collect(),
            details: plan.conflicts,
            auto: plan.auto,
        })
    }

    /// What merging `theirs`, which `ours` lacks, would come to, and the plan
    /// where there is one. `judged`: [`Repo::judged_here`].
    fn foresee(
        &self,
        ours: &str,
        theirs: &str,
        base: Option<&str>,
        branch: &str,
        judged: bool,
        v: Option<&Vault>,
    ) -> Result<(&'static str, Option<MergePlan>)> {
        const NEEDS: &str = "needs-vault";
        // Where the merge would stop for want of the vault, before anything
        // here changes: what is private there cannot be told from what is
        // here, or cannot be read. A vault opens all there is, except where
        // private files are shared by key: there it may not be let in yet.
        let goes_on = base == Some(ours);
        let private = if v.is_some() && !self.maybe_not_let_in()? {
            None
        } else if judged && self.hidden_from_rules(ours, theirs, base, v)? {
            return Ok((NEEDS, None));
        } else {
            let had = self.private_here(ours, v)?;
            let sides = (ours, theirs, branch);
            let keeps = self
                .folder_keeps(&had, theirs, v)
                .and_then(|()| self.merge_keeps(sides, &had, (goes_on, !judged), v));
            match keeps {
                Err(RepoError::PrivateDiffer(..) | RepoError::MergesLocked(..)) => {
                    return Ok((NEEDS, None));
                }
                r => r?,
            }
            Some((had, self.private_seen(theirs, v)?.unwrap_or_default()))
        };
        if goes_on {
            let stuck = match &private {
                Some((had, t)) => {
                    // Private rules are read, to see whether they open anything.
                    let rules = t.get(policy::POLICY_FILE).filter(|_| !judged);
                    !self.beyond(rules.into_iter(), v)?.is_empty()
                        || self.writes_unread(ours, had, t.iter(), v)?
                }
                None => false,
            };
            return Ok((if stuck { NEEDS } else { "would-fast-forward" }, None));
        }
        let mut plan = match self.plan_merge(ours, theirs, base, branch, v) {
            Err(RepoError::OnlyInVault | RepoError::NotShared(..)) => return Ok((NEEDS, None)),
            r => r?,
        };
        // The merge refuses that too, and names both.
        if let Some((a, z)) = same_but_case(&plan.result) {
            plan.conflicts = [a, z].map(|p| same_name(p)).into();
            return Ok(("same-name", Some(plan)));
        }
        let stored = plan
            .result
            .iter()
            .filter(|(p, e)| e.class == Class::Private && !plan.contents.contains_key(*p));
        let outcome = if !plan.conflicts.is_empty() {
            "would-conflict"
        } else if let Some((o, _)) = &private
            && self.writes_unread(ours, o, stored.map(|(p, e)| (p, &e.key)), v)?
        {
            NEEDS
        } else {
            "would-merge"
        };
        Ok((outcome, Some(plan)))
    }

    /// The rules of the current branch, at `ours`, protect it, so they judge
    /// every file a merge brings. Rules that cannot be read are the merge's
    /// to tell.
    fn judged_here(&self, ours: &str) -> Result<bool> {
        let here = self.current_branch()?;
        let rules = self.branch_rules(&here, Some(ours), None);
        Ok(rules.is_ok_and(|g| g.is_protected_branch(&here)))
    }

    /// Whether some private files that [`Repo::check_merge`] judges are out of
    /// sight.
    fn hidden_from_rules(
        &self,
        ours: &str,
        theirs: &str,
        base: Option<&str>,
        v: Option<&Vault>,
    ) -> Result<bool> {
        // (Those of the base count as new where this vault was not let in.)
        let base = base.filter(|_| v.is_none());
        let mut looks: Vec<String> = base.into_iter().chain([theirs]).map(Into::into).collect();
        for id in self.range(ours, theirs)? {
            let c = self.read_commit(&id)?;
            if c.by.agent.is_some() {
                looks.extend(c.parents.into_iter().take(1));
                looks.push(id);
            }
        }
        for c in looks {
            if self.private_seen(&c, v)?.is_none() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether [`Repo::checkout`] of these private files, where `ours` with
    /// its private files `had` is checked out, needs contents that `v` cannot
    /// give.
    fn writes_unread<'a>(
        &self,
        ours: &str,
        had: &Private,
        files: impl Iterator<Item = (&'a String, &'a String)>,
        v: Option<&Vault>,
    ) -> Result<bool> {
        let public = self.public_snapshot(ours, &self.read_commit(ours)?)?;
        // One that lies here untracked, the same, is left as it is.
        let there = |p: &String, k: &String| {
            !had.contains_key(p)
                && !public.contains_key(p)
                && hash_file(&self.root.join(p), false).is_ok_and(|h| h == *k)
        };
        let writes = files.filter(|(p, k)| had.get(*p) != Some(*k) && !there(p, k));
        Ok(!self.beyond(writes.map(|f| f.1), v)?.is_empty())
    }

    /// Forecast: how every other branch would merge into the current one
    /// right now. With many agents at work, this shows collisions while
    /// they are still cheap to avoid.
    pub fn overlap(&self, v: Option<&Vault>) -> Result<Vec<Forecast>> {
        self.overlap_of(None, v)
    }

    /// The same for the branch named `only`, without working out the others.
    pub fn overlap_of(&self, only: Option<&str>, v: Option<&Vault>) -> Result<Vec<Forecast>> {
        let refs = self.read_refs()?;
        if let Some(name) = only
            && (name == refs.head || name == SEALED || !refs.branches.contains_key(name))
        {
            return Err(RepoError::Usage(format!("no other branch named {name:?}")));
        }
        let Some(ours) = refs.branches.get(&refs.head).cloned() else {
            return Ok(vec![]);
        };
        let mine = self.ancestors(&ours)?;
        let judged = self.judged_here(&ours)?;
        let mut out = Vec::new();
        for (name, tip) in &refs.branches {
            if *name == refs.head || name == SEALED || only.is_some_and(|o| o != name) {
                continue;
            }
            let by = self.read_commit(tip)?.by.display();
            let mut f = Forecast {
                branch: name.clone(),
                tip: tip.clone(),
                by,
                base: Some(tip.clone()),
                outcome: "up-to-date",
                shared_files: vec![],
                conflicts: vec![],
            };
            if !mine.contains(tip) {
                let base = self.merge_base(&ours, tip)?;
                f.base.clone_from(&base);
                let (outcome, plan) = self.foresee(&ours, tip, base.as_deref(), name, judged, v)?;
                f.outcome = outcome;
                if let Some(plan) = plan {
                    f.conflicts = plan.conflicts.iter().map(|c| c.path.clone()).collect();
                    f.shared_files = plan.shared;
                }
            }
            out.push(f);
        }
        Ok(out)
    }

    /// Conflicts of the merge in progress, as data.
    pub fn conflicts(&self) -> Vec<Conflict> {
        self.read_merge_state().map_or(vec![], |m| m.conflicts)
    }

    /// The same, with how each file stands in the working tree now. Needs no
    /// vault: a file that cannot be compared without it counts as not edited.
    pub fn conflicts_now(&self) -> Result<Vec<ConflictNow>> {
        let Some(state) = self.read_merge_state() else {
            return Ok(vec![]);
        };
        let ours = self.head()?;
        let mut sides = Vec::new();
        if state.conflicts.iter().any(|c| c.kind != "text") {
            for (name, id) in [("ours", ours.as_ref()), ("theirs", Some(&state.theirs))] {
                let Some(id) = id else { continue };
                sides.push((name, self.snapshot_visible(id, None)?));
            }
        }
        let sides: Vec<(&str, AnyCase)> =
            sides.iter().map(|(n, s)| (*n, AnyCase::new(s))).collect();
        let mut out = Vec::new();
        for c in state.conflicts {
            check_stored_path(&c.path)?;
            let abs = self.root.join(&c.path);
            let (marks, edited) = match c.kind.as_str() {
                "text" => {
                    let left =
                        crate::merge::render(&c.pieces, &state.branch, crate::merge::Take::Markers);
                    // Not there, or no plain file: not what the merge left.
                    let edited =
                        hash_file(&abs, false).map_or(true, |h| h != content_hash(left.as_bytes()));
                    let marks = !edited || stream::has_markers(&abs, &state.branch)?;
                    (marks, edited)
                }
                // Nothing is at the old path, whatever was decided.
                "both-moved" => (false, false),
                _ => {
                    let known = sides.iter().filter_map(|s| s.1.get(&c.path));
                    let mut known = known.peekable();
                    let edited = known.peek().is_some()
                        && !known.any(|e| {
                            hash_file(&abs, e.class == Class::Public).is_ok_and(|h| h == e.key)
                        });
                    (false, edited)
                }
            };
            // (Private on both sides, and no vault: that cannot be told.)
            let mut without = sides.iter().filter(|s| s.1.get(&c.path).is_none());
            let deleted_by = match (without.next(), without.next()) {
                (Some(s), None) if c.kind == "delete-vs-change" => Some(s.0),
                _ => None,
            };
            out.push(ConflictNow {
                conflict: c,
                marks,
                edited,
                deleted_by,
            });
        }
        Ok(out)
    }

    /// Settles one conflicting file of the merge in progress by taking
    /// ours, theirs or both for every conflict in it. Returns how many
    /// files still have conflicts.
    pub fn resolve_conflict(
        &self,
        path: &str,
        take: crate::merge::Take,
        v: Option<&Vault>,
    ) -> Result<usize> {
        let _lock = self.lock()?;
        let mut state = self
            .sealed_merge_state()?
            .ok_or_else(|| RepoError::Usage("no merge in progress".into()))?;
        let i = state
            .conflicts
            .iter()
            .position(|c| c.path == path)
            .ok_or_else(|| {
                RepoError::Usage(format!(
                    "{path:?} has no recorded conflict. List them with `sc conflicts`"
                ))
            })?;
        let c = state.conflicts.remove(i);
        check_stored_path(&c.path)?;
        let abs = self.root.join(&c.path);
        match c.kind.as_str() {
            "text" => {
                if take == crate::merge::Take::Markers {
                    return Err(RepoError::Usage("take ours, theirs or both".into()));
                }
                let text = crate::merge::render(&c.pieces, &state.branch, take);
                self.top()?.put(&c.path, text.as_bytes())?;
            }
            "both-moved" => {}
            _ => {
                let side = match take {
                    crate::merge::Take::Ours => self.head_snapshot(v)?,
                    crate::merge::Take::Theirs => self.snapshot(&state.theirs, v)?,
                    _ => {
                        return Err(RepoError::Usage(
                            "this file is not text: take ours or theirs".into(),
                        ));
                    }
                };
                match under_any_case(&side, &c.path) {
                    Some(e) => {
                        let was = Was::now(&abs)?;
                        let t = Target::new(&self.root, &c.path, To::Stored(e), was);
                        self.place(&[t], v)?;
                    }
                    None => match self.top()?.of(&c.path).and_then(|(d, n)| d.remove_file(n)) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.into()),
                    },
                }
            }
        }
        let left = state.conflicts.len();
        self.save_merge_state(&state)?;
        Ok(left)
    }

    /// Abandons a merge in progress: tracked files go back to the current
    /// commit, and files the merge brought in are removed (only if they are
    /// still exactly as the merge wrote them, so nothing you typed is lost).
    pub fn merge_abort(&self, v: Option<&Vault>) -> Result<()> {
        let _lock = self.lock()?;
        let state = self
            .read_merge_state()
            .ok_or_else(|| RepoError::Usage("no merge in progress".into()))?;
        // (Private files that were not in this folder before the merge are not
        // to be put back, and those that nobody here could read did not come.)
        let head = match state.unseen.0 {
            true => self.head_public_only()?,
            false => self.head_snapshot(v)?,
        };
        let theirs = match self.snapshot(&state.theirs, v) {
            Err(RepoError::OnlyInVault | RepoError::NotShared(..)) if state.unseen.1 => {
                self.snapshot_visible(&state.theirs, v)?
            }
            t => t?,
        };
        // Conflict marks in the rules themselves: those of the commit that
        // this goes back to do.
        let pol = match Policy::load(&self.root) {
            Ok(p) => p,
            Err(_) => self.rules_or_private(&head, v)?,
        };
        let listed = self.working_entries(&pol)?;
        let work = as_snapshot(listed.iter().cloned());
        let was = |p: &str, e| Was::Holds(e, seen_in(&listed, p));
        let mut targets = Vec::new();
        // The one file that Windows and macOS have for a name of ours and the
        // one it came back under: ours is written over it, so it stays.
        let mut names = Names::new(&self.root);
        let ours: HashMap<String, &String> = head.keys().map(|p| (fold_name(p), p)).collect();
        let mut one = |p: &str| {
            let ours = ours.get(&fold_name(p));
            ours.is_some_and(|o| *o != p && names.are_one_file(o, p))
        };
        // What came from the other side goes. Compared by contents: the same
        // file is private there and can be public by the rules here, and one
        // left behind would be in the next commit for anyone to read.
        let mut edited = Vec::new();
        for (p, t) in &theirs {
            let Some(now) = work.get(p).filter(|_| !head.contains_key(p)) else {
                continue;
            };
            let key = if now.class == t.class {
                now.key.clone()
            } else {
                hash_file(&self.root.join(p), t.class == Class::Public)?
            };
            let as_merged = || -> Result<bool> {
                Ok(match state.wrote.get(p) {
                    Some(w) => w.key == hash_file(&self.root.join(p), w.class == Class::Public)?,
                    None => false,
                })
            };
            if key == t.key || as_merged()? {
                if !one(p) {
                    targets.push(Target::new(&self.root, p, To::Gone, was(p, now)));
                }
            } else if t.class == Class::Private {
                edited.push(p.as_str());
            }
        }
        if !edited.is_empty() {
            self.hold_private(&edited)?;
            return Err(RepoError::Usage(format!(
                "{} came with the merge from private files and you edited {} since. Move or delete {} first, so that aborting does not leave {} where the next commit takes {}",
                edited.join(", "),
                if edited.len() == 1 { "it" } else { "them" },
                if edited.len() == 1 { "it" } else { "them" },
                if edited.len() == 1 { "it" } else { "them" },
                if edited.len() == 1 { "it" } else { "them" },
            )));
        }
        for (p, e) in &head {
            let now = work.get(p);
            if now != Some(e) {
                check_stored_path(p)?;
                let was = match now {
                    Some(now) => was(p, now),
                    None => Was::now(&self.root.join(p))?,
                };
                targets.push(Target::new(&self.root, p, To::Stored(e), was));
            }
        }
        let moved: HashSet<&Path> = targets.iter().map(|t| t.abs.as_path()).collect();
        let leaves = |p: &str| moved.contains(self.root.join(p).as_path());
        self.hold(Some(&head), Some(&theirs), &leaves, false, v)?;
        // Private files of ours that the merge brought go again. Noted first: a
        // stop in between must not make them look deleted.
        if state.unseen.0
            && let Some(token) = self.head()?.map(|h| self.read_commit(&h)).transpose()?
            && let Some(token) = token.private
        {
            self.note_came(&token, false)?;
        }
        self.place(&targets, v)?;
        if Names::new(&self.root).are_one_here() {
            // Theirs may have given a folder another spelling around files that
            // stay.
            respell(&self.root, &self.top()?, head.keys().map(String::as_str));
        }
        self.drop_merge_state()
    }

    // ---- undo ----

    /// Undoes the last move of the current branch (a commit, merge or undo).
    /// The working tree is not touched, so nothing typed is lost; the undone
    /// commit stays in the journal and can be brought back with another undo.
    pub fn undo(&self, by: &By, v: Option<&Vault>) -> Result<JournalEntry> {
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        // The rules and files of a merge half done would stay, and be taken
        // for one's own.
        if self.read_merge_state().is_some() {
            return Err(RepoError::Usage(
                "a merge is in progress: `sc merge --abort` undoes it".into(),
            ));
        }
        let branch = refs.head.clone();
        let current = refs.branches.get(&branch).cloned();
        // Fail closed: rules that cannot be read (for example a private
        // .sc-governance without the vault) stop the undo (RT-H1).
        let gov = self.branch_rules(&branch, current.as_deref(), v)?;
        if gov.hold {
            return Err(RepoError::Governance(
                "a legal hold is on: history may not be rewound. Commit a fix instead".into(),
            ));
        }
        if gov.is_protected_branch(&branch) {
            return Err(RepoError::Governance(format!(
                "{branch} is protected: its history only moves forward. Commit a fix instead"
            )));
        }
        let last = self
            .journal_entries()?
            .into_iter()
            .rev()
            .find(|e| e.branch == branch && e.new == current)
            .ok_or_else(|| RepoError::Usage(format!("nothing to undo on {branch}")))?;
        let stays = match &last.old {
            Some(old) if !self.bare => self.stays(current.as_deref(), old)?,
            _ => None,
        };
        if let Some(old) = &last.old {
            self.read_commit(old)?;
            self.check_rules_parse(&branch, old, v)?;
            // In the repository that holds the locks, an undo of an undo
            // brings commits back like a push would: check them (RV-6).
            if self.remote().is_none() {
                self.check_received_locks(&refs, current.as_deref(), old)?;
            }
        }
        let cleared = self.may_undo(&refs, &last, by, v)?;
        if !self.bare {
            let to = match &last.old {
                Some(o) => Some(self.snapshot_visible(o, v)?),
                None => None,
            };
            self.unsay(current.as_deref(), last.old.as_deref())?;
            self.hold(to.as_ref(), None, &|_| false, false, v)?;
        }
        // Before the move: the files as they are called now.
        let was = match &current {
            Some(id) if !self.bare => self.snapshot_visible(id, v)?,
            _ => Snapshot::new(),
        };
        if let Some((token, came)) = stays {
            self.note_came(&token, came)?;
            if came && let Some(old) = &last.old {
                self.list_came(old)?;
            }
        }
        self.move_branch(&mut refs, cleared, by)?;
        if let Some(old) = last.old.as_ref().filter(|_| !self.bare) {
            self.call_folders(was.keys(), &self.snapshot_visible(old, v)?);
        }
        Ok(last)
    }
}

impl Repo {
    /// Governance rules as of a commit (from its `.sc-governance`), or the
    /// working tree's file when there is no commit yet. One file, read
    /// plainly: what binds a branch is [`Repo::branch_rules`].
    pub fn governance_at(&self, commit: Option<&str>, v: Option<&Vault>) -> Result<Governance> {
        Ok(self.own_rules(commit, v)?.unwrap_or_else(no_rules))
    }

    /// [`Repo::governance_at`], or `None` when there is no rules file.
    fn own_rules(&self, commit: Option<&str>, v: Option<&Vault>) -> Result<Option<Governance>> {
        let Some(mut g) = self.rules_file(commit, v)? else {
            return Ok(None);
        };
        let Some(c) = commit else {
            return Ok(Some(g));
        };
        let scripts = g.scripts_by_other_names();
        if scripts.is_empty() {
            return Ok(Some(g));
        }
        // Which of them are Python's is in the files. (A private one is not
        // looked at: whoever has no key could not judge by it.)
        if let Some(g) = self.rules.lock().expect("rules cache").get(c) {
            return Ok(Some(g.clone()));
        }
        for (p, blob) in self.files_named(&self.read_commit(c)?.tree, &scripts)? {
            // One that cannot be read may be.
            if (self.get_object("blob", &blob)).map_or(true, |t| gov::first_line_is_python(&t)) {
                g.runs_as_python(&p);
            }
        }
        let mut cache = self.rules.lock().expect("rules cache");
        cache.insert(c.to_string(), g.clone());
        Ok(Some(g))
    }

    /// The files of `tree` that `scripts` name, with their blobs. Folders that
    /// can have none are not read, and what was found in one is remembered:
    /// `sc evidence` asks this of each commit, and most folders are the same.
    /// (A name with a `\` that leads out of its folder again is a file of no
    /// command: it can go unseen.)
    fn files_named(&self, tree: &str, scripts: &[String]) -> Result<Vec<(String, String)>> {
        let mut out = self.named_below(tree, "", 0, scripts)?;
        out.sort();
        Ok(out)
    }

    /// Of those, the ones in the folder `at` ("" or ending in `/`), which is
    /// `tree`, by their names from there.
    fn named_below(
        &self,
        tree: &str,
        at: &str,
        depth: usize,
        scripts: &[String],
    ) -> Result<Vec<(String, String)>> {
        if depth > MAX_DEPTH {
            return Err(RepoError::Corrupt(format!(
                "tree {tree}: nested too deeply"
            )));
        }
        let of = Governance::place_for(scripts, at);
        let key = format!("{tree} {of}\0{}", scripts.join("\0"));
        if let Some(known) = self.named.lock().expect("cache lock").get(&key) {
            return Ok((**known).clone());
        }
        let node = self.read_tree_node(tree)?;
        let mut out = Vec::new();
        for (name, blob) in node.files {
            if Governance::is_one_of(scripts, &format!("{at}{name}")) {
                out.push((name, blob));
            }
        }
        for (name, id) in node.dirs {
            let p = format!("{at}{name}");
            if Governance::may_be_below(scripts, &p) {
                let all = self.named_below(&id, &format!("{p}/"), depth + 1, scripts)?;
                out.extend(all.into_iter().map(|(f, b)| (format!("{name}/{f}"), b)));
            }
        }
        let kept = std::sync::Arc::new(out.clone());
        let mut cache = self.named.lock().expect("cache lock");
        cache.insert(key, kept, out.len());
        Ok(out)
    }

    /// What the rules file says by itself.
    fn rules_file(&self, commit: Option<&str>, v: Option<&Vault>) -> Result<Option<Governance>> {
        let parse = |t: &[u8]| {
            Governance::parse(&String::from_utf8_lossy(t))
                .map_err(|e| RepoError::Usage(e.to_string()))
        };
        let Some(c) = commit else {
            return match crate::within::read_rules(&self.root, gov::GOV_FILE, |t| {
                Governance::parse(t).is_ok()
            }) {
                Ok(b) => parse(&b).map(Some),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            };
        };
        // The rules file is always public (a commit that would make it
        // private is refused), so everyone they bind can read them,
        // with or without the vault. An older commit that did store it
        // privately still fails closed without the vault (RT-H1). Where that
        // cannot be, one file is read and not the list of all.
        let of = self.read_commit(c)?;
        if of.private.is_none() || v.is_none() {
            match self.read_tree_node(&of.tree)?.files.get(gov::GOV_FILE) {
                Some(blob) => return self.parsed_rules(blob).map(Some),
                None if of.private.is_none() => return Ok(None),
                None => {}
            }
        }
        let snap = self.snapshot_visible(c, v)?;
        let Some(e) = snap.get(gov::GOV_FILE) else {
            return Ok(None);
        };
        if e.class != Class::Public && v.is_none() {
            return Err(RepoError::OnlyInVault);
        }
        if let Some(g) = self.rules.lock().expect("rules cache").get(&e.key) {
            return Ok(Some(g.clone()));
        }
        let g = parse(&self.read_entry(e, v)?)?;
        let mut cache = self.rules.lock().expect("rules cache");
        cache.insert(e.key.clone(), g.clone());
        Ok(Some(g))
    }

    /// Refuses a commit whose rules file does not parse. On `main` it would
    /// stop every branch, `main`'s own repair included; on any other it stops
    /// that branch, and new ones in a shared repository, which reads every
    /// branch's freezes. Asked where a branch takes commits from elsewhere
    /// and wherever `main` moves, except filling a new clone, which can only
    /// show what is there.
    fn check_rules_parse(&self, branch: &str, tip: &str, v: Option<&Vault>) -> Result<()> {
        match self.own_rules(Some(tip), v) {
            Ok(_) => Ok(()),
            Err(RepoError::Usage(why)) => Err(RepoError::Usage(format!(
                "{} at {} does not parse, so {branch} cannot take it: nothing could be judged there. {why}. Mend the file on a branch from before it broke",
                gov::GOV_FILE,
                &tip[..12]
            ))),
            Err(e) => Err(e),
        }
    }

    /// The rules that bound `branch` at `commit` when `landed` first came
    /// into this repository, on any branch: `main` as the journal had it just
    /// before that move, not as it is now (reviews of #45). If `main` was
    /// not journaled yet then (a clone fills its branches in name order), or
    /// there is no such move, `main` as it is now: never no rules. For `sc evidence`, which
    /// judges past commits. On a clone the journal records when commits
    /// arrived there, so the answer is approximate.
    ///
    /// Where the branch has a file of its own that differs from `main`'s,
    /// three come back: the two merged, the own file, and `main`'s. A commit
    /// that meets the first, or both of the others, kept the rules. Before
    /// issue #44 was built the own file replaced `main`'s, so a rule only the
    /// two together make (one file protects the branch, the other names the
    /// path) bound nobody then, and nothing in history says which `sc` took
    /// a commit. `main`'s is as it stood by its own commit times where the
    /// journal cannot say (a clone), so rules `main` gained since do not
    /// count against old work.
    fn past_rules(
        &self,
        branch: &str,
        commit: &str,
        landed: &str,
        v: Option<&Vault>,
    ) -> Result<Vec<Governance>> {
        let own_file = self.own_rules(Some(commit), v)?;
        if branch == "main" {
            return Ok(vec![own_file.unwrap_or_else(no_rules)]);
        }
        let journal = self.journal_entries()?;
        let holds = |e: &JournalEntry| -> Result<bool> {
            Ok(match &e.new {
                Some(n) => n == landed || self.is_ancestor(landed, n)?,
                None => false,
            })
        };
        // The move on the judged branch itself that brought the commit
        // (review 3 of #45): a commit put there by editing refs (T55) has
        // none and is judged by `main` as it is now, never by an older and
        // looser one. When that move created the branch, the commit came
        // with it from elsewhere: it is judged from its first arrival on any
        // branch (review 2 of #45).
        // The latest move on the judged branch that put the commit on its
        // first-parent line, and only while it is still there (review 4 of
        // #45): a commit that came in under a second parent, or was moved
        // there and undone, and was then put back by hand, has no such move.
        // Whether `landed` is on a commit's first-parent line, remembered
        // for every commit a walk passes, so the scan below reads each
        // commit once instead of walking to the root per move (review 6 of
        // #45: cubic before, 1,000 commits took 43 s).
        let memo: std::cell::RefCell<std::collections::HashMap<String, bool>> = Default::default();
        let first_parent_reaches = |from: &str, _stop: Option<&str>| -> Result<bool> {
            let mut path = Vec::new();
            let mut cur = Some(from.to_string());
            let found = loop {
                let Some(c) = cur else { break false };
                if let Some(&known) = memo.borrow().get(&c) {
                    break known;
                }
                if c == landed {
                    path.push(c);
                    break true;
                }
                let next = self.parents_of(&c)?.into_iter().next();
                path.push(c);
                cur = next;
            };
            let mut m = memo.borrow_mut();
            for c in path {
                m.insert(c, found);
            }
            Ok(found)
        };
        // Scanning the branch's moves from the newest: a move brought the
        // commit if the commit is on its new tip's first-parent line and not
        // on its old tip's; a move whose new tip lacks it ends the scan, as
        // the commit is not there by the journal's account (an undo, a
        // backward move, a deletion), and anything that put it back since
        // left no journal line (review 5 of #45).
        let mut own = None;
        for (i, e) in journal.iter().enumerate().rev() {
            if e.branch != branch {
                continue;
            }
            let on_new = match &e.new {
                Some(n) => first_parent_reaches(n, None)?,
                None => false,
            };
            if !on_new {
                break;
            }
            let on_old = match &e.old {
                Some(o) => first_parent_reaches(o, None)?,
                None => false,
            };
            if !on_old {
                own = Some(i);
                break;
            }
        }
        let at = match own {
            Some(i) if journal[i].old.is_none() => {
                let mut first = i;
                for (k, e) in journal[..i].iter().enumerate() {
                    if holds(e)? {
                        first = k;
                        break;
                    }
                }
                Some(first)
            }
            other => other,
        };
        let mut main = at.and_then(|i| {
            journal[..i]
                .iter()
                .rev()
                .find(|e| e.branch == "main")
                .and_then(|e| e.new.clone())
        });
        let main_now = || Ok::<_, RepoError>(self.read_refs()?.branches.get("main").cloned());
        let Some(own_file) = own_file else {
            let m = main.map_or_else(main_now, |m| Ok(Some(m)))?;
            return Ok(vec![self.rules_with(branch, None, m.as_deref(), v)?]);
        };
        let copied = |i: usize| journal[i].action == "pull" && self.remote().is_some();
        if own.is_none() {
            main = main_now()?;
        } else if main.is_none() || own.is_some_and(copied) {
            let time = self.read_commit(landed)?.time;
            main = main_now()?;
            while let Some(m) = &main {
                let c = self.read_commit(m)?;
                if c.time <= time {
                    break;
                }
                main = c.parents.into_iter().next();
            }
        }
        let main = match main {
            Some(m) => self.own_rules(Some(&m), v)?,
            None => None,
        };
        Ok(match main {
            Some(m) if !m.says_the_same_as(&own_file) => vec![
                {
                    let day = (self.read_commit(landed)?.time / 86_400) as i64;
                    Governance::merge(m.clone(), own_file.clone(), branch, day)
                },
                own_file,
                m,
            ],
            _ => vec![own_file],
        })
    }

    /// The rules that bind `branch` at `commit`: `main`'s, and the commit's
    /// own rules file added to them (studio lead's decisions on issues #42
    /// and #44; [`Governance::merge`]). A branch that drops its rules file,
    /// never had one or writes a weak one stays under the rules `main` sets
    /// for it. `main` itself, and a repository with no `main`, have only the
    /// commit's own. Every path that judges a change asks this.
    pub fn branch_rules(
        &self,
        branch: &str,
        commit: Option<&str>,
        v: Option<&Vault>,
    ) -> Result<Governance> {
        let main = self.read_refs()?.branches.get("main").cloned();
        let own = self.own_rules(commit, v)?;
        self.rules_with(branch, own, main.as_deref(), v)
    }

    /// [`Repo::branch_rules`] for an own file already read and a given
    /// commit of `main`.
    fn rules_with(
        &self,
        branch: &str,
        own: Option<Governance>,
        main: Option<&str>,
        v: Option<&Vault>,
    ) -> Result<Governance> {
        let main = match main {
            Some(m) if branch != "main" => self.own_rules(Some(m), v)?,
            _ => None,
        };
        Ok(match (main, own) {
            (Some(main), Some(own)) => {
                Governance::merge(main, own, branch, (now() / 86_400) as i64)
            }
            (main, own) => main.or(own).unwrap_or_else(no_rules),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn enforce_commit_rules(
        &self,
        refs: &Refs,
        gov: &Governance,
        parent: Option<&str>,
        changes: &[Change],
        new_snap: &Snapshot,
        blocking: &[Finding],
        by: &By,
        merge: Option<&LocalMerge>,
    ) -> Result<()> {
        let branch = refs.head.as_str();
        if let Some(agent) = &by.agent {
            for c in changes {
                if let Some(line) = gov.agent_denied(agent, &c.path) {
                    return Err(RepoError::Governance(format!(
                        "agent {agent} may not change {} (line {line}); a person must make this change",
                        c.path
                    )));
                }
            }
        }
        if parent.is_none() {
            // The very first commit of a repository sets up its rules. A
            // protected branch that is unborn later (for example after
            // its history was lost) cannot be restarted by a plain commit (RT-H1b).
            let begun = refs.branches.keys().any(|b| b != SEALED);
            if begun && gov.is_protected_branch(branch) {
                return Err(RepoError::Governance(format!(
                    "{branch} is protected and has no commits here; create it from an existing protected branch instead"
                )));
            }
            return Ok(());
        }
        let today = (now() / 86_400) as i64;
        if let Some(f) = gov.frozen(branch, today)
            && !merge.is_some_and(|m| m.freeze_override)
        {
            return Err(RepoError::Governance(format!(
                "{branch} is frozen (line {}). An approver can let one change through with `sc approve --override-freeze`, then merge it",
                f.line
            )));
        }
        if !gov.is_protected_branch(branch) {
            return Ok(());
        }
        if gov.needs_record() && merge.is_none() {
            return Err(RepoError::Checks(format!(
                "{branch} only takes changes whose checks passed, so nothing is committed to it directly. Commit on another branch (`sc switch -c <name>`), run `sc verify <name> --into {branch}`, then `sc merge <name>` here"
            )));
        }
        // A merge approval covers exactly the contents that were approved,
        // not whatever a conflict resolution puts at those paths (RT-H2).
        let approved = |c: &Change| {
            merge.is_some_and(|m| {
                m.approved
                    .get(&c.path)
                    .is_some_and(|want| *want == new_snap.get(&c.path).map(|e| e.key.clone()))
            })
        };
        let needs: Vec<String> = changes
            .iter()
            .filter(|c| {
                (gov.protection(&c.path).is_some() || blocking.iter().any(|f| f.path == c.path))
                    && !approved(c)
            })
            .map(|c| c.path.clone())
            .collect();
        if !needs.is_empty() {
            return Err(RepoError::Governance(format!(
                "{branch} is protected and these paths need a person's approval of exactly this content: {}. Commit on another branch (`sc switch -c <name>`), have a person run `sc approve <branch>`, then `sc merge <branch>` here. If a merge conflict touched them, resolve it on that branch instead and get it approved",
                needs.join(", ")
            )));
        }
        Ok(())
    }

    /// Test-integrity findings for the change from snapshot `a` to `b`.
    /// Files whose contents cannot be read here (private, no vault) are
    /// left out rather than guessed at.
    pub fn integrity_between(
        &self,
        gov: &Governance,
        a: &Snapshot,
        b: &Snapshot,
        v: Option<&Vault>,
    ) -> Vec<Finding> {
        let changes = diff_snapshots(a, b);
        let lazy: Vec<LazyChange> = changes
            .iter()
            .map(|c| LazyChange {
                path: &c.path,
                old: a.get(&c.path).and_then(|e| self.side(e, v)),
                new: b.get(&c.path).and_then(|e| self.side(e, v)),
            })
            .collect();
        test_findings(gov, &lazy)
    }

    /// Test-integrity findings for a commit against its first parent, or
    /// (with `from`) for everything between two commits.
    pub fn integrity_of(
        &self,
        from: Option<&str>,
        to: &str,
        v: Option<&Vault>,
    ) -> Result<Vec<Finding>> {
        let from = match from {
            Some(f) => Some(f.to_string()),
            None => self.read_commit(to)?.parents.first().cloned(),
        };
        let a = match &from {
            Some(f) => self.snapshot(f, v)?,
            None => Snapshot::new(),
        };
        // Not tied to the checked-out branch: the commit's own rules, or
        // `main`'s when it has none (review 2 of #45).
        let gov = self.branch_rules("", from.as_deref(), v)?;
        Ok(self.integrity_between(&gov, &a, &self.snapshot(to, v)?, v))
    }

    /// Test-integrity findings for everything merging `rev` into `into`
    /// would bring, judged by `into`'s own rules: what an approver signs for.
    pub fn integrity_for_merge(
        &self,
        rev: &str,
        into: &str,
        v: Option<&Vault>,
    ) -> Result<Vec<Finding>> {
        let commit = self.resolve(rev)?;
        let Some(tip) = self.branches()?.get(into).cloned() else {
            return Ok(vec![]);
        };
        let gov = self.branch_rules(into, Some(&tip), v)?;
        let base = match self.merge_base(&tip, &commit)? {
            Some(b) => self.snapshot(&b, v)?,
            None => Snapshot::new(),
        };
        Ok(self.integrity_between(&gov, &base, &self.snapshot(&commit, v)?, v))
    }

    /// Test-integrity findings for the uncommitted changes.
    pub fn integrity_working(&self, v: Option<&Vault>) -> Result<Vec<Finding>> {
        let head = self.head()?;
        let gov = self.branch_rules(&self.current_branch()?, head.as_deref(), v)?;
        let a = self.head_snapshot(v)?;
        let pol = Policy::load(&self.root)?;
        let entries = self.working_entries(&pol)?;
        #[cfg(test)]
        stream::tests::judged();
        let failed = std::cell::RefCell::new(None);
        let mut lazy: Vec<LazyChange> = Vec::new();
        let mut seen = HashSet::new();
        for e in &entries {
            seen.insert(e.rel.as_str());
            let old = a.get(&e.rel);
            if old.is_some_and(|o| o.class == e.class && o.key == e.key) {
                continue;
            }
            lazy.push(LazyChange {
                path: &e.rel,
                old: old.and_then(|o| self.side(o, v)),
                new: Some(stream::working_side(e, &failed)),
            });
        }
        for (p, e) in &a {
            if !seen.contains(p.as_str()) {
                lazy.push(LazyChange {
                    path: p,
                    old: self.side(e, v),
                    new: None,
                });
            }
        }
        let found = test_findings(&gov, &lazy);
        drop(lazy);
        match failed.into_inner() {
            Some(e) => Err(e),
            None => Ok(found),
        }
    }

    /// Changes from `a` to `b` that need a person's approval on a protected
    /// branch: protected or owned paths, and any file with a blocking
    /// test-integrity finding.
    fn guarded(
        &self,
        gov: &Governance,
        a: &Snapshot,
        b: &Snapshot,
        v: Option<&Vault>,
    ) -> Vec<Change> {
        let weak: HashSet<String> = if gov.integrity == IntegrityMode::Off {
            HashSet::new()
        } else {
            self.integrity_between(gov, a, b, v)
                .into_iter()
                .filter(|f| f.level == Level::Block)
                .map(|f| f.path)
                .collect()
        };
        diff_snapshots(a, b)
            .into_iter()
            .filter(|c| gov.protection(&c.path).is_some() || weak.contains(&c.path))
            .collect()
    }

    /// Check records stored for a commit, oldest first (not yet verified).
    pub fn check_records(&self, commit: &str) -> Result<Vec<CheckRecord>> {
        if !is_id(commit) {
            return Err(RepoError::Usage("bad commit id".into()));
        }
        Ok(self
            .stored_lines("checks", commit)?
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect())
    }

    /// Whether `commit` has an acceptable check record for going into `branch`.
    /// `start` is where the change starts on `branch` now (its merge base
    /// with the branch, `None` for no common history).
    fn check_status(
        &self,
        gov: &Governance,
        commit: &str,
        branch: &str,
        start: Option<&str>,
    ) -> Result<CheckStatus> {
        self.check_status_until(gov, commit, branch, start, results_count_until())
    }

    /// [`Repo::check_status`] by the results made until then.
    fn check_status_until(
        &self,
        gov: &Governance,
        commit: &str,
        branch: &str,
        start: Option<&str>,
        until: u64,
    ) -> Result<CheckStatus> {
        let r = match self.best_record(gov, commit, branch, start, until)? {
            Ok(r) => r,
            Err(why) => return Ok(CheckStatus::Missing(why)),
        };
        if !r.passed() {
            let bad: Vec<&str> = r
                .checks
                .iter()
                .filter(|c| !c.ok)
                .map(|c| c.name.as_str())
                .collect();
            return Ok(CheckStatus::Failed(format!("failing: {}", bad.join(", "))));
        }
        let audit_blocked = r.blocking_audits(gov);
        Ok(CheckStatus::Passed {
            audits_time: (!audit_blocked.is_empty()).then_some(r.time),
            audit_blocked,
            replay_failed: if r.replay == "failed" {
                r.restored
            } else {
                vec![]
            },
        })
    }

    /// The record that decides `commit`'s result on `branch`, or why there
    /// is none. Where the rules name audits, a record counts only if its
    /// audits started at `start` (where the change starts on the branch
    /// now) or before it: audits see only lines after their base, so one
    /// made while the branch pointed elsewhere misses lines (R81-5).
    fn best_record(
        &self,
        gov: &Governance,
        commit: &str,
        branch: &str,
        start: Option<&str>,
        until: u64,
    ) -> Result<std::result::Result<CheckRecord, String>> {
        let mut why = "no check result is recorded for this commit".to_string();
        // The newest acceptable record by its own (signed) time decides, not
        // its place in the file, which nothing signs (RT VA-2). On a tie
        // the stricter one does: failing, then the most blocking audits.
        let mut best: Option<((u64, bool, usize), CheckRecord)> = None;
        for r in self.check_records(commit)? {
            match r.verify(gov, &self.id, commit, branch) {
                Err(e) => why = format!("a recorded result {e}"),
                Ok(()) if r.time > until => {
                    why = "a recorded result is dated in the future".into();
                }
                Ok(())
                    if !gov.audits.is_empty()
                        && !self.audits_cover(r.base.as_deref(), start)? =>
                {
                    why = format!(
                        "a recorded result's audits started at {}, not where the change starts on {branch} now, so they may have missed lines",
                        r.base
                            .as_deref()
                            .map_or("nothing", |b| &b[..b.len().min(12)])
                    )
                }
                Ok(()) => {
                    let rank = (r.time, !r.passed(), r.blocking_audits(gov).len());
                    if best.as_ref().is_none_or(|(b, _)| rank >= *b) {
                        best = Some((rank, r));
                    }
                }
            }
        }
        Ok(best.map(|(_, r)| r).ok_or(why))
    }

    /// Whether audits that started at `base` saw every line after `start`:
    /// `base` is `start` or one of its ancestors, or nothing at all.
    fn audits_cover(&self, base: Option<&str>, start: Option<&str>) -> Result<bool> {
        Ok(match (base, start) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(b), Some(s)) => self.is_ancestor(b, s)?,
        })
    }

    /// Writes the files of `snap` in `dir`. Two names that are one file on
    /// this disk are an error: the second would take the place of the first.
    fn export(&self, snap: &Snapshot, dir: &Path, v: Option<&Vault>) -> Result<()> {
        for (p, e) in snap {
            check_stored_path(p)?;
            let to = dir.join(p);
            if let Some(d) = to.parent() {
                fs::create_dir_all(d)?;
            }
            self.write_entry(e, v, &mut fs::File::create_new(&to)?)?;
        }
        Ok(())
    }

    /// [`run_checks`], within this process's limits when it has any.
    fn run_checks(&self, copy: &Scratch, checks: &[(String, String)]) -> Result<Vec<CheckRun>> {
        match &self.limits {
            None => Ok(run_checks(&copy.at, checks)),
            Some(l) => run_checks_within(copy, checks, l),
        }
    }

    /// A new folder for a copy to test.
    fn scratch(&self, what: &str) -> Result<Scratch> {
        self.scratch_with(what, &[])
    }

    /// The same, whose commands may write in `write` too.
    fn scratch_with(&self, what: &str, write: &[PathBuf]) -> Result<Scratch> {
        let Some(l) = &self.limits else {
            let at = scratch_dir(what)?;
            let top = at.clone();
            return Ok(Scratch {
                top,
                at,
                cell: None,
            });
        };
        let top = scratch_in(&l.scratch, what)?;
        let mut s = Scratch {
            at: top.join("copy"),
            top,
            cell: None,
        };
        owner_dir(&s.at)?;
        if let Some(w) = &l.walls {
            s.cell = Some(w.around(&s.top, &s.at, write)?);
        }
        Ok(s)
    }

    /// Proves a commit: runs the checks that `into`'s rules name on a clean
    /// copy of exactly that commit, then **replays** them with every test
    /// file the change edited or deleted put back as it was. If the edited
    /// tests pass but the original ones fail, the tests were changed to fit
    /// the code, and the change needs a person. The result is stored with
    /// the commit and, given a runner key, signed, so its author cannot
    /// just declare it passed.
    pub fn verify(
        &self,
        rev: &str,
        into: &str,
        runner: Option<(&str, &crypto::Key)>,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<Verified> {
        self.verify_after(rev, into, runner, by, v, 0)
    }

    /// [`Repo::verify`], with a result that is newer than one dated `seen`:
    /// for who tests again knowing of that one, from a clock that is ahead.
    fn verify_after(
        &self,
        rev: &str,
        into: &str,
        runner: Option<(&str, &crypto::Key)>,
        by: &By,
        v: Option<&Vault>,
        seen: u64,
    ) -> Result<Verified> {
        let commit = self.resolve(rev)?;
        let into_tip = self.branches()?.get(into).cloned().ok_or_else(|| {
            RepoError::Usage(format!("no branch named {into:?} to take the checks from"))
        })?;
        let gov = self.branch_rules(into, Some(&into_tip), v)?;
        if gov.checks.is_empty() && gov.audits.is_empty() {
            return Err(RepoError::Usage(format!(
                "{} on {into} has no `check` or `audit` lines, so there is nothing to run",
                gov::GOV_FILE
            )));
        }
        let base = self.merge_base(&into_tip, &commit)?;
        let snap = self.snapshot(&commit, v)?;
        let base_snap = match &base {
            Some(b) => self.snapshot(b, v)?,
            None => Snapshot::new(),
        };
        let restore = originals(&gov, &base_snap, &snap);
        // Held-out tests always come from the branch the change is going
        // into: whatever the change did to them (or could not see of them)
        // does not count.
        let mut snap = snap;
        let into_snap = self.snapshot(&into_tip, v)?;
        snap.retain(|p, _| !gov.is_holdout(p));
        let held: Vec<_> = (into_snap.into_iter())
            .filter(|(p, _)| gov.is_holdout(p))
            .collect();
        let held_out = held.len();
        put_over(&mut snap, held.clone());
        // Each run has a copy of its own. What the edited tests leave in
        // theirs, or build there, is nothing the original ones may find.
        let run = |snap: &Snapshot| {
            let copy = self.scratch("verify")?;
            self.export(snap, &copy.at, v)?;
            self.run_checks(&copy, &gov.checks)
        };
        let mut checks = run(&snap)?;
        let mut replay_checks = Vec::new();
        let mut replay = "not-needed".to_string();
        // Only worth replaying if the change passes as it is.
        if !restore.is_empty() && !checks.is_empty() && checks.iter().all(|c| c.ok) {
            turn_back(&mut snap, restore.clone());
            put_over(&mut snap, held);
            replay_checks = run(&snap)?;
            replay = if replay_checks.iter().all(|c| c.ok) {
                "passed".into()
            } else {
                "failed".into()
            };
        }
        // The audits `into`'s rules name, on the same commit against the
        // same base. The record keeps how many findings at each severity; the findings go
        // to whoever ran this, as with `sc audits`.
        let audits = if gov.audits.is_empty() {
            None
        } else {
            Some(self.run_audits(&commit, into, None, v)?)
        };
        // What the checks printed stays on this machine: it can quote
        // private files, and the record is public. A hash of it would let
        // others confirm what they guess of one.
        let mut output = Vec::new();
        for (label, list) in [("", &mut checks), ("replay: ", &mut replay_checks)] {
            for c in list.iter_mut() {
                output.push((format!("{label}{}", c.name), std::mem::take(&mut c.tail)));
                c.output_hash.clear();
            }
        }
        let public = |p: &String| {
            let is = |s: &Snapshot| s.get(p).is_some_and(|e| e.class == Class::Public);
            is(&snap) || is(&base_snap)
        };
        let restored: Vec<String> = restore.into_iter().map(|r| r.0).collect();
        let mut rec = CheckRecord {
            format: if audits.is_some() { 2 } else { 1 },
            repository: self.id.clone(),
            commit: commit.clone(),
            into: into.to_string(),
            // Where the audits started, which `best_record` checks; with
            // no audits, where the change starts.
            base: match &audits {
                Some(r) => r.base.clone(),
                None => base,
            },
            checks,
            replay,
            restored: public_names(&restored, public),
            held_out,
            replay_checks,
            audits: audits
                .iter()
                .flat_map(|r| r.audits.iter().map(gov::AuditSummary::of))
                .collect(),
            time: now().max(seen.saturating_add(1)),
            runner: None,
            key: None,
            sig: None,
        };
        if let Some((name, seed)) = runner {
            if by.agent.is_some() {
                return Err(RepoError::Governance(
                    "an agent cannot sign check results; the runner key belongs to CI or a person"
                        .into(),
                ));
            }
            rec.sign(seed, name).map_err(RepoError::Usage)?;
        }
        let _lock = self.lock()?;
        let p = self.records_path("checks", &commit);
        let mut line = serde_json::to_vec(&rec).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        line.push(b'\n');
        self.append_lines(&p, &line)?;
        self.journal(&JournalEntry {
            time: rec.time,
            branch: String::new(),
            old: None,
            new: Some(commit),
            action: format!(
                "verify:{}{}",
                if rec.passed() { "passed" } else { "failed" },
                if rec.replay == "failed" {
                    "+replay-failed"
                } else {
                    ""
                }
            ),
            by: by.clone(),
            prev: String::new(),
            secrets_allowed: vec![],
            yes_brought: vec![],
        })?;
        Ok(Verified {
            record: rec,
            restored,
            output,
            audits,
        })
    }

    /// Whether the changes in a chain of merges leave each other's tests
    /// alone. [`Repo::verify`] on its end runs the tests as they were before
    /// all of them; the tests that one brings, and that a later one can
    /// switch off with a helper or a script of its own, are not among those.
    /// So the end is tested again with the tests as each of them left them,
    /// but for the last: without what any behind it changed there, since two
    /// can hide together what neither hides alone. `chain` begins with the
    /// state before the first.
    fn keeps_new_tests(&self, chain: &[String], into: &str, v: Option<&Vault>) -> Result<bool> {
        let tip = self.branches()?.get(into).cloned();
        let gov = self.branch_rules(into, tip.as_deref(), v)?;
        let states: Vec<Snapshot> = (chain.iter())
            .map(|c| self.snapshot(c, v))
            .collect::<Result<_>>()?;
        let changed: Vec<_> = (states.windows(2))
            .map(|w| originals(&gov, &w[0], &w[1]))
            .filter(|c| !c.is_empty())
            .collect();
        let (Some(end), true) = (states.last(), changed.len() > 1 && !gov.checks.is_empty()) else {
            return Ok(true);
        };
        // As in `verify`: what a change did to them does not count.
        let held: Vec<_> = (tip.map(|t| self.snapshot(&t, v)).transpose()?)
            .unwrap_or_default()
            .into_iter()
            .filter(|(p, _)| gov.is_holdout(p))
            .collect();
        let mut less = end.clone();
        less.retain(|p, _| !gov.is_holdout(p));
        // The last one's first: a file that two changed goes back to where it
        // was before both.
        for files in changed.into_iter().skip(1).rev() {
            turn_back(&mut less, files);
            let mut snap = less.clone();
            put_over(&mut snap, held.clone());
            let copy = self.scratch("verify")?;
            self.export(&snap, &copy.at, v)?;
            if self.run_checks(&copy, &gov.checks)?.iter().any(|c| !c.ok) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Runs the audits and red teams that `into`'s rules name on a clean
    /// copy of a commit, against where it started from `into`. Nothing is
    /// stored: this is the on-demand run (`sc audits`). Without the vault,
    /// private files are left out of the copy and of the change list, and
    /// counted in `private_skipped`.
    pub fn run_audits(
        &self,
        rev: &str,
        into: &str,
        only: Option<&str>,
        v: Option<&Vault>,
    ) -> Result<AuditReport> {
        self.run_audits_since(rev, into, None, only, v)
    }

    /// [`Repo::run_audits`] of what changed since the commit `from`.
    fn run_audits_since(
        &self,
        rev: &str,
        into: &str,
        from: Option<&str>,
        only: Option<&str>,
        v: Option<&Vault>,
    ) -> Result<AuditReport> {
        let commit = self.resolve(rev)?;
        let into_tip = self.branches()?.get(into).cloned().ok_or_else(|| {
            RepoError::Usage(format!("no branch named {into:?} to take the audits from"))
        })?;
        let gov = self.branch_rules(into, Some(&into_tip), v)?;
        if gov.audits.is_empty() {
            return Err(RepoError::Usage(format!(
                "{} on {into} has no `audit <name> <command>` lines, so there is nothing to run (see docs/audits.md)",
                gov::GOV_FILE
            )));
        }
        let rules: Vec<&audit::AuditRule> = match only {
            Some(n) => {
                let named: Vec<_> = gov.audits.iter().filter(|a| a.name == n).collect();
                if named.is_empty() {
                    return Err(RepoError::Usage(format!(
                        "{} on {into} names no audit {n:?}",
                        gov::GOV_FILE
                    )));
                }
                named
            }
            None => gov.audits.iter().collect(),
        };
        let mut base = match from {
            Some(from) => Some(from.to_string()),
            None => self.merge_base(&into_tip, &commit)?,
        };
        // A merge commit already on `into` is its own merge base, so the
        // usual diff is empty. Audit what its conflict resolution wrote
        // instead, against both parents, as `commit` does before such a
        // merge lands on a protected branch (R81-2): one made elsewhere
        // and moved onto `into` must not pass `sc verify` unaudited.
        let mut theirs_snap: Option<Snapshot> = None;
        if base.as_deref() == Some(commit.as_str()) {
            if let [ours, theirs] = self.read_commit(&commit)?.parents.as_slice() {
                theirs_snap = Some(self.snapshot(theirs, v)?);
                base = Some(ours.clone());
            } else {
                // Any other commit already on `into` is audited against
                // where it landed, so a side branch verified only after a
                // merge brought it in is not audited against itself
                // (R81-4).
                base = self.base_when_landed(&into_tip, &commit)?;
            }
        }
        let mut snap = self.snapshot(&commit, v)?;
        let mut base_snap = match &base {
            Some(b) => self.snapshot(b, v)?,
            None => Snapshot::new(),
        };
        let mut private_skipped = 0;
        if v.is_none() {
            private_skipped = snap.values().filter(|e| e.class != Class::Public).count();
            snap.retain(|_, e| e.class == Class::Public);
            base_snap.retain(|_, e| e.class == Class::Public);
            if let Some(t) = theirs_snap.as_mut() {
                t.retain(|_, e| e.class == Class::Public);
            }
        }
        // For a merge commit: only paths that differ from both parents
        // are the resolution's own.
        let resolution_wrote = |p: &str| match &theirs_snap {
            Some(t) => t.get(p).map(|e| &e.key) != snap.get(p).map(|e| &e.key),
            None => true,
        };
        let changes: Vec<audit::ChangedPath> = diff_snapshots(&base_snap, &snap)
            .into_iter()
            .filter(|c| resolution_wrote(&c.path))
            .map(|c| audit::ChangedPath {
                change: c.change,
                public: c.class == Class::Public,
                path: c.path,
            })
            .collect();
        let mut tools_snap = self.snapshot(&into_tip, v)?;
        if v.is_none() {
            tools_snap.retain(|_, e| e.class == Class::Public);
        }
        // For a merge commit, "before" is both parents at once: a line
        // either side had is not the resolution's.
        let base_file = |p: &str| -> Option<Vec<u8>> {
            let read = |s: &Snapshot| s.get(p).and_then(|e| self.read_for_audit(e, v));
            match &theirs_snap {
                None => read(&base_snap),
                Some(t) => both_sides(read(&base_snap), read(t)),
            }
        };
        let is_test_side = |p: &str| test_side(&gov, p);
        // A red team that runs the checks does so with held-out tests from
        // the target branch, as `verify` does, not the change's version.
        let mut checks_snap = snap.clone();
        checks_snap.retain(|p, _| !gov.is_holdout(p));
        let held = tools_snap.iter().filter(|(p, _)| gov.is_holdout(p));
        put_over(
            &mut checks_snap,
            held.map(|(p, e)| (p.clone(), e.clone())).collect(),
        );
        let fresh_copy = || -> std::io::Result<Scratch> {
            let made = (|| {
                let copy = self.scratch("audit-run")?;
                self.export(&checks_snap, &copy.at, v)?;
                Ok::<_, RepoError>(copy)
            })();
            made.map_err(|e| std::io::Error::other(e.to_string()))
        };
        let write_copy = |d: &Path| self.export(&snap, d, v);
        let audits = self.run_audit_job(
            &AuditJob {
                rules,
                write_copy: &write_copy,
                tools_snap: &tools_snap,
                commit: &commit,
                into,
                base: base.as_deref(),
                changes: &changes,
                base_file: &base_file,
                checks: &gov.checks,
                is_test_side: &is_test_side,
                fresh_copy: &fresh_copy,
            },
            v,
        )?;
        Ok(AuditReport {
            blocking: audits.iter().map(|a| a.blocking).sum(),
            commit,
            into: into.to_string(),
            base,
            changed: changes.len(),
            private_skipped,
            audits,
        })
    }

    /// Runs `branch`'s audits on what a merge's conflict resolution wrote
    /// (the paths that differ from both sides), on a copy of the merged
    /// result, before the merge commit lands. A line either side already
    /// had is not the resolution's: each side was audited on its own way
    /// in. Blocking findings refuse the commit: the resolution's lines
    /// reach no `sc verify` before they land, so no approval can cover
    /// them (R81-1).
    #[allow(clippy::too_many_arguments)]
    fn audit_resolution(
        &self,
        gov: &Governance,
        branch: &str,
        m: &LocalMerge,
        parent: &str,
        parent_snap: &Snapshot,
        theirs_snap: &Snapshot,
        changes: &[audit::ChangedPath],
        entries: &[WorkEntry],
        changed: &HashMap<&str, &ChangedFile>,
        v: Option<&Vault>,
    ) -> Result<()> {
        let mut tools_snap = parent_snap.clone();
        if v.is_none() {
            tools_snap.retain(|_, e| e.class == Class::Public);
        }
        // "Before" is both sides at once: only lines neither had count as
        // written by the resolution.
        let base_file = |p: &str| -> Option<Vec<u8>> {
            let read = |s: &Snapshot| s.get(p).and_then(|e| self.read_for_audit(e, v));
            both_sides(read(parent_snap), read(theirs_snap))
        };
        // The copy holds the bytes this commit stores, not whatever the
        // working tree holds by the time the audit reads it.
        let write_copy = |d: &Path| -> Result<()> {
            for e in entries {
                let to = d.join(&e.rel);
                if let Some(dir) = to.parent() {
                    fs::create_dir_all(dir)?;
                }
                match changed.get(e.rel.as_str()) {
                    Some(f) => f.copy_to(&mut fs::File::create(&to)?)?,
                    None => {
                        copy_plain(e, &to)?;
                    }
                }
            }
            Ok(())
        };
        // Held-out tests come from the branch, as `verify` has them.
        let holdouts: Snapshot = tools_snap
            .iter()
            .filter(|(p, _)| gov.is_holdout(p))
            .map(|(p, e)| (p.clone(), e.clone()))
            .collect();
        let fresh_copy = || -> std::io::Result<Scratch> {
            let made = (|| {
                let copy = self.scratch("audit-run")?;
                write_copy(&copy.at)?;
                for e in entries {
                    if gov.is_holdout(&e.rel) {
                        fs::remove_file(copy.at.join(&e.rel))?;
                    }
                }
                self.export(&holdouts, &copy.at, v)?;
                Ok::<_, RepoError>(copy)
            })();
            made.map_err(|e| std::io::Error::other(e.to_string()))
        };
        let is_test_side = |p: &str| test_side(gov, p);
        let runs = self.run_audit_job(
            &AuditJob {
                rules: gov.audits.iter().collect(),
                write_copy: &write_copy,
                tools_snap: &tools_snap,
                // Not stored yet, so it has no id.
                commit: "",
                into: branch,
                base: Some(parent),
                changes,
                base_file: &base_file,
                checks: &gov.checks,
                is_test_side: &is_test_side,
                fresh_copy: &fresh_copy,
            },
            v,
        )?;
        let blocked: Vec<String> = runs
            .iter()
            .filter(|a| a.blocking > 0)
            .map(|a| {
                let first: Vec<String> = a
                    .findings
                    .iter()
                    .filter(|f| a.block.is_some_and(|b| f.severity >= b))
                    .take(3)
                    .map(|f| match (&f.path, f.line) {
                        (Some(p), Some(l)) => format!("{} at {p}:{l}", f.rule),
                        (Some(p), None) => format!("{} in {p}", f.rule),
                        _ => f.rule.clone(),
                    })
                    .collect();
                format!("{} ({})", a.name, first.join(", "))
            })
            .collect();
        if blocked.is_empty() {
            return Ok(());
        }
        Err(RepoError::Governance(format!(
            "{branch}'s audits block on lines this conflict resolution wrote: {}. A merge commit's own lines go through no `sc verify` before they land, so they cannot land on {branch} unreviewed. Resolve the conflict on {b} instead (`sc switch {b}`, `sc merge {branch}`), run `sc verify {b} --into {branch}`, have a person approve it, then merge; or `sc merge --abort`",
            blocked.join("; "),
            b = m.branch
        )))
    }

    /// Runs each audit of a job. Every audit gets new copies of its own:
    /// one audit (or the change's code it runs) cannot rewrite what the
    /// next one reads (RT AU-3).
    fn run_audit_job(&self, job: &AuditJob, v: Option<&Vault>) -> Result<Vec<audit::AuditRun>> {
        let mut audits = Vec::with_capacity(job.rules.len());
        let never = AtomicBool::new(false);
        let stop = self.limits.as_ref().map_or(&never, |l| &l.stop);
        for r in &job.rules {
            let is_command = matches!(r.kind, audit::AuditKind::Command(_));
            let dir = self.scratch("audit")?;
            let meta = self.scratch("audit-meta")?;
            let tools = if is_command {
                // It may run the change's code there, and writes its findings.
                let write = [dir.at.clone(), meta.at.clone()];
                Some(self.scratch_with("audit-tools", &write)?)
            } else {
                None
            };
            (job.write_copy)(&dir.at)?;
            if let Some(t) = &tools {
                self.export(job.tools_snap, &t.at, v)?;
            }
            let broke = std::cell::RefCell::new(None);
            let ctx = audit::AuditContext {
                base_file: job.base_file,
                dir: &dir.at,
                tools: tools.as_ref(),
                meta: &meta,
                commit: job.commit,
                into: job.into,
                base: job.base,
                changes: job.changes,
                checks: job.checks,
                is_test_side: job.is_test_side,
                fresh_copy: job.fresh_copy,
                stop,
                not_started: &|what, e| {
                    broke.borrow_mut().get_or_insert((what, e));
                },
            };
            let run = audit::run(r, &ctx);
            drop((dir, meta, tools));
            // In the queue nobody is there to see that this says nothing
            // about the change.
            if let Some(l) = &self.limits {
                let broke = broke.into_inner();
                if !run.completed || broke.is_some() {
                    l.still_fit(&l.scratch)?;
                }
                if let Some((what, e)) = broke {
                    return Err(no_start(&format!("{what} (audit {})", r.name), e));
                }
            }
            audits.push(run);
            if stop.load(Relaxed) {
                return Err(RepoError::Stopped);
            }
        }
        Ok(audits)
    }

    /// A new protected branch must start from history that is already on a
    /// protected branch, so unapproved work cannot become its history (RT-H5).
    fn check_new_protected_branch(&self, refs: &Refs, name: &str, at: &str) -> Result<()> {
        let gov = self.branch_rules(name, Some(at), None)?;
        let here = match refs.branches.get(&refs.head) {
            Some(h) => self.branch_rules(&refs.head, Some(h), None)?,
            None => Governance::default(),
        };
        if !gov.is_protected_branch(name) && !here.is_protected_branch(name) {
            return Ok(());
        }
        // `main` protects the new branch: a branch only its own file
        // protects, under its own approvers, is not where it may start.
        let main = refs.branches.get("main").map(String::as_str);
        let by_main = self
            .rules_with(name, None, main, None)?
            .is_protected_branch(name);
        // Read once for every branch (RP-10).
        // Each move with `main` as it stood just before it: whether a move
        // was judged depends on the rules then, not now (#45 follow-up).
        let mut journal: BTreeMap<String, Vec<Move>> = BTreeMap::new();
        let mut main_tip: Option<String> = None;
        for e in self.journal_entries()? {
            if let Some(n) = e.new {
                let was = main_tip.clone();
                if e.branch == "main" {
                    main_tip = Some(n.clone());
                }
                journal.entry(e.branch).or_default().push((e.old, n, was));
            }
        }
        for (b, tip) in &refs.branches {
            if self
                .branch_rules(b, Some(tip), None)?
                .is_protected_branch(b)
                && self.arrived_protected(
                    b,
                    tip,
                    at,
                    journal.get(b).map(Vec::as_slice).unwrap_or(&[]),
                    by_main,
                )?
            {
                return Ok(());
            }
        }
        Err(RepoError::Governance(format!(
            "{name} is a protected branch: create it from a commit already on a protected branch, then merge approved work into it"
        )))
    }

    /// Whether `at` reached branch `b` while `b` was protected, so the move
    /// that brought it was judged. The protection a branch's tip states is
    /// not enough: an unprotected `main` can be pushed to commits whose own
    /// rules protect `main`, unjudged (T127, issue #35).
    ///
    /// The journal (`moves`: `b`'s lines, oldest first) names the move that
    /// brought `at` onto `b`'s first-parent line. It counts if the rules at
    /// that move's old commit protected `b`, or if `b` was created there
    /// already protected, which `check_new_protected_branch` itself allowed
    /// (or it was the repository's first branch). Only the first-parent
    /// line is judged when a branch moves, so a commit that came in under a
    /// merge's second parent does not count (RP-5). A tip the journal has
    /// not reached counts as a move from the last journaled commit only
    /// while it is pending in this process, as an import's branches are; a
    /// tip already on disk with no journal line is not trusted (RP-7).
    /// With `by_main`, `main`'s rules at that move must have protected `b`
    /// too, not only `b`'s own file (issue #44).
    #[allow(clippy::type_complexity)]
    fn arrived_protected(
        &self,
        b: &str,
        tip: &str,
        at: &str,
        moves: &[Move],
        by_main: bool,
    ) -> Result<bool> {
        // `at` must still be on `b`'s own line: a move that brought it can
        // since have been undone.
        let mut cur = Some(tip.to_string());
        while cur.as_deref() != Some(at) {
            match cur {
                Some(c) => cur = self.parents_of(&c)?.into_iter().next(),
                None => return Ok(false),
            }
        }
        let mut moves = moves.to_vec();
        if moves.last().map(|(_, n, _)| n.as_str()) != Some(tip) {
            let on_disk = self.read_refs()?.branches.get(b).cloned();
            if on_disk.as_deref() == Some(tip) {
                return Ok(false);
            }
            let last = moves.last().map(|(_, n, _)| n.clone());
            let main_now = self.read_refs()?.branches.get("main").cloned();
            moves.push((last, tip.to_string(), main_now));
        }
        for (old, new, main_then) in moves.iter().rev() {
            // Walk the move's first-parent line from `new` down to `old`.
            let mut cur = Some(new.clone());
            let mut found = false;
            while let Some(c) = cur {
                if Some(&c) == old.as_ref() {
                    break;
                }
                if c == at {
                    found = true;
                    break;
                }
                cur = self.parents_of(&c)?.into_iter().next();
            }
            if !found {
                continue;
            }
            // The rules then: the commit's own file, or `main` as it was
            // just before this move. Today's `main` would count a move made
            // while nothing protected `b` as judged. Not both together, as
            // `branch_rules` reads them now: before issue #44 was built a
            // branch's own file replaced `main`'s, and the journal does not
            // say which reading a move was judged by, so one that only
            // `main`'s rules would have judged does not count.
            let at_commit = old.as_deref().unwrap_or(new);
            let own = self.own_rules(Some(at_commit), None)?;
            let own_says = own.as_ref().map(|g| g.is_protected_branch(b));
            if b == "main" || own_says == Some(false) || own_says.is_some() && !by_main {
                return Ok(own_says.unwrap_or(false));
            }
            return Ok(self
                .rules_with(b, None, main_then.as_deref(), None)?
                .is_protected_branch(b));
        }
        Ok(false)
    }

    /// Range of commits `theirs` brings that `ours` lacks.
    fn range(&self, ours: &str, theirs: &str) -> Result<Vec<String>> {
        self.range_fast(ours, theirs)
    }

    /// Checks a merge into a protected branch against its governance (read
    /// from the protected branch, never from the branch being merged).
    /// Returns the protected paths it is approved to change and whether an
    /// approval overrides a freeze.
    #[allow(clippy::too_many_arguments)]
    fn check_merge(
        &self,
        gov: &Governance,
        branch: &str,
        ours: &str,
        theirs: &str,
        base: Option<&str>,
        protected_branch: bool,
        v: Option<&Vault>,
    ) -> Result<(Vec<String>, bool)> {
        let range = self.range(ours, theirs)?;
        match self.judge_merge(gov, branch, &range, theirs, base, protected_branch, v) {
            // A refusal can rest on a range a damaged `commit-graph`
            // enlarged: confirm it with the exact range first (#46).
            Err(RepoError::Governance(why)) => {
                match self.exact_range_if_different(ours, theirs, &range)? {
                    Some(exact) => {
                        self.judge_merge(gov, branch, &exact, theirs, base, protected_branch, v)
                    }
                    None => Err(RepoError::Governance(why)),
                }
            }
            r => r,
        }
    }

    /// `check_merge` for a given range of new commits.
    #[allow(clippy::too_many_arguments)]
    fn judge_merge(
        &self,
        gov: &Governance,
        branch: &str,
        range: &[String],
        theirs: &str,
        base: Option<&str>,
        protected_branch: bool,
        v: Option<&Vault>,
    ) -> Result<(Vec<String>, bool)> {
        self.check_agents_may(gov, branch, range, protected_branch, v)?;
        let protected: Vec<String> = if protected_branch {
            // Read only here: off a protected branch the base is not
            // needed, and a remote without the vault cannot read it all.
            let b = match base {
                // Private files that nobody here could read count as new in
                // theirs, so they ask for no less.
                Some(b) => match self.snapshot(b, v) {
                    Err(RepoError::NotShared(..)) => self.snapshot_visible(b, v)?,
                    s => s?,
                },
                None => Snapshot::new(),
            };
            self.guarded(gov, &b, &self.snapshot(theirs, v)?, v)
                .into_iter()
                .map(|c| c.path)
                .collect()
        } else {
            vec![]
        };
        let mut protected = protected;
        let mut audits_after = None;
        if protected_branch && gov.needs_record() {
            let rec = self.check_status(gov, theirs, branch, base)?;
            match rec {
                CheckStatus::Passed {
                    replay_failed,
                    audit_blocked,
                    audits_time,
                } => {
                    audits_after = audits_time;
                    // The original tests fail on the new code: the edited
                    // tests need a person's approval like a protected path.
                    // So does a change an audit found something blocking in.
                    for p in replay_failed
                        .into_iter()
                        .chain(audit_blocked.iter().map(|a| audit_item(a)))
                    {
                        if !protected.contains(&p) {
                            protected.push(p);
                        }
                    }
                }
                CheckStatus::Failed(why) | CheckStatus::Missing(why) => {
                    return Err(RepoError::Checks(format!(
                        "{branch} needs its checks to pass before a merge: {why}. Run `sc verify {} --into {branch}`",
                        &theirs[..12]
                    )));
                }
            }
        }
        let day = (now() / 86_400) as i64;
        match self.approval_problem(gov, branch, range, theirs, &protected, day, audits_after)? {
            (None, over) => Ok((protected, over)),
            (Some(p), _) => Err(RepoError::Governance(p)),
        }
    }

    /// Refuses when a commit in `range` by an agent changes a path that
    /// `branch`'s rules reserve for people.
    fn check_agents_may(
        &self,
        gov: &Governance,
        branch: &str,
        range: &[String],
        protected_branch: bool,
        v: Option<&Vault>,
    ) -> Result<()> {
        for id in range {
            let c = self.read_commit(id)?;
            if let Some(agent) = &c.by.agent {
                // On a protected branch every file must be readable to be
                // judged; elsewhere an agent without the vault can merge
                // what it can see.
                let snap = |id: &str| {
                    if protected_branch {
                        self.snapshot(id, v)
                    } else {
                        self.snapshot_visible(id, v)
                    }
                };
                let before = match c.parents.first() {
                    Some(p) => snap(p)?,
                    None => Snapshot::new(),
                };
                for ch in diff_snapshots(&before, &snap(id)?) {
                    if let Some(line) = gov.agent_denied(agent, &ch.path) {
                        return Err(RepoError::Governance(format!(
                            "commit {} by agent {agent} changes {}, which {branch}'s rules (line {line}) reserve for people",
                            &id[..12],
                            ch.path
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// The rule a set of approvals fails, if any: enough distinct approvers
    /// who wrote none of the commits, an owner for every owned path, and a
    /// freeze override during a freeze. Shared by merge and `sc evidence`.
    /// With `not_before` (audits found something blocking), only approvals
    /// given at or after that time count: one given before anyone saw the
    /// findings does not cover them (RT VA-17).
    ///
    /// Merged rules (issue #44): the approvals together must reach the
    /// higher `approvals` number, and each file's own demands must be met by
    /// approvers that file lists. So an approver only the branch's file
    /// names never answers for what `main`'s asks.
    #[allow(clippy::too_many_arguments)]
    fn approval_problem(
        &self,
        gov: &Governance,
        branch: &str,
        range: &[String],
        theirs: &str,
        protected: &[String],
        day: i64,
        not_before: Option<u64>,
    ) -> Result<(Option<String>, bool)> {
        let frozen = gov.frozen(branch, day);
        if protected.is_empty() && frozen.is_none() {
            return Ok((None, false));
        }
        let mut authors = HashSet::new();
        for id in range {
            let c = self.read_commit(id)?;
            authors.extend(c.by.person);
            authors.extend(c.by.agent);
        }
        let valid: Vec<Approval> = self
            .approvals(theirs)?
            .into_iter()
            .filter(|a| {
                a.verify(gov, &self.id, theirs, branch).is_ok()
                    && !authors.contains(&a.name)
                    && not_before.is_none_or(|t| a.time >= t)
            })
            .collect();
        let names: BTreeSet<&str> = valid.iter().map(|a| a.name.as_str()).collect();
        let short = &theirs[..12];
        let few = |need: usize, has: usize, listed: &str| {
            format!(
                "{short} changes paths that need a person on {branch} (protected, its tests were weakened, or an audit found something that blocks: {}); it needs {need} approval(s) from people who wrote none of it{listed}, and has {has}{}. A person runs `sc approve {short}` with their approver key",
                protected.join(", "),
                if not_before.is_some() {
                    " (approvals given before `sc verify` found what the audits found do not count)"
                } else {
                    ""
                }
            )
        };
        if !protected.is_empty() && names.len() < gov.min_approvals {
            return Ok((Some(few(gov.min_approvals, names.len(), "")), false));
        }
        let on = gov.is_protected_branch(branch);
        for (i, g) in gov.files().iter().enumerate() {
            let valid: Vec<&Approval> = valid
                .iter()
                .filter(|a| a.verify(g, &self.id, theirs, branch).is_ok())
                .collect();
            let names: BTreeSet<&str> = valid.iter().map(|a| a.name.as_str()).collect();
            // What this file asks a person about: everything guarded on a
            // branch it protects or freezes, else the paths it names on a
            // branch the other file protects.
            let frozen = g.frozen(branch, day);
            let guards = g.is_protected_branch(branch) || frozen.is_some();
            let mut asked = protected
                .iter()
                .filter(|p| guards || on && g.protects_path(p).is_some())
                .peekable();
            if asked.peek().is_some() && names.len() < g.min_approvals {
                let whose = ["main's", "its own"][i];
                let listed = format!(" and are listed in {whose} {}", gov::GOV_FILE);
                return Ok((Some(few(g.min_approvals, names.len(), &listed)), false));
            }
            for p in asked {
                if let Some((owners, line)) = g.owners_of(p)
                    && !owners.iter().any(|o| names.contains(o.as_str()))
                {
                    return Ok((
                        Some(format!(
                            "{p} needs approval from one of its owners ({}, line {line})",
                            owners.join(", ")
                        )),
                        false,
                    ));
                }
            }
            if let Some(f) = frozen
                && !valid.iter().any(|a| a.override_freeze)
            {
                return Ok((
                    Some(format!(
                        "{branch} is frozen (line {}); an approver must approve with --override-freeze",
                        f.line
                    )),
                    false,
                ));
            }
        }
        Ok((None, frozen.is_some()))
    }

    /// Approvals recorded for a commit (signatures not yet checked).
    pub fn approvals(&self, commit: &str) -> Result<Vec<Approval>> {
        if !is_id(commit) {
            return Err(RepoError::Usage("bad commit id".into()));
        }
        Ok(self
            .stored_lines("approvals", commit)?
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect())
    }

    /// Records a person's signed approval of one commit. Agents never
    /// approve: approvals need a person's approver key.
    #[allow(clippy::too_many_arguments)]
    pub fn approve(
        &self,
        rev: &str,
        into: &str,
        seed: &crypto::Key,
        name: &str,
        override_freeze: bool,
        note: &str,
        by: &By,
    ) -> Result<Approval> {
        if by.agent.is_some() {
            return Err(RepoError::Governance(
                "agents never approve; an approval is a person's decision, signed with their own key".into(),
            ));
        }
        if !gov::check_person_name(name) {
            return Err(RepoError::Usage(format!("bad approver name {name:?}")));
        }
        check_branch_name(into)?;
        let commit = self.resolve(rev)?;
        let c = self.read_commit(&commit)?;
        if c.by.person.as_deref() == Some(name) {
            return Err(RepoError::Governance(format!(
                "{name} made this commit; someone else must approve it"
            )));
        }
        let a = Approval::sign(
            seed,
            &self.id,
            &commit,
            into,
            name,
            now(),
            override_freeze,
            note,
        )
        .map_err(RepoError::Usage)?;
        let _lock = self.lock()?;
        let p = self.records_path("approvals", &commit);
        let mut line = serde_json::to_vec(&a).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        line.push(b'\n');
        self.append_lines(&p, &line)?;
        self.journal(&JournalEntry {
            time: a.time,
            branch: String::new(),
            old: None,
            new: Some(commit),
            action: if override_freeze {
                "approve+freeze-override".into()
            } else {
                "approve".into()
            },
            by: By {
                person: Some(name.to_string()),
                agent: None,
                model: None,
            },
            prev: String::new(),
            secrets_allowed: vec![],
            yes_brought: vec![],
        })?;
        Ok(a)
    }

    /// Judges one landed change on `branch` against the rules in force
    /// just before it (its first parent's): approvals, checks, freezes.
    /// Shared by `sc evidence` and by the receiving side of a push.
    /// `today` is the day a remote judges a push (freezes are by the day a
    /// change lands); evidence passes `None` to judge each commit by its own
    /// day.
    fn judge(
        &self,
        branch: &str,
        id: &str,
        c: &Commit,
        v: Option<&Vault>,
        today: Option<i64>,
    ) -> Result<EvidenceCommit> {
        // Judging now (a push): the rules as they are. Judging the
        // past (`sc evidence`): as they were when this commit landed.
        let rules = match (c.parents.first(), today) {
            (None, _) => vec![no_rules()],
            (Some(p1), Some(_)) => vec![self.branch_rules(branch, Some(p1), v)?],
            (Some(p1), None) => self.past_rules(branch, p1, id, v)?,
        };
        let item = self.judge_by(&rules[0], branch, id, c, v, today)?;
        let [_, own, main] = rules.as_slice() else {
            return Ok(item);
        };
        if item.ok {
            return Ok(item);
        }
        let mut item = self.judge_by(own, branch, id, c, v, today)?;
        let also = self.judge_by(main, branch, id, c, v, today)?;
        if item.ok && !also.ok {
            (item.ok, item.problem) = (false, also.problem);
        }
        item.checks = item.checks.or(also.checks);
        for p in also.protected_changes {
            if !item.protected_changes.contains(&p) {
                item.protected_changes.push(p);
            }
        }
        // The same approvals in the same order, or none where a file leaves
        // the branch alone.
        if item.approvals.is_empty() {
            item.approvals = also.approvals;
        } else {
            for (a, b) in item.approvals.iter_mut().zip(also.approvals) {
                if b.valid {
                    *a = b;
                }
            }
        }
        Ok(item)
    }

    /// [`Repo::judge`] by the given rules.
    fn judge_by(
        &self,
        gov: &Governance,
        branch: &str,
        id: &str,
        c: &Commit,
        v: Option<&Vault>,
        today: Option<i64>,
    ) -> Result<EvidenceCommit> {
        // A push is judged by what is there now (T212); `evidence` looks at
        // every result.
        let until = match today {
            Some(_) => results_count_until(),
            None => u64::MAX,
        };
        let id = id.to_string();
        let p1 = c.parents.first().cloned();
        let mut item = EvidenceCommit {
            id: id.clone(),
            time: c.time,
            by: c.by.clone(),
            message: c.message.clone(),
            kind: match c.parents.len() {
                0 => "initial",
                1 => "commit",
                _ => "merge",
            },
            protected_changes: vec![],
            approvals: vec![],
            checks: None,
            ok: true,
            problem: None,
        };
        if let Some(p1) = &p1 {
            let day = today.unwrap_or((c.time / 86_400) as i64);
            let protected_branch = gov.is_protected_branch(branch);
            // While frozen, any branch is judged like a protected one, and
            // every path it changes counts as protected: a merge commit
            // must then hold exactly what the approved commit holds
            // (RF-3, RF-4).
            let frozen = gov.frozen(branch, day).is_some();
            if protected_branch || frozen {
                let before = self.snapshot(p1, v)?;
                let after = self.snapshot(&id, v)?;
                // A freeze asks more than protection does, so it decides
                // when both hold: adding `branch` to a rules file must not
                // narrow what is compared (review of #97).
                let changed: Vec<Change> = if frozen {
                    diff_snapshots(&before, &after)
                } else {
                    self.guarded(gov, &before, &after, v)
                };
                let protected: Vec<String> = changed.iter().map(|ch| ch.path.clone()).collect();
                if c.parents.len() > 2 {
                    // sc makes merges of two; a third parent would bring in
                    // work nothing here judges (RF-21).
                    item.ok = false;
                    item.problem = Some("a merge must have exactly two parents".into());
                }
                match c.parents.get(1) {
                    Some(theirs) => {
                        for a in self.approvals(theirs)? {
                            let check = a.verify(gov, &self.id, theirs, branch);
                            item.approvals.push(ApprovalCheck {
                                name: a.name.clone(),
                                valid: check.is_ok(),
                                reason: check.err(),
                                override_freeze: a.override_freeze,
                            });
                        }
                        let mut protected = protected.clone();
                        // What a merge commit brings in protected places
                        // must be exactly what the approved commit holds:
                        // otherwise one old approval would cover anything
                        // written into a later merge (RT2-C07).
                        let merged = self.snapshot(&id, v)?;
                        let approved = self.snapshot(theirs, v)?;
                        if let Some(p) = protected
                            .iter()
                            .find(|p| merged.get(*p) != approved.get(*p))
                        {
                            item.ok = false;
                            item.problem = Some(format!(
                                "the merge commit changes {p} to something other than what was approved"
                            ));
                        }
                        // Checks: the result for the merged commit stands
                        // for the merge only when the two are the same
                        // files. Otherwise the merge needs its own result
                        // (RT2-C08).
                        let judged = if merged == approved {
                            theirs.as_str()
                        } else {
                            id.as_str()
                        };
                        let mut audits_after: Option<u64> = None;
                        // Blocking findings in the merge commit's own
                        // record are in lines its conflict resolution
                        // wrote, which `theirs` does not hold: only an
                        // approval of the merge commit itself, given after
                        // them, covers those (R81-3).
                        let mut own_blocked: Vec<String> = Vec::new();
                        let mut own_after: Option<u64> = None;
                        // Where each record's audits must have started
                        // (R81-5): where that commit starts on the branch.
                        let theirs_start = self.merge_base(p1, theirs)?;
                        let judged_start = if judged == theirs {
                            theirs_start.clone()
                        } else {
                            self.merge_base(p1, judged)?
                        };
                        if gov.needs_record() {
                            // Edited tests whose originals fail still need approval.
                            if judged != theirs {
                                match self.check_status_until(
                                    gov,
                                    theirs,
                                    branch,
                                    theirs_start.as_deref(),
                                    until,
                                )? {
                                    CheckStatus::Passed {
                                        replay_failed,
                                        audit_blocked,
                                        audits_time,
                                    } => {
                                        protected.extend(replay_failed);
                                        protected
                                            .extend(audit_blocked.iter().map(|a| audit_item(a)));
                                        audits_after = audits_after.max(audits_time);
                                    }
                                    // The merge commit's own record audits
                                    // only what its resolution wrote, so
                                    // lines `theirs` brought are audited by
                                    // `theirs`'s record or by nothing
                                    // (R81-4). Its tests may fail alone (the
                                    // merge commit's record re-runs them
                                    // all), but its audits still count.
                                    _ if gov.audits.is_empty() => {}
                                    _ => match self.best_record(
                                        gov,
                                        theirs,
                                        branch,
                                        theirs_start.as_deref(),
                                        until,
                                    )? {
                                        Ok(r) => {
                                            let blocked = r.blocking_audits(gov);
                                            if !blocked.is_empty() {
                                                audits_after = audits_after.max(Some(r.time));
                                            }
                                            protected.extend(blocked.iter().map(|a| audit_item(a)));
                                        }
                                        Err(w) => {
                                            item.ok = false;
                                            item.problem = Some(format!(
                                                "the side branch it merges has no audit record, and the merge commit's audits cover only its conflict resolution: {w}. Run `sc verify {} --into {branch}`",
                                                &theirs[..12]
                                            ));
                                        }
                                    },
                                }
                            }
                            match self.check_status_until(
                                gov,
                                judged,
                                branch,
                                judged_start.as_deref(),
                                until,
                            )? {
                                CheckStatus::Passed {
                                    replay_failed,
                                    audit_blocked,
                                    audits_time,
                                } => {
                                    if judged == theirs {
                                        audits_after = audits_after.max(audits_time);
                                    }
                                    let mut said = vec!["passed".to_string()];
                                    if !replay_failed.is_empty() {
                                        said.push("original tests fail (replay)".into());
                                    }
                                    if !audit_blocked.is_empty() {
                                        said.push(format!(
                                            "audits found blocking problems ({})",
                                            audit_blocked.join(", ")
                                        ));
                                    }
                                    item.checks = Some(said.join("; "));
                                    protected.extend(replay_failed);
                                    let items = audit_blocked.iter().map(|a| audit_item(a));
                                    if judged == theirs {
                                        protected.extend(items);
                                    } else {
                                        own_blocked.extend(items);
                                        own_after = audits_time;
                                    }
                                }
                                CheckStatus::Failed(w) | CheckStatus::Missing(w) => {
                                    item.checks = Some(w.clone());
                                    item.ok = false;
                                    item.problem = Some(if judged == theirs {
                                        format!("merged without passing checks: {w}")
                                    } else {
                                        format!(
                                            "both sides brought changes, so the merged result needs its own check result: {w}. Run `sc verify {} --into {branch}`",
                                            &id[..12]
                                        )
                                    });
                                }
                            }
                        }
                        if item.ok {
                            let range = self.range(p1, theirs)?;
                            let mut problem = self
                                .approval_problem(
                                    gov,
                                    branch,
                                    &range,
                                    theirs,
                                    &protected,
                                    day,
                                    audits_after,
                                )?
                                .0;
                            // Confirm a problem with the exact range (#46).
                            if problem.is_some()
                                && let Some(exact) =
                                    self.exact_range_if_different(p1, theirs, &range)?
                            {
                                problem = self
                                    .approval_problem(
                                        gov,
                                        branch,
                                        &exact,
                                        theirs,
                                        &protected,
                                        day,
                                        audits_after,
                                    )?
                                    .0;
                            }
                            if let Some(p) = problem {
                                item.ok = false;
                                item.problem = Some(p);
                            }
                        }
                        if item.ok && !own_blocked.is_empty() {
                            for a in self.approvals(&id)? {
                                let check = a.verify(gov, &self.id, &id, branch);
                                item.approvals.push(ApprovalCheck {
                                    name: a.name.clone(),
                                    valid: check.is_ok(),
                                    reason: check.err(),
                                    override_freeze: a.override_freeze,
                                });
                            }
                            let range = self.range(p1, &id)?;
                            if let Some(p) = self
                                .approval_problem(
                                    gov,
                                    branch,
                                    &range,
                                    &id,
                                    &own_blocked,
                                    day,
                                    own_after,
                                )?
                                .0
                            {
                                item.ok = false;
                                item.problem = Some(format!(
                                    "its conflict resolution wrote lines the audits block, which neither side holds, so no approval of {} covers them: {p}",
                                    &theirs[..12]
                                ));
                            }
                        }
                    }
                    None => {
                        if let Some(f) = gov.frozen(branch, day).filter(|_| !protected_branch) {
                            item.ok = false;
                            item.problem = Some(format!(
                                "committed during a freeze (line {}); {branch} is frozen, so only a merge a person approved with --override-freeze lands",
                                f.line
                            ));
                        } else if gov.needs_record() {
                            item.ok = false;
                            item.problem =
                                Some("committed directly, without the branch's checks".into());
                        } else if !protected.is_empty() {
                            item.ok = false;
                            item.problem = Some(
                                "changed protected paths or weakened tests directly, without an approved merge"
                                    .into(),
                            );
                        } else if let Some(f) = gov.frozen(branch, day) {
                            item.ok = false;
                            item.problem =
                                Some(format!("committed during a freeze (line {})", f.line));
                        }
                    }
                }
                // Evidence may go to outside auditors: private names stay hidden.
                item.protected_changes = changed
                    .iter()
                    .map(|ch| match ch.class {
                        Class::Public => ch.path.clone(),
                        _ => "(private file)".to_string(),
                    })
                    .collect();
            }
        }
        Ok(item)
    }

    /// Change-management evidence for a branch: every change that landed
    /// (first-parent history), who made it, which protected paths it
    /// touched, the approvals and whether they hold, plus the audit chain,
    /// storage health and leak scan. For SOC 2 CC8.1 / ISO 27001 8.32 style
    /// reviews; see docs/governance.md.
    pub fn evidence(&self, branch: &str, since: u64, v: Option<&Vault>) -> Result<Evidence> {
        let head = self.branches()?.get(branch).cloned();
        let mut commits = Vec::new();
        let mut cur = head.clone();
        while let Some(id) = cur {
            let c = self.read_commit(&id)?;
            if c.time < since {
                break;
            }
            let p1 = c.parents.first().cloned();
            let item = self.judge(branch, &id, &c, v, None)?;
            commits.push(item);
            cur = p1;
        }
        let gov = self.branch_rules(branch, head.as_deref(), v)?;
        let summary = EvidenceSummary {
            changes: commits.len(),
            by_agents: commits.iter().filter(|c| c.by.agent.is_some()).count(),
            by_people_only: commits.iter().filter(|c| c.by.agent.is_none()).count(),
            protected_changes: commits
                .iter()
                .filter(|c| !c.protected_changes.is_empty())
                .count(),
            violations: commits.iter().filter(|c| !c.ok).count(),
        };
        let audit = self.audit()?;
        let fsck = self.fsck()?;
        let leaks = self.leaks()?.len();
        Ok(Evidence {
            ok: summary.violations == 0 && audit.ok && fsck.is_empty() && leaks == 0,
            generated: now(),
            repository: self.id.clone(),
            branch: branch.to_string(),
            head,
            protected: gov.is_protected_branch(branch),
            governance_hash: gov.hash.clone(),
            approvers: gov.approver_names(),
            summary,
            audit,
            storage_problems: fsck,
            leaked_secrets: leaks,
            commits,
        })
    }
}

/// Result of [`Repo::audit`].
#[derive(Debug, Clone, Serialize)]
pub struct Audit {
    /// Chain intact.
    pub ok: bool,
    /// Entries read.
    pub entries: usize,
    /// Hash of the last entry: write it down (or into a ticket) and a later
    /// audit can show nothing before it changed.
    pub tip: String,
    /// What is wrong.
    pub problems: Vec<String>,
}

/// One approval as checked for evidence.
#[derive(Debug, Clone, Serialize)]
pub struct ApprovalCheck {
    /// Approver.
    pub name: String,
    /// Signature valid against the governance of the time.
    pub valid: bool,
    /// Why not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Let the change through a freeze.
    pub override_freeze: bool,
}

/// One landed change, as checked for evidence.
#[derive(Debug, Clone, Serialize)]
pub struct EvidenceCommit {
    /// Commit id.
    pub id: String,
    /// Time.
    pub time: u64,
    /// Who.
    pub by: By,
    /// Message.
    pub message: String,
    /// initial, commit or merge.
    pub kind: &'static str,
    /// Protected paths it changed.
    pub protected_changes: Vec<String>,
    /// Approvals found for it.
    pub approvals: Vec<ApprovalCheck>,
    /// The state of its checks, when the branch requires them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checks: Option<String>,
    /// Followed the rules.
    pub ok: bool,
    /// Which rule it broke.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// Totals for [`Evidence`].
#[derive(Debug, Clone, Serialize)]
pub struct EvidenceSummary {
    /// Changes that landed.
    pub changes: usize,
    /// Made by an agent.
    pub by_agents: usize,
    /// Made by people with no agent.
    pub by_people_only: usize,
    /// Touched protected paths.
    pub protected_changes: usize,
    /// Broke a rule.
    pub violations: usize,
}

/// Change-management evidence for one branch.
#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    /// No violations, audit chain intact, storage healthy, no leaks.
    pub ok: bool,
    /// When generated.
    pub generated: u64,
    /// Repository id.
    pub repository: String,
    /// Branch.
    pub branch: String,
    /// Its commit.
    pub head: Option<String>,
    /// Whether it is protected now.
    pub protected: bool,
    /// BLAKE3 of the governance file in force at the head.
    pub governance_hash: String,
    /// Approvers listed now.
    pub approvers: Vec<String>,
    /// Totals.
    pub summary: EvidenceSummary,
    /// Journal chain check.
    pub audit: Audit,
    /// `sc fsck` problems.
    pub storage_problems: Vec<String>,
    /// Public files in history with secrets.
    pub leaked_secrets: usize,
    /// Every landed change, newest first.
    pub commits: Vec<EvidenceCommit>,
}

/// A secret found in a public file somewhere in history.
#[derive(Debug, Clone, Serialize)]
pub struct Leak {
    /// First commit (newest first walk) found holding it.
    pub commit: String,
    /// Path.
    pub path: String,
    /// What was found (never the value): the first
    /// [`crate::scan::MAX_FINDINGS`].
    pub findings: Vec<crate::scan::Finding>,
    /// How many more there were.
    pub more: usize,
}

/// What a push, pull or clone did.
#[derive(Debug, Clone, Serialize)]
pub struct SyncResult {
    /// Branch.
    pub branch: String,
    /// `up-to-date`, `pushed`, `pulled`, `created` or `diverged`; for a
    /// land, `fast-forward` or `landed`.
    pub outcome: &'static str,
    /// The branch's commit after the operation.
    pub tip: Option<String>,
    /// Commits transferred.
    pub commits: usize,
    /// Objects transferred (commits, trees, files).
    pub objects: usize,
    /// Private files or manifests copied between vaults.
    pub private: usize,
    /// Commits whose private files could not be copied (no vault on one side).
    pub private_skipped: usize,
    /// Approvals and check results that came along and found no place there:
    /// a commit has so many for keys that no rules list.
    #[serde(default, skip_serializing_if = "none")]
    pub no_place: usize,
    /// Why this person cannot read some private files that came, if so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked: Option<String>,
    /// What people should know: who can read the repository's private files
    /// now, and who did that; whose yes to making files public a push brought.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// How many commits with somebody else's yes a push names.
pub(crate) const MOST_NAMED: usize = 20;

/// What a push says of the commits that brought somebody else's yes
/// ([`JournalEntry::yes_brought`]). A host may have sent these.
pub(crate) fn yes_notes(all: &[String]) -> Vec<String> {
    let mut out: Vec<String> = (all.iter().take(MOST_NAMED))
        .map(|one| {
            let one = crate::access::clean_line(one);
            format!("this brings another's yes to making files public: commit {one}")
        })
        .collect();
    if all.len() > MOST_NAMED {
        out.push("and more of those: `sc journal` there names them".into());
    }
    out
}

fn none(n: &usize) -> bool {
    *n == 0
}

/// What [`Repo::verify`] returns.
#[derive(Debug, Clone, Serialize)]
pub struct Verified {
    /// The stored (and, with a runner key, signed) record.
    pub record: CheckRecord,
    /// The files [`CheckRecord::restored`] counts, by name, private ones too.
    /// Not stored: they stay here.
    pub restored: Vec<String>,
    /// The end of what each check printed. Not stored: it stays here.
    pub output: Vec<(String, String)>,
    /// The audits in full, findings included. Not stored: the record
    /// keeps how many findings at each severity.
    pub audits: Option<AuditReport>,
}

/// What [`Repo::run_audits`] returns.
#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    /// The commit audited.
    pub commit: String,
    /// The branch whose rules named the audits.
    pub into: String,
    /// Where the change started (the common ancestor with `into`).
    pub base: Option<String>,
    /// How many paths the change touched (that the audits could see).
    pub changed: usize,
    /// Private files left out because no vault was given.
    pub private_skipped: usize,
    /// Findings that reach their audit's block level, over all audits.
    pub blocking: usize,
    /// Each audit, in rules order.
    pub audits: Vec<audit::AuditRun>,
}

/// One run of audits: which rules, the copy they read and what they are
/// told. `sc audits` and `sc verify` audit a stored commit; a merge commit
/// audits what its conflict resolution wrote before it lands (R81-1).
struct AuditJob<'a> {
    rules: Vec<&'a audit::AuditRule>,
    /// Writes the audited copy into an empty directory.
    write_copy: &'a dyn Fn(&Path) -> Result<()>,
    /// The target branch, where a command audit runs from.
    tools_snap: &'a Snapshot,
    commit: &'a str,
    into: &'a str,
    base: Option<&'a str>,
    changes: &'a [audit::ChangedPath],
    base_file: &'a dyn Fn(&str) -> Option<Vec<u8>>,
    checks: &'a [(String, String)],
    is_test_side: &'a dyn Fn(&str) -> bool,
    fresh_copy: &'a dyn Fn() -> std::io::Result<Scratch>,
}

/// Test-integrity findings under each rules file's own `tests` lines, put
/// together: naming more files as tests can also hide a finding (a deleted
/// test "moved" to a listed place), so a branch's lines never hide one of
/// `main`'s (issue #44).
fn test_findings(gov: &Governance, changes: &[LazyChange]) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for g in gov.files() {
        for f in integrity::analyze_lazy(changes, &|p| g.is_listed_test(p)) {
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
    out
}

/// What a mutation red team never breaks: tests, test data, check
/// settings and scripts, held-out tests.
fn test_side(gov: &Governance, p: &str) -> bool {
    audit::is_test_code(p)
        || gov.is_listed_test(p)
        || integrity::is_check_config(p)
        || gov.is_check_script(p)
        || gov.is_holdout(p)
}

/// What to put back to run the checks as they were before a change from
/// `old` to `new`:
/// - existing tests, test data, runner and CI settings, and any script a
///   check command names, go back to their old contents;
/// - files the change added among the tests are taken out, because a new
///   helper there can switch the old tests off (RT2-C05).
///
/// Held-out tests are not among them: they come from elsewhere.
fn originals(gov: &Governance, old: &Snapshot, new: &Snapshot) -> Vec<(String, Option<Entry>)> {
    let among_tests = |p: &str| integrity::is_test_path(p) || gov.is_listed_test(p);
    let test_side =
        |p: &str| among_tests(p) || integrity::is_check_config(p) || gov.is_check_script(p);
    let was = old
        .iter()
        .filter(|(p, e)| test_side(p) && new.get(*p) != Some(e))
        .map(|(p, e)| (p.clone(), Some(e.clone())));
    let added = new
        .keys()
        .filter(|p| !old.contains_key(*p) && among_tests(p))
        .map(|p| (p.clone(), None));
    let mut all: Vec<_> = was.chain(added).collect();
    all.retain(|(p, _)| !gov.is_holdout(p));
    all.sort_by(|a, b| a.0.cmp(&b.0));
    all
}

/// Both sides' contents of a path, one after the other, as the "before"
/// of a merge's conflict resolution: only lines neither side had count
/// as the resolution's own.
fn both_sides(ours: Option<Vec<u8>>, theirs: Option<Vec<u8>>) -> Option<Vec<u8>> {
    match (ours, theirs) {
        (None, None) => None,
        (ours, theirs) => {
            let mut both = ours.unwrap_or_default();
            both.push(b'\n');
            both.extend(theirs.unwrap_or_default());
            Some(both)
        }
    }
}

/// A result from the future would decide until that time comes, whatever is
/// found in between (T212). A clock may be a minute ahead.
fn results_count_until() -> u64 {
    now().saturating_add(60)
}

/// `names` as others may read them: those of private files as one
/// [`gov::PRIVATE_FILE`] together.
fn public_names(names: &[String], public: impl Fn(&String) -> bool) -> Vec<String> {
    let mut out: Vec<String> = names.iter().filter(|p| public(p)).cloned().collect();
    if out.len() < names.len() {
        out.push(gov::PRIVATE_FILE.into());
    }
    out
}

/// How an audit with blocking findings is listed among the things a
/// person must approve. A path with the same name would only need the
/// same approval.
fn audit_item(name: &str) -> String {
    format!("audit {name} (blocking findings)")
}

/// Whether a commit's checks allow it into a branch.
enum CheckStatus {
    /// Passed; `replay_failed` lists edited tests whose originals fail on
    /// the new code, `audit_blocked` the audits with blocking findings.
    /// `audits_time` is when the deciding record was made, when its audits
    /// block: only approvals given then or later cover them (RT VA-17).
    Passed {
        replay_failed: Vec<String>,
        audit_blocked: Vec<String>,
        audits_time: Option<u64>,
    },
    /// A valid record says a check failed.
    Failed(String),
    /// No acceptable record.
    Missing(String),
}

/// A new directory in the system's temporary folder, readable only by its
/// owner: with a vault it can hold private files in plaintext (RT AU-10).
///
/// It is in the person's own folder: an agent's sandbox often lets it write
/// in the system's temporary one, where it could change what is in here (the
/// settings git acts on) while a command works with it.
pub(crate) fn scratch_dir(what: &str) -> Result<PathBuf> {
    if let Ok(home) = crate::access::home() {
        let d = home.join("tmp");
        let _ = fs::create_dir_all(&d);
        sweep(&d, |p| fs::remove_dir_all(p));
        if let Ok(d) = scratch_in(&d, what) {
            return Ok(d);
        }
    }
    scratch_in(&std::env::temp_dir(), what)
}

fn scratch_in(at: &Path, what: &str) -> Result<PathBuf> {
    let d = at.join(format!("sc-{what}-{}", random_hex(8)?));
    owner_dir(&d)?;
    Ok(d)
}

/// Makes a new directory that only its owner can open.
pub(crate) fn owner_dir(d: &Path) -> io::Result<()> {
    stream::private_dir().create(d)
}

fn last_line(s: &str) -> &str {
    s.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
}

/// Shows `drop` what is in the person's folder `all` for over a week. What
/// killed commands left there, nobody else empties, unlike the system's own
/// temporary folder.
fn sweep<T>(all: &Path, drop: impl Fn(&Path) -> T) {
    let old = |m: fs::Metadata| {
        let age = m.modified().ok().and_then(|t| t.elapsed().ok());
        age.is_some_and(|a| a.as_secs() > 7 * 86_400)
    };
    for e in fs::read_dir(all).into_iter().flatten().flatten() {
        if e.metadata().is_ok_and(old) {
            drop(&e.path());
        }
    }
}

/// Puts the files of [`originals`] in `snap` again, and takes out those that
/// were not there.
fn turn_back(snap: &mut Snapshot, files: Vec<(String, Option<Entry>)>) {
    let mut was = Vec::new();
    for (p, old) in files {
        match old {
            Some(old) => was.push((p, old)),
            None => drop(snap.remove(&p)),
        }
    }
    put_over(snap, was);
}

/// Puts `files` in a snapshot, in place of all that is in their way: a file
/// where one of their folders was, what is in a folder where one of them was,
/// and the same name in another case, which on Windows and macOS is the same
/// file: whichever was written last would stand.
fn put_over(snap: &mut Snapshot, files: Vec<(String, Entry)>) {
    fn above(p: &str) -> impl Iterator<Item = &str> {
        p.match_indices('/').map(|(i, _)| &p[..i])
    }
    let names: HashSet<String> = files.iter().map(|(p, _)| fold_name(p)).collect();
    let folders: HashSet<&str> = names.iter().flat_map(|p| above(p)).collect();
    snap.retain(|p, _| {
        let p = fold_name(p);
        !names.contains(&p) && !folders.contains(&*p) && !above(&p).any(|d| names.contains(d))
    });
    snap.extend(files);
}

/// Opens the folder of a copy again: the check before may have shut it.
/// Where the next one then could not start, that would look like a fault of
/// this computer, and stop the line for everybody.
pub(crate) fn reopen(_dir: &Path) {
    #[cfg(unix)]
    if fs::symlink_metadata(_dir).is_ok_and(|m| m.is_dir()) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(_dir, fs::Permissions::from_mode(0o700));
    }
}

/// Runs each check command in `dir` through the system shell.
fn run_checks(dir: &Path, checks: &[(String, String)]) -> Vec<CheckRun> {
    checks
        .iter()
        .map(|(name, command)| {
            reopen(dir);
            let mut c = crate::started::shell(command);
            c.current_dir(dir);
            let t = std::time::Instant::now();
            let out = c.output();
            let ms = t.elapsed().as_millis() as u64;
            match out {
                Ok(o) => {
                    let mut all = o.stdout;
                    all.extend_from_slice(&o.stderr);
                    let text = String::from_utf8_lossy(&all);
                    let tail: String = text
                        .chars()
                        .rev()
                        .take(2000)
                        .collect::<Vec<char>>()
                        .into_iter()
                        .rev()
                        .filter(|c| !c.is_control() || *c == '\n')
                        .collect();
                    CheckRun {
                        name: name.clone(),
                        command: command.clone(),
                        ok: o.status.success(),
                        exit: o.status.code(),
                        ms,
                        output_hash: content_hash(&all),
                        tail,
                    }
                }
                Err(e) => CheckRun {
                    name: name.clone(),
                    command: command.clone(),
                    ok: false,
                    exit: None,
                    ms,
                    output_hash: content_hash(b""),
                    tail: format!("could not start: {e}"),
                },
            }
        })
        .collect()
}

/// Said at the end of what a check printed that something else ended.
const KILLED: &str = "it was killed, as the system does when memory runs out";

/// What ran out on this computer, when that is what the error says: no fault
/// of what was being done.
fn out_of(e: &io::Error) -> Option<&'static str> {
    use io::ErrorKind::*;
    let windows = |codes: &[i32]| cfg!(windows) && codes.contains(&e.raw_os_error().unwrap_or(0));
    #[cfg(unix)]
    let files = matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE));
    #[cfg(not(unix))]
    let files = windows(&[4]);
    // A disk that fails, or one on the network that is away.
    #[cfg(unix)]
    let broken = matches!(e.raw_os_error(), Some(libc::EIO));
    #[cfg(not(unix))]
    let broken = windows(&[21, 23, 53, 55, 59, 64, 121, 1117]);
    Some(match e.kind() {
        StorageFull | QuotaExceeded => "the disk is full",
        // (Windows: not enough storage for this, and no page file left.)
        OutOfMemory => "there is no memory left",
        _ if windows(&[14, 1450, 1455]) => "there is no memory left",
        // What starting a program says when there are too many.
        WouldBlock => "no more programs can be started",
        ReadOnlyFilesystem => "the disk can only be read",
        StaleNetworkFileHandle | TimedOut => "a disk does not answer",
        _ if broken => "a disk does not answer",
        _ if files => "too many files are open",
        _ => return None,
    })
}

/// `what` could not be started, and what is tested is not the cause.
fn no_start(what: &str, e: io::Error) -> RepoError {
    match out_of(&e) {
        Some(_) => e.into(),
        None => RepoError::Computer(format!("{what} could not be started on this computer: {e}")),
    }
}

/// An error when there is hardly any room left where checks work: in `dir`,
/// or for temporary files.
fn room_left(dir: &Path) -> Result<()> {
    const ROOM: usize = 16;
    for d in [dir, &std::env::temp_dir()] {
        let at = d.join(format!("sc-room-{}", random_hex(8)?));
        let some = vec![0; 1 << 20];
        let r =
            fs::File::create(&at).and_then(|mut f| (0..ROOM).try_for_each(|_| f.write_all(&some)));
        let _ = fs::remove_file(&at);
        match r {
            Err(e) if out_of(&e).is_some() => return Err(e.into()),
            _ => {}
        }
    }
    Ok(())
}

/// How many programs Linux ended since it started because memory ran out.
fn out_of_memory_kills() -> u64 {
    #[cfg(test)]
    if let Some(at) = OOM_KILLS.with_borrow(Clone::clone) {
        return fs::read_to_string(at).unwrap().trim().parse().unwrap();
    }
    if !cfg!(target_os = "linux") {
        return 0;
    }
    let all = fs::read_to_string("/proc/vmstat").unwrap_or_default();
    let n = all.lines().find_map(|l| l.strip_prefix("oom_kill "));
    n.and_then(|n| n.trim().parse().ok()).unwrap_or(0)
}

#[cfg(test)]
thread_local! {
    /// For tests: a file with the number of programs ended for want of memory.
    static OOM_KILLS: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// [`run_checks`] with a time limit on each check, and an end to all of them
/// when `limits.stop` is set (then an error: checks cut short say nothing
/// about the commit). A check over its time limit has failed.
fn run_checks_within(
    copy: &Scratch,
    checks: &[(String, String)],
    limits: &CheckLimits,
) -> Result<Vec<CheckRun>> {
    let out_dir = scratch_in(&limits.scratch, "output")?;
    let out = out_dir.join("output.txt");
    let run = |(name, command): &(String, String)| -> Result<CheckRun> {
        if limits.stop.load(Relaxed) {
            return Err(RepoError::Stopped);
        }
        (limits.started)(name);
        reopen(&copy.at);
        let t = std::time::Instant::now();
        let before = out_of_memory_kills();
        let ended = audit::run_check(command, copy, limits.each, &limits.stop, &out);
        let ms = t.elapsed().as_millis() as u64;
        if limits.stop.load(Relaxed) {
            return Err(RepoError::Stopped);
        }
        let (ended, missing) = match ended {
            Ok(e) => (Ok(e.status), e.missing),
            Err(e) => (Err(e), vec![]),
        };
        let (status, said) = match ended {
            Ok(Some(s)) => (Some(s), None),
            Ok(None) => (
                None,
                Some(match fs::metadata(&out) {
                    Ok(m) if m.len() > audit::MOST_SAID => {
                        format!(
                            "stopped: it printed more than {} MiB",
                            audit::MOST_SAID >> 20
                        )
                    }
                    _ => format!(
                        "stopped: it was still running after {} minute(s)",
                        limits.each.as_secs().div_ceil(60)
                    ),
                }),
            ),
            // The one before it removed the folder.
            Err(e) if !copy.at.is_dir() => (None, Some(format!("could not start: {e}"))),
            Err(e) => return Err(no_start(&format!("the check {name}"), e)),
        };
        let passed = status.is_some_and(|s| s.success());
        // Then its failure says nothing about what it tested.
        if !passed {
            limits.still_fit(&out_dir)?;
        }
        let (output_hash, mut tail) = output_end(&out)?;
        // The check itself, or something it started: a compiler, whose end
        // the check only reports as a failure.
        let was = status.is_some_and(|s| match s.code() {
            Some(c) => cfg!(unix) && c == 128 + 9,
            None => true,
        });
        let killed = was || !passed && out_of_memory_kills() > before;
        if let Some(said) = said.or(killed.then(|| KILLED.to_string())) {
            tail = format!("{tail}\n{said}").trim_start().to_string();
        }
        for m in missing {
            tail = format!("{}\n{m}", tail.trim_end());
        }
        Ok(CheckRun {
            name: name.clone(),
            command: command.clone(),
            ok: passed,
            exit: status.and_then(|s| s.code()),
            ms,
            output_hash,
            tail,
        })
    };
    let r: Result<Vec<CheckRun>> = checks.iter().map(run).collect();
    let _ = fs::remove_dir_all(&out_dir);
    if let Ok(runs) = &r {
        let bad = runs.iter().find(|c| !c.ok);
        *limits.last.lock().expect("last run") = Some(LastRun {
            checks: checks.to_vec(),
            failed: bad.map(|c| (c.name.clone(), c.tail.clone())),
        });
    }
    r
}

/// The hash of what a check printed until now (something it left running
/// may still be printing), and its last 64 KiB as they are.
fn output_end(p: &Path) -> Result<(String, String)> {
    use io::Seek;
    let mut f = match fs::File::open(p) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok((content_hash(b""), String::new()));
        }
        Err(e) => return Err(e.into()),
    };
    let mut h = blake3::Hasher::new();
    let len = f.metadata()?.len();
    h.update_reader(io::Read::take(&mut f, len))?;
    f.seek(io::SeekFrom::Start(len.saturating_sub(64 << 10)))?;
    let mut end = Vec::new();
    f.take(64 << 10).read_to_end(&mut end)?;
    Ok((
        crypto::hex(h.finalize().as_bytes()),
        String::from_utf8_lossy(&end).into_owned(),
    ))
}

/// One line for people about a conflict.
fn conflict_line(c: &Conflict) -> String {
    match c.kind.as_str() {
        "text" => c.path.clone(),
        _ => format!("{} ({})", c.path, c.hint),
    }
}

/// Files `side` moved since `base`: a path that is gone whose exact
/// contents now sit at one new path (and nowhere else new), or, whatever its
/// contents, one that differs from it only in case or Unicode form.
fn moves(
    base: &Snapshot,
    side: &Snapshot,
    weighty: &dyn Fn(&Entry) -> bool,
) -> BTreeMap<String, String> {
    let key = |e: &'_ Entry| -> (bool, String) { (e.class == Class::Public, e.key.clone()) };
    let mut out = BTreeMap::new();
    let mut folded: HashMap<String, &String> = HashMap::new();
    if base.keys().any(|p| !side.contains_key(p)) {
        let new = side.keys().filter(|p| !base.contains_key(*p));
        folded.extend(new.map(|p| (fold_name(p), p)));
    }
    if !folded.is_empty() {
        for p in base.keys().filter(|p| !side.contains_key(*p)) {
            if let Some(to) = folded.get(&fold_name(p)) {
                out.insert(p.clone(), (*to).clone());
            }
        }
    }
    let respelled: HashSet<&String> = out.values().collect();
    let mut gone: std::collections::HashMap<(bool, String), Vec<&String>> = Default::default();
    for (p, e) in base {
        if !side.contains_key(p) && !out.contains_key(p) && weighty(e) {
            gone.entry(key(e)).or_default().push(p);
        }
    }
    let mut new: std::collections::HashMap<(bool, String), Vec<&String>> = Default::default();
    for (p, e) in side {
        if !base.contains_key(p) && !respelled.contains(p) {
            new.entry(key(e)).or_default().push(p);
        }
    }
    for (e, from) in gone {
        if let (1, Some(to)) = (from.len(), new.get(&e))
            && to.len() == 1
        {
            out.insert(from[0].clone(), to[0].clone());
        }
    }
    out
}

/// Checks that a set of file paths can all be checked out together (each
/// path on its own is [`check_stored_path`]'s job): no two differ only in case, and no path is inside another
/// that is a file (RT2-X01; `x.txt` sorts between `x` and `x/y`, so `/` is
/// sorted first). With `fold_dirs`, a file and a directory that differ only
/// in case (`X` and `x/y`) are refused too: that is for new commits, which
/// must work on Windows and macOS. Reading history leaves it off, so a tree
/// an older build accepted stays readable.
pub(crate) fn check_checkout_paths<'a>(
    what: &str,
    paths: impl IntoIterator<Item = &'a String>,
    fold_dirs: bool,
) -> std::result::Result<(), String> {
    let paths: Vec<&String> = paths.into_iter().collect();
    match fold_dirs && go_together(&paths) {
        true => Ok(()),
        false => check_together(what, &paths, fold_dirs),
    }
}

/// [`check_checkout_paths`], with words for what is wrong.
fn check_together(
    what: &str,
    paths: &[&String],
    fold_dirs: bool,
) -> std::result::Result<(), String> {
    // New commits also fold Unicode normalisation (macOS treats NFC and NFD
    // spellings of `café` as one name, RA-5). Reading history keeps the old
    // case-only fold so trees an older build accepted stay readable.
    let fold = |s: &str| {
        if fold_dirs {
            fold_name(s)
        } else {
            s.to_lowercase()
        }
    };
    let mut folded: HashSet<String> = HashSet::with_capacity(paths.len());
    for p in paths {
        // Characters Windows cannot use in a name: a tree holding one cannot
        // be checked out there. New data only, like the folds above.
        if fold_dirs && p.contains(WINDOWS_FORBIDDEN) {
            return Err(format!(
                "{what}: {p:?} has a character Windows cannot use in a file name ({})",
                WINDOWS_FORBIDDEN.iter().collect::<String>()
            ));
        }
        if fold_dirs && p.split('/').any(superscript_device) {
            return Err(format!(
                "{what}: {p:?} uses a name Windows reserves for a device (COM or LPT with a superscript digit)"
            ));
        }
        if !folded.insert(fold(p)) {
            return Err(format!(
                "{what}: two paths differ only in case or Unicode form ({p:?})"
            ));
        }
    }
    // Sorted with `/` before every other character, what is inside a name
    // comes right after it. So neighbours tell, in one pass: looking up every
    // folder above every path takes time that grows with the square of the
    // depth (RV96-15).
    let mut spellings: Vec<Vec<(String, &String)>> =
        vec![paths.iter().map(|p| ((*p).clone(), *p)).collect()];
    if fold_dirs {
        spellings.push(paths.iter().map(|p| (fold(p), *p)).collect());
    }
    for mut list in spellings {
        let key = |c: u8| if c == b'/' { 0 } else { c };
        list.sort_unstable_by(|a, b| a.0.bytes().map(key).cmp(b.0.bytes().map(key)));
        for w in list.windows(2) {
            let ((file, _), (inside, p)) = (&w[0], &w[1]);
            if inside
                .strip_prefix(file.as_str())
                .is_some_and(|r| r.starts_with('/'))
            {
                // Counted in folders, not characters: folding can change a
                // string's length (RA-3, RA-4).
                let i = p
                    .match_indices('/')
                    .nth(file.matches('/').count())
                    .map_or(p.len(), |(i, _)| i);
                return Err(format!(
                    "{what}: {p:?} is inside {:?}, which is also a file",
                    &p[..i]
                ));
            }
        }
    }
    Ok(())
}

/// Whether [`check_checkout_paths`] surely finds nothing in new paths. One
/// sort tells it, which takes no time where they come in order; what is wrong
/// is for the long way to say.
fn go_together(paths: &[&String]) -> bool {
    // As a string to sort: `/` before every other character.
    let key = |s: &str| {
        let (mut k, mut from) = (s.as_bytes().to_vec(), 0);
        while let Some(i) = s[from..].find('/') {
            k[from + i] = 0;
            from += i + 1;
        }
        k
    };
    let apart = |mut all: Vec<Vec<u8>>| {
        all.sort();
        all.windows(2).all(|w| {
            let (a, b) = (&w[0], &w[1]);
            // Equal, or `b` is inside `a`.
            !(b.get(a.len()).is_none_or(|c| *c == 0) && b.starts_with(a))
        })
    };
    let mut folds = Vec::with_capacity(paths.len());
    let mut same = true;
    for p in paths {
        let b = p.as_bytes();
        if WINDOWS_FORBIDDEN.iter().any(|c| b.contains(&(*c as u8)))
            || (!p.is_ascii() && p.split('/').any(superscript_device))
        {
            return false;
        }
        let f = fold_name(p);
        same &= f == **p;
        folds.push(key(&f));
    }
    apart(folds) && (same || apart(paths.iter().map(|p| key(p)).collect()))
}

/// [`check_checkout_paths`] for a tree that replaces the trees in
/// `befores` (none: a new tree, checked whole). A path no old tree has is
/// judged on its own, and every clash in the new tree (a case or Unicode
/// twin, a file where another path needs a directory) is refused unless one
/// single old tree already held both of its paths: names an older build
/// accepted stay pushable (RN2-2, RN2-3), and a merge of two trees cannot
/// make a clash neither had (review 3 of #43). A single old tree and no new
/// path: nothing to check.
fn check_tree_against<V, W>(
    what: &str,
    new: &BTreeMap<String, V>,
    befores: &[&BTreeMap<String, W>],
) -> std::result::Result<(), String> {
    if befores.is_empty() {
        return check_checkout_paths(what, new.keys(), true);
    }
    let old = |p: &String| befores.iter().any(|b| b.contains_key(p));
    let added: Vec<&String> = new.keys().filter(|p| !old(p)).collect();
    if added.is_empty() && befores.len() == 1 {
        return Ok(());
    }
    check_checkout_paths(what, added.iter().copied(), true)?;
    let together = |a: &String, b: &String| {
        befores
            .iter()
            .any(|t| t.contains_key(a) && t.contains_key(b))
    };
    let mut by_fold: std::collections::HashMap<String, Vec<&String>> =
        std::collections::HashMap::new();
    for p in new.keys() {
        by_fold.entry(fold_name(p)).or_default().push(p);
    }
    for group in by_fold.values().filter(|g| g.len() > 1) {
        if !group.iter().all(|a| group.iter().all(|b| together(a, b))) {
            return Err(format!(
                "{what}: two paths differ only in case or Unicode form ({:?})",
                group[0]
            ));
        }
    }
    for p in new.keys() {
        for (i, _) in p.match_indices('/') {
            if let Some(files) = by_fold.get(&fold_name(&p[..i])) {
                for f in files {
                    if !together(p, f) {
                        return Err(format!(
                            "{what}: {p:?} is inside {:?}, which is also a file",
                            &p[..i]
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Shows `f` all that [`check_tree_against`] would refuse in `new` if no older
/// tree had it, until it fails: the path or the two paths, and how to say it.
/// One tree that had both makes a clash an old one.
fn each_clash<V>(
    new: &BTreeMap<String, V>,
    mut f: impl FnMut(&[&String], &dyn Fn(&str) -> String) -> Result<()>,
) -> Result<()> {
    let mut by_fold: HashMap<String, Vec<&String>> = HashMap::new();
    for p in new.keys() {
        if check_checkout_paths("", [p], true).is_err() {
            f(&[p], &|what| {
                check_checkout_paths(what, [p], true)
                    .err()
                    .unwrap_or_default()
            })?;
        }
        by_fold.entry(fold_name(p)).or_default().push(p);
    }
    for p in new.keys() {
        for t in by_fold[&fold_name(p)].iter().filter(|t| **t > p) {
            f(&[p, t], &|what| {
                format!("{what}: two paths differ only in case or Unicode form ({p:?})")
            })?;
        }
        for (i, _) in p.match_indices('/') {
            for file in by_fold.get(&fold_name(&p[..i])).into_iter().flatten() {
                f(&[p, file], &|what| {
                    let at = &p[..i];
                    format!("{what}: {p:?} is inside {at:?}, which is also a file")
                })?;
            }
        }
    }
    Ok(())
}

/// Characters a Windows file name cannot contain, beyond those every stored
/// path refuses (`\\`, `:`, controls). Refused in new commits, landings and
/// imports, so a tree made on one OS checks out on every OS (design.md).
const WINDOWS_FORBIDDEN: [char; 6] = ['"', '<', '>', '|', '?', '*'];

/// `COM¹`-`COM³` and `LPT¹`-`LPT³`, with or without an extension: Windows
/// reserves them like `COM1` (Microsoft, "Naming Files, Paths, and
/// Namespaces"). [`bad_component`] knows only ASCII digits and also guards
/// reading history, so these are refused in new data only.
fn superscript_device(c: &str) -> bool {
    if c.is_ascii() {
        return false;
    }
    let stem = c.split('.').next().unwrap_or("").to_ascii_lowercase();
    ["com", "lpt"].iter().any(|d| {
        ["\u{b9}", "\u{b2}", "\u{b3}"]
            .iter()
            .any(|n| stem == format!("{d}{n}"))
    })
}

/// A name as Windows and macOS compare it, near enough: Unicode NFC, then
/// each character upper-cased and then lower-cased on its own. Two names
/// with the same fold are one file there. Lower case alone keeps apart
/// letters both systems join: final and medial sigma, long s and `s`, the
/// micro sign and mu (RA-5c); going through upper case joins them, and
/// per character so the final-sigma rule of `str::to_lowercase` does not
/// split them again. The step runs twice: capital sharp s `ẞ` only reaches
/// `ß` on the first pass, while `ß` goes to `ss` (RV-8). NFC runs again at
/// the end, because a case change can leave a string NFC would compose
/// (`Ϊ́` lower-cases to `ϊ` plus an accent, which is `ΐ`, RV-9).
pub(crate) fn fold_name(s: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    if s.is_ascii() {
        // The same, for nearly every name there is.
        return s.to_ascii_lowercase();
    }
    s.nfc()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .nfc()
        .collect()
}

/// One of two files that [`same_but_case`] found in what a merge would give.
fn same_name(path: &str) -> Conflict {
    Conflict {
        path: path.into(),
        kind: "same-name".into(),
        pieces: vec![],
        ours_by: vec![],
        theirs_by: vec![],
        hint: "one file with the other on Windows and macOS: rename one of them first".into(),
    }
}

/// Two paths that differ only in case, if there are.
fn same_but_case(s: &Snapshot) -> Option<(&String, &String)> {
    let mut seen: HashMap<String, &String> = HashMap::with_capacity(s.len());
    s.keys()
        .find_map(|p| Some((seen.insert(p.to_lowercase(), p)?, p)))
}

/// Differences from `a` to `b`.
pub fn diff_snapshots(a: &Snapshot, b: &Snapshot) -> Vec<Change> {
    let mut out = Vec::new();
    for (p, eb) in b {
        match a.get(p) {
            None => out.push(Change {
                path: p.clone(),
                change: "added",
                class: eb.class,
            }),
            Some(ea) if ea == eb => {}
            Some(ea) if ea.class != eb.class => out.push(Change {
                path: p.clone(),
                change: "reclassified",
                class: eb.class,
            }),
            Some(_) => out.push(Change {
                path: p.clone(),
                change: "modified",
                class: eb.class,
            }),
        }
    }
    for (p, ea) in a {
        if !b.contains_key(p) {
            out.push(Change {
                path: p.clone(),
                change: "deleted",
                class: ea.class,
            });
        }
    }
    out.sort_by(|x, y| x.path.cmp(&y.path));
    out
}

// ---- sync: push, pull, clone ----
//
// A remote is another repository reachable as a directory (a shared
// drive, a mounted server path, or a folder on this machine). Only what the
// other side lacks is copied, objects are checked against their ids as
// they are read, and a branch moves only after everything it needs is on
// disk. The receiving repository applies its own rules to what arrives.

impl Repo {
    /// Creates a repository with no working tree, to push to and pull from.
    pub fn init_bare(root: &Path, id: Option<&str>) -> Result<Repo> {
        let mut repo = Repo::init(root)?;
        if let Some(id) = id {
            repo.id = id.to_string();
        }
        repo.bare = true;
        let cfg = serde_json::to_vec_pretty(&Config {
            format: FORMAT,
            id: repo.id.clone(),
            bare: true,
        })
        .map_err(|e| RepoError::Corrupt(e.to_string()))?;
        repo.put("config.json", &cfg)?;
        Ok(repo)
    }

    fn adopt(root: &Path, id: &str) -> Result<Repo> {
        let cfg = serde_json::to_vec_pretty(&Config {
            format: FORMAT,
            id: id.to_string(),
            bare: true,
        })
        .map_err(|e| RepoError::Corrupt(e.to_string()))?;
        Repo::inner_of(&root.join(DIR))?.put("config.json", &cfg)?;
        Repo::open(root)
    }

    /// For a host: whoever is refused is told what they can do from where
    /// they are.
    pub fn served(mut self) -> Repo {
        self.served = true;
        self
    }

    /// This repository's id (clones of one repository share it).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The remembered remote directory, if one is set.
    pub fn remote(&self) -> Option<PathBuf> {
        fs::read_to_string(self.dir.join("local").join("remote"))
            .ok()
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| !p.as_os_str().is_empty())
    }

    /// Remembers `path` as the remote to push to and pull from.
    pub fn set_remote(&self, path: &Path) -> Result<()> {
        let abs = fs::canonicalize(path)?;
        let other = Repo::open(&abs)?;
        let empty_bare = other.bare && other.read_refs()?.branches.is_empty();
        if other.id != self.id && !empty_bare {
            return Err(RepoError::Usage(format!(
                "{} is a different repository (its id differs); only clones of one repository sync",
                path.display()
            )));
        }
        fs::write(
            self.dir.join("local").join("remote"),
            abs.to_string_lossy().as_bytes(),
        )?;
        Ok(())
    }

    fn has_object(&self, id: &str) -> bool {
        is_id(id) && self.found_object_path(id).is_file()
    }

    /// Copies into `to` every object `tip` needs that `to` lacks. A commit
    /// or directory `to` already has is taken as complete (its own writes
    /// guarantee that), so the walk stops there. Returns the new commits
    /// (newest first) and the number of objects written.
    fn send_objects(&self, to: &Repo, tip: &str) -> Result<(Vec<String>, usize)> {
        self.send_all_objects(to, &[tip.to_string()])
    }

    /// [`Repo::send_objects`] of many at once.
    fn send_all_objects(&self, to: &Repo, tips: &[String]) -> Result<(Vec<String>, usize)> {
        let Missing {
            mut commits,
            trees,
            blobs,
        } = self.missing_there(to, tips)?;
        // Files first, streamed in parallel (each is checked against its id
        // as it is copied, so memory stays flat whatever their size), and
        // their directories flushed; then directories, each after what is in
        // it; commits last, oldest first. So a commit or directory on disk
        // always has everything beneath it, which is what lets the walk stop
        // early, also after a kill in the middle of this.
        to.copy_blobs_from(self, &blobs)?;
        to.write_batch(&trees)?;
        commits.reverse();
        to.write_in_order(&commits)?;
        commits.reverse();
        let n = blobs.len() + trees.len() + commits.len();
        Ok((commits.into_iter().map(|c| c.0).collect(), n))
    }

    /// Every object `tips` need that `to` lacks. A commit or directory `to`
    /// already has is taken as complete, so the walk stops there.
    fn missing_there(&self, to: &Repo, tips: &[String]) -> Result<Missing> {
        let mut new_commits: Vec<String> = Vec::new();
        let mut raws: HashMap<String, Vec<u8>> = HashMap::new();
        let mut trees: Vec<(String, Vec<u8>)> = Vec::new();
        let mut blobs: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut q: VecDeque<String> = tips.iter().cloned().collect();
        while let Some(id) = q.pop_front() {
            if !seen.insert(id.clone()) || to.has_object(&id) {
                continue;
            }
            let raw = self.get_framed("commit", &id)?;
            let c = self.read_commit(&id)?;
            // Directories and files this commit needs that `to` lacks.
            let mut stack = vec![(c.tree.clone(), 0usize)];
            while let Some((t, depth)) = stack.pop() {
                if !seen.insert(t.clone()) || to.has_object(&t) {
                    continue;
                }
                if depth > MAX_DEPTH {
                    return Err(RepoError::Corrupt(format!("tree {t}: nested too deeply")));
                }
                let node_raw = self.get_framed("tree", &t)?;
                let node = self.read_tree_node(&t)?;
                // Names are checked as each new directory is accepted, so
                // an unsafe path never reaches the other side.
                let flat = depth == 0 && node.dirs.is_empty();
                for (name, b) in &node.files {
                    if flat && name.contains('/') {
                        check_stored_path(name)?;
                    } else if name.contains('/') || bad_name(name) {
                        return Err(RepoError::Corrupt(format!("unsafe name in tree: {name:?}")));
                    }
                    if seen.insert(b.clone()) && !to.has_object(b) {
                        blobs.push(b.clone());
                    }
                }
                for (name, sub) in node.dirs {
                    if name.contains('/') || bad_name(&name) {
                        return Err(RepoError::Corrupt(format!("unsafe name in tree: {name:?}")));
                    }
                    stack.push((sub, depth + 1));
                }
                trees.push((t, node_raw));
            }
            // The whole tree must be one that can be checked out, before
            // any of this commit is accepted (RT2-X01).
            self.check_tree(&c.tree)?;
            q.extend(c.parents.iter().cloned());
            new_commits.push(id.clone());
            raws.insert(id, raw);
        }
        // A commit never comes before one it stands on, whatever way led to
        // which first: what is there after a kill lacks nothing beneath it.
        let commits = self.oldest_first(new_commits)?;
        let whole = |id: String| raws.remove(&id).map(|raw| (id, raw));
        Ok(Missing {
            trees: self.leaves_first(trees)?,
            commits: commits.into_iter().rev().filter_map(whole).collect(),
            blobs,
        })
    }

    /// Orders directories so that each comes after those in it.
    fn leaves_first(&self, trees: Vec<(String, Vec<u8>)>) -> Result<Vec<(String, Vec<u8>)>> {
        let ids: Vec<String> = trees.iter().map(|t| t.0.clone()).collect();
        let mut left: HashMap<String, Vec<u8>> = trees.into_iter().collect();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            // Looked at twice: first what is in it, then itself.
            let mut stack = vec![(id, false)];
            while let Some((id, inner_done)) = stack.pop() {
                if !left.contains_key(&id) {
                    continue;
                }
                if inner_done {
                    out.extend(left.remove(&id).map(|raw| (id, raw)));
                    continue;
                }
                let inner = self.read_tree_node(&id)?;
                stack.push((id, true));
                stack.extend(inner.dirs.values().map(|d| (d.clone(), false)));
            }
        }
        Ok(out)
    }

    /// Writes objects so that each becomes visible only after every one
    /// before it: all are written and flushed under temporary names in
    /// parallel, then renamed into place one by one in the given order.
    fn write_in_order<B: AsRef<[u8]> + Sync>(&self, batch: &[(String, B)]) -> Result<()> {
        // Two files with the same contents are one object: write it once.
        let mut once = HashSet::new();
        let missing: Vec<&(String, B)> = batch
            .iter()
            .filter(|(id, _)| once.insert(id.as_str()) && !self.object_path(id).is_file())
            .collect();
        let objects = self.inner()?.make("objects")?;
        // Each of them once: there are at most 256, and more files than that.
        let mut shards = HashMap::new();
        for (id, _) in &missing {
            if !shards.contains_key(&id[..2]) {
                shards.insert(&id[..2], objects.make(&id[..2])?);
            }
        }
        // A name of its own: two threads of one host can write the same commit
        // at once, and one must not rename what the other is still writing.
        let staged = par_map_min(&missing, 2, |(id, full)| -> io::Result<String> {
            let tmp = temp_name()?;
            let mut f = shards[&id[..2]].create_new(&tmp, false)?;
            f.write_all(full.as_ref())?;
            f.sync_all()?;
            Ok(tmp)
        })
        .into_iter()
        .collect::<io::Result<Vec<_>>>()?;
        let mut named = Ok(());
        for ((id, _), tmp) in missing.iter().zip(staged) {
            let shard = &shards[&id[..2]];
            if named.is_ok() {
                named = shard.rename(&tmp, shard, &id[2..]);
            }
            if named.is_err() {
                let _ = shard.remove_file(&tmp);
            }
        }
        Ok(named?)
    }

    /// Copies the private files of `commits` from one vault to another
    /// (both hold only ciphertext on disk). Returns (copied, commits skipped).
    fn send_private(
        &self,
        commits: &[String],
        from: Option<&Vault>,
        to: Option<&Vault>,
    ) -> Result<(usize, usize)> {
        let mut copied = 0;
        let mut skipped = 0;
        for id in commits {
            let c = self.read_commit(id)?;
            let Some(token) = &c.private else { continue };
            // It may have come encrypted, before the commit.
            if let Some(to) = to
                && to.contains(&manifest_name(&self.id, token))?
            {
                continue;
            }
            let (Some(from), Some(to)) = (from, to) else {
                skipped += 1;
                continue;
            };
            let mname = manifest_name(&self.id, token);
            let mut raw = Vec::new();
            from.get(&mname, &mut raw)?;
            let m: PrivateManifest = serde_json::from_slice(&raw)
                .map_err(|e| RepoError::Corrupt(format!("private manifest: {e}")))?;
            let mut items: Vec<(String, vault::Source)> = Vec::new();
            for h in m.files.values().collect::<BTreeSet<_>>() {
                let name = blob_name(&self.id, h);
                if !to.contains(&name)? {
                    items.push((name, self.private_source(from, h)));
                }
            }
            // The manifest goes in the same index write as its files.
            items.push((mname, vault::Source::Bytes(&raw)));
            to.put_all(&items)?;
            copied += items.len();
        }
        Ok((copied, skipped))
    }

    /// Accepts `tip` as the new commit of `branch`, as the receiving side
    /// of a push. Its objects are already here. This repository applies
    /// its own rules: the branch only moves forward, and on a protected
    /// branch every change that would land must have its approvals and
    /// checks. That makes a shared remote the place where the rules cannot
    /// be skipped by editing a client's files.
    fn receive(&self, branch: &str, tip: &str, by: &By, v: Option<&Vault>) -> Result<&'static str> {
        check_branch_name(branch)?;
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        self.receive_locked(&mut refs, branch, tip, by, v)
    }

    /// [`Repo::receive`] for a caller that already holds the lock.
    fn receive_locked(
        &self,
        refs: &mut Refs,
        branch: &str,
        tip: &str,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<&'static str> {
        self.receive_then(refs, branch, tip, by, v, || Ok(()))
    }

    /// `f`, which moves a branch, as [`Last`] allows it.
    fn at_last(&self, f: impl FnOnce() -> Result<()>) -> Result<()> {
        let Some(last) = &self.last else { return f() };
        let (mut f, mut done) = (Some(f), Ok(()));
        last(&mut || {
            if let Some(f) = f.take() {
                done = f();
            }
        })?;
        done
    }

    /// [`Repo::receive_locked`], which calls `bring` once every rule has said
    /// yes and before the branch moves: until then nothing of it need be here.
    fn receive_then(
        &self,
        refs: &mut Refs,
        branch: &str,
        tip: &str,
        by: &By,
        v: Option<&Vault>,
        bring: impl FnOnce() -> Result<()>,
    ) -> Result<&'static str> {
        let old = refs.branches.get(branch).cloned();
        if old.as_deref() == Some(tip) {
            return Ok("up-to-date");
        }
        if branch == SEALED {
            self.check_sealed(old.as_deref(), tip, by)?;
            bring()?;
            let to = Cleared::sealed(refs, Some(tip), Way::Push);
            self.move_branch(refs, to, by)?;
            return Ok(if old.is_some() { "pushed" } else { "created" });
        }
        self.check_received(refs, branch, old.as_deref(), tip, v)?;
        self.check_brought(self, refs, branch, old.as_deref(), tip, by)?;
        let to = self.may_move(refs, branch, Some(tip), Way::Push, by, v)?;
        if !self.bare && refs.head == branch {
            // The first commit here comes from outside, beside files that
            // are here already.
            let next = self.snapshot_visible(tip, v)?;
            self.hold(Some(&next), None, &|_| false, false, v)?;
        }
        bring()?;
        // Under the lock that whoever gives some out needs to note it.
        self.nothing_given_out()?;
        self.at_last(|| self.move_branch(refs, to, by).map(drop))?;
        Ok(if old.is_some() { "pushed" } else { "created" })
    }

    /// An error when private text was given out here since [`Repo::asked`].
    fn nothing_given_out(&self) -> Result<()> {
        match &self.asked {
            Some(was) if *was != self.held_name()? => Err(RepoError::GivenOut),
            _ => Ok(()),
        }
    }

    /// What this side's rules, and the locks it keeps, say of a push.
    fn check_received(
        &self,
        refs: &Refs,
        branch: &str,
        old: Option<&str>,
        tip: &str,
        v: Option<&Vault>,
    ) -> Result<()> {
        self.check_not_followed(branch)?;
        self.check_received_rules(refs, branch, old, tip, v)?;
        self.check_received_names(refs, old, tip)?;
        if !self.bare && refs.head == branch && old.is_some() {
            return Err(RepoError::Usage(format!(
                "{} has a working tree on {branch}; pushing would leave its files behind. Push to a repository made with `sc init --bare`, or pull from that side instead",
                self.root.display()
            )));
        }
        // File locks live here: commits that change a file someone else
        // has locked are refused on this side too, so a client that skips
        // its own check cannot get around a lock (docs/locks.md).
        self.check_received_locks(refs, old, tip)
    }

    /// Asks `to` the same before anything is sent there: what a refused push
    /// left behind could be read, and nobody would remove it. `to` reads what
    /// it judges from here ([`Repo::land_parcel`] does the same for a host),
    /// and asks again under its lock when all is there.
    fn judged_there(
        &self,
        to: &Repo,
        branch: &str,
        tip: &str,
        v: Option<&Vault>,
        to_vault: Option<&Vault>,
    ) -> Result<()> {
        let refs = to.read_refs()?;
        let old = refs.branches.get(branch).map(String::as_str);
        if branch == SEALED || old == Some(tip) {
            return Ok(());
        }
        let mut judge = Repo::open(&to.root)?;
        judge.also = Some(self.dir.join("objects"));
        let mut new = Vec::new();
        let mut seen = HashSet::new();
        let mut todo = vec![tip.to_string()];
        while let Some(id) = todo.pop() {
            if !to.has_object(&id) && seen.insert(id.clone()) {
                todo.extend(self.parents_of(&id)?);
                new.push(id);
            }
        }
        if !new.iter().any(|id| id == tip) {
            new.push(tip.to_string());
        }
        let places = judge.places_for(self, branch, tip, &new)?;
        judge.brought = Some((self.dir.clone(), std::sync::Arc::new(places)));
        // Private files that `to` will be able to read, this side can now.
        let v = to_vault.and(v.or(to_vault));
        match judge.check_received(&refs, branch, old, tip, v) {
            // Not here, that is: it may be there once they are sent.
            Err(RepoError::NeedVault(_) | RepoError::NotShared(..) | RepoError::Vault(_)) => Ok(()),
            said => said,
        }
    }

    /// Names in the tree a branch moves to must check out on every OS, as
    /// in a new commit (T116). A client that skips its own check (an older
    /// `sc`, T55) could otherwise push `COM¹.txt`, or land it as a
    /// fast-forward (RV-10). Public paths only: private names are not
    /// readable here. A new branch is judged against an existing branch it
    /// extends, as a move of that branch. See [`check_tree_against`] for
    /// history an older build accepted.
    fn check_received_names(&self, refs: &Refs, old: Option<&str>, tip: &str) -> Result<()> {
        let snap = |id: &str| -> Result<std::sync::Arc<Snapshot>> {
            let c = self.read_commit(id)?;
            self.public_snapshot(id, &c)
        };
        let new = snap(tip)?;
        let what = "the remote refuses this tree";
        // Most have no such name at all, and then nothing is compared.
        let Err(why) = check_checkout_paths(what, new.keys(), true) else {
            return Ok(());
        };
        let before = match old {
            Some(o) => {
                return check_tree_against(what, &new, &[&*snap(o)?]).map_err(RepoError::Usage);
            }
            // A new branch (and `land`, which sends its branch as a new one
            // first) is judged against every commit where it left a branch
            // here (reviews of #43): one chosen in branch-name order made the
            // verdict depend on the names.
            None => {
                let tips: Vec<&str> = refs.branches.values().map(String::as_str).collect();
                self.leaves_at(tip, &tips)?
            }
        };
        if before.is_empty() {
            return Err(RepoError::Usage(why));
        }
        // There can be thousands of those, each with all its files: only the
        // paths that clash are looked up, first where the last ones were.
        let mut trees = Vec::new();
        for id in &before {
            trees.push(self.read_commit(id)?.tree);
        }
        each_clash(&new, |paths, why| {
            for n in 0..trees.len() {
                let has = paths.iter().map(|p| self.tree_has(&trees[n], p));
                if has.collect::<Result<Vec<bool>>>()?.into_iter().all(|h| h) {
                    trees.swap(0, n);
                    return Ok(());
                }
            }
            Err(RepoError::Usage(why(what)))
        })
    }

    /// The rules of the receiving side for moving `branch` from `old` to
    /// `tip`: a protected, held or frozen branch takes only what judges
    /// well, and a frozen branch is not created from new commits. Shared by
    /// a push and a Git import, which moves branches the same way.
    fn check_received_rules(
        &self,
        refs: &Refs,
        branch: &str,
        old: Option<&str>,
        tip: &str,
        v: Option<&Vault>,
    ) -> Result<()> {
        self.check_rules_parse(branch, tip, v)?;
        match old {
            // The first branch of an empty repository sets up its rules.
            None if refs.branches.keys().all(|b| b == SEALED) => {}
            None => {
                self.check_new_protected_branch(refs, branch, tip)?;
                // A branch that is frozen today cannot be created from
                // commits nobody approved (RF-6): only from a commit
                // another branch here already has.
                // The freeze is read from the rules of every branch already
                // here as well as from the tip: the pusher wrote the tip's
                // rules and could drop the freeze from them (RF-6b). Not
                // only HEAD's: HEAD can name a branch the remote does not
                // have (RV-1), and a freeze written in any branch's rules
                // binds the new branch (RV-2).
                let today = (now() / 86_400) as i64;
                let line = |at: &str| -> Result<Option<usize>> {
                    let gov = self.branch_rules(branch, Some(at), v)?;
                    Ok(gov.frozen(branch, today).map(|f| f.line))
                };
                let mut freeze = line(tip)?;
                // Every push of a new branch reads this, so it must not cost
                // a whole tree per branch (issue #30): branches with the
                // same rules file are read once, and a branch with no
                // public rules file and no private files has none.
                let mut index = self.rules_index();
                let mut rules_seen: HashSet<String> = HashSet::new();
                for b in refs.branches.values() {
                    if freeze.is_some() {
                        break;
                    }
                    match index.rules_of(self, b)? {
                        RulesAt::Public(blob) if !rules_seen.insert(blob.clone()) => continue,
                        RulesAt::None => continue,
                        // A public rules file is read straight from its blob,
                        // not through the whole tree (RR-12).
                        RulesAt::Public(blob) => {
                            let text = String::from_utf8_lossy(&self.get_object("blob", &blob)?)
                                .into_owned();
                            freeze = Governance::parse(&text)
                                .map_err(|e| RepoError::Usage(e.to_string()))?
                                .frozen(branch, today)
                                .map(|f| f.line);
                        }
                        RulesAt::MaybePrivate => freeze = line(b)?,
                    }
                }
                index.save(self, &refs.branches);
                // Only when frozen: whether the tip is already on a branch
                // here walks every branch's history (issue #30).
                let known = || {
                    let tips: Vec<&str> = refs.branches.values().map(String::as_str).collect();
                    self.is_on_any(&tips, tip)
                };
                if let Some(l) = freeze
                    && !known()?
                {
                    return Err(RepoError::Governance(format!(
                        "the remote refuses to create {branch} from new commits: it is frozen (line {l}). Create it from a commit the remote already has, or after the freeze"
                    )));
                }
            }
            Some(old) => {
                if !self.is_ancestor(old, tip)? {
                    return Err(RepoError::Behind(format!(
                        "the remote's {branch} has commits yours does not. Pull first (`sc pull`), then push again"
                    )));
                }
                let gov = self.branch_rules(branch, Some(old), v)?;
                // A freeze applies to every branch (governance.md rule 6):
                // a frozen branch is judged like a protected one while the
                // freeze lasts, by today's date, not the commits' own.
                let today = (now() / 86_400) as i64;
                let frozen = gov.frozen(branch, today).is_some();
                if gov.hold || gov.is_protected_branch(branch) || frozen {
                    // A line of first parents that comes to `old` stands on
                    // it all the way: asked once, not at every commit of it.
                    let mut end = Some(tip.to_string());
                    while let Some(c) = end.take_if(|c| c != old) {
                        end = self.parents_of(&c)?.into_iter().next();
                    }
                    let straight = end.is_some();
                    // Walk what would land, newest first, along first parents.
                    let mut cur = tip.to_string();
                    while cur != *old {
                        let c = self.read_commit(&cur)?;
                        let verdict = self.judge(branch, &cur, &c, v, Some(today))?;
                        if !verdict.ok {
                            return Err(RepoError::Governance(format!(
                                "the remote refuses commit {} on {branch}{}: {}",
                                &cur[..12],
                                if frozen { " (frozen today)" } else { "" },
                                verdict.problem.unwrap_or_default()
                            )));
                        }
                        cur = c.parents.first().cloned().ok_or_else(|| {
                            RepoError::Governance(format!(
                                "the remote refuses this history: {branch} is protected and must continue from its current commit"
                            ))
                        })?;
                        if !straight && cur != *old && !self.is_ancestor(old, &cur)? {
                            return Err(RepoError::Governance(format!(
                                "the remote refuses this history: {branch} is protected and its own line of commits must continue from its current commit"
                            )));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Lands `tip` (just pushed here as branch `from`) on `onto`, as the
    /// receiving side, under one hold of this repository's lock: the
    /// shared repository merges instead of every agent pulling, merging and
    /// racing to push. That turns a landing into one short step, so many
    /// agents can land on one branch without retry storms.
    ///
    /// It only does what needs no judgment and no secrets; anything else is
    /// refused with [`RepoError::NeedsLocalMerge`] and the agent merges on
    /// its own side as before:
    /// - protected or held branches (a person approves those merges),
    /// - a file changed differently on both sides (no line merging here),
    /// - a change on either side to `.sc-visibility`, `.sc-governance` or
    ///   any other `.sc-` file (what is public, and the rules themselves),
    /// - private files changed on either side (the shared repository may
    ///   not be able to read them, so it cannot see their names collide),
    /// - a result that cannot be checked out on every OS.
    ///
    /// Agent rules and freezes are checked as for a local merge,
    /// fast-forwards included, and so is what the files it brings contain
    /// (`repo/brought.rs`).
    ///
    /// `follows`: `from` follows GitHub. Its history never holds rules or
    /// private files of our own, so those standing on `onto` alone are no
    /// reason to stop, or one of them would stop every pull (they are the
    /// ones that hold). What comes in must then be public by them, and no
    /// new path, which could be that of a private file, comes in beside them.
    pub(crate) fn land_here(
        &self,
        from: &str,
        tip: &str,
        onto: &str,
        follows: bool,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<(&'static str, String)> {
        check_branch_name(onto)?;
        self.check_not_followed(onto)?;
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        let Some(cur) = refs.branches.get(onto).cloned() else {
            return Err(RepoError::Usage(format!(
                "the remote has no branch named {onto:?} to land on"
            )));
        };
        if !self.bare && refs.head == onto {
            // Moving a checked-out branch would leave its files behind
            // (RA-1); `receive` refuses the same for a push.
            return Err(RepoError::Usage(format!(
                "{} has a working tree on {onto}; landing would leave its files behind. Land on a repository made with `sc init --bare`",
                self.root.display()
            )));
        }
        // A protected or held branch is a person's call, even when the
        // change would fast-forward: landing is a merge, and merges into
        // protected branches go through approvals.
        let gov = self.branch_rules(onto, Some(&cur), v)?;
        if gov.hold || gov.is_protected_branch(onto) {
            return Err(RepoError::Governance(format!(
                "{onto} is protected: the remote does not merge into it by itself. Merge {from} locally, get the approvals it needs, and push"
            )));
        }
        if cur == tip {
            return Ok(("up-to-date", cur));
        }
        let local = |why: String| RepoError::NeedsLocalMerge(why);
        // Fast-forward first: the common case, and a walk over only the new
        // commits. Its "no" is not confirmed by a whole-history walk (RA-8):
        // the exact merge base, needed for the merge anyway, settles it. A
        // base equal to `cur` means it was a fast-forward after all (a
        // tampered commit-graph file; PR #36 review), and a base equal to
        // `tip` means the change has already landed.
        let mut ff = self.is_ancestor_unconfirmed(&cur, tip)?;
        let base = if ff {
            cur.clone()
        } else {
            let b = self
                .merge_base(&cur, tip)?
                .ok_or_else(|| local(format!("{from} and {onto} share no history")))?;
            if b == *tip {
                return Ok(("up-to-date", cur));
            }
            if b == cur {
                // Updating the branch below checks `cur` against `tip`
                // with a confirmed walk, which drops the file.
                ff = true;
            }
            b
        };
        // Agent rules and freezes, as any merge applies them, fast-forwards
        // included (governance.md rule 6).
        self.check_merge(&gov, onto, &cur, tip, Some(&base), false, v)?;
        let (cb, co, ct) = (
            self.read_commit(&base)?,
            self.read_commit(&cur)?,
            self.read_commit(tip)?,
        );
        // Nothing of ours stands here, so nothing of ours can be hit.
        if follows && ff && self.same_rules(&cur, tip, v)? {
            self.receive_locked(&mut refs, onto, tip, by, v)?;
            return Ok(("fast-forward", tip.to_string()));
        }
        let ours_private = co.private != cb.private;
        if ours_private && !follows || ct.private != cb.private {
            return Err(local(format!(
                "private files changed since {from} left {onto}"
            )));
        }
        let sb = self.public_snapshot(&base, &cb)?;
        let so = self.public_snapshot(&cur, &co)?;
        let st = self.public_snapshot(tip, &ct)?;
        // What is public and the rules themselves are never landed by the
        // remote, fast-forward or not (RA-2).
        let rules: BTreeSet<&String> = sb
            .keys()
            .chain(so.keys())
            .chain(st.keys())
            .filter(|p| p.starts_with(".sc-"))
            .collect();
        for p in rules {
            if !((follows || sb.get(p) == so.get(p)) && sb.get(p) == st.get(p)) {
                return Err(local(format!(
                    "{p} changed: what is public and the rules are merged by a person or an agent on its own side"
                )));
            }
        }
        if ff {
            self.receive_locked(&mut refs, onto, tip, by, v)?;
            return Ok(("fast-forward", tip.to_string()));
        }
        let ours = match so.get(policy::POLICY_FILE) {
            Some(e) => Policy::parse(&String::from_utf8_lossy(&self.get_object("blob", &e.key)?))?,
            None => Policy::parse("")?,
        };
        let mut files: BTreeMap<String, String> =
            so.iter().map(|(p, e)| (p.clone(), e.key.clone())).collect();
        let mut both = Vec::new();
        let paths: BTreeSet<&String> = sb.keys().chain(so.keys()).chain(st.keys()).collect();
        for p in paths {
            let (eb, eo, et) = (sb.get(p), so.get(p), st.get(p));
            if eo == et || eb == et {
                continue; // the same on both sides, or only ours changed
            }
            if eb == eo {
                if follows && et.is_some() {
                    if ours_private && eo.is_none() {
                        return Err(local(format!(
                            "{p} is new, and {onto} holds private files, whose names cannot be read here"
                        )));
                    }
                    if ours.classify(p) != Class::Public {
                        return Err(local(format!("{p} is not public by the rules on {onto}")));
                    }
                }
                match et {
                    Some(e) => files.insert(p.clone(), e.key.clone()),
                    None => files.remove(p),
                };
            } else {
                both.push(p.clone());
            }
        }
        if !both.is_empty() {
            return Err(local(format!("both sides changed {}", both.join(", "))));
        }
        // On a branch since before this side looked for it. A merge by `sc`
        // stores it as the rules say.
        let brought = files
            .iter()
            .filter(|(p, b)| so.get(*p).is_none_or(|e| e.key != **b));
        if let Some(p) = self.first_closed(&cur, brought.map(|f| f.0))? {
            return Err(local(format!(
                "everyone can read {p} on {from}, and the rules on {onto} keep it private"
            )));
        }
        check_tree_against("the landed tree", &files, &[&*so]).map_err(local)?;
        self.check_files_brought(onto, &so, &files)?;
        let mut batch = Vec::new();
        let tree = self.write_tree(&files, &mut batch)?;
        let commit = Commit {
            format: FORMAT,
            parents: vec![cur.clone(), tip.to_string()],
            tree,
            // (Theirs did not change since the two parted: see above.)
            private: co.private.clone(),
            replaces_private: false,
            message: format!("Land {from} on {onto}"),
            by: by.clone(),
            time: now(),
            exposed: vec![],
            git: None,
        };
        let (id, full) = self.new_commit(&commit, None, Whose::Merge, None)?;
        // The commit object goes last, after everything beneath it.
        batch.push((id.clone(), full));
        self.write_in_order(&batch)?;
        // The landed branch was pushed before a lock may have been taken:
        // check what it brings onto `onto` now (RL-1).
        self.check_received_locks(&refs, Some(&cur), &id)?;
        let to = self.may_move(&refs, onto, Some(&id), Way::Land, by, v)?;
        self.move_branch(&mut refs, to, by)?;
        Ok(("landed", id))
    }

    /// Sends `branch` to the repository at `remote`.
    pub fn push(
        &self,
        remote: &Path,
        branch: &str,
        by: &By,
        v: Option<&Vault>,
        remote_vault: Option<&Vault>,
    ) -> Result<SyncResult> {
        self.only_noted(self.push_all(remote, branch, by, v, remote_vault))
    }

    fn push_all(
        &self,
        remote: &Path,
        branch: &str,
        by: &By,
        v: Option<&Vault>,
        remote_vault: Option<&Vault>,
    ) -> Result<SyncResult> {
        let mut to = Repo::open(remote)?;
        if to.id != self.id {
            // A bare repository nothing was ever pushed to takes the
            // identity of the first repository pushed into it.
            if to.bare && to.read_refs()?.branches.is_empty() {
                to = Repo::adopt(remote, &self.id)?;
            } else {
                return Err(RepoError::Usage(
                    "the remote is a different repository; only clones of one repository sync"
                        .into(),
                ));
            }
        }
        to.exposure_ok = self.exposure_ok;
        to.opened = self.opened.clone();
        to.let_in = self.let_in.clone();
        to.asked = self.asked.clone();
        to.nothing_given_out()?;
        let tip = self
            .branches()?
            .get(branch)
            .cloned()
            .ok_or_else(|| RepoError::Usage(format!("no branch named {branch:?} here")))?;
        self.may_allow_secrets(by)?;
        // Before any of it is there: what a refused push leaves behind can
        // be read. The other side asks again when it takes the branch.
        let refs = to.read_refs()?;
        let old = refs.branches.get(branch).map(String::as_str);
        let old = match old {
            Some(o) if self.has_object(o) && self.is_ancestor(o, &tip)? => Some(o),
            _ => None,
        };
        if old != Some(tip.as_str()) || !self.let_through.is_empty() {
            self.check_brought(&to, &refs, branch, old, &tip, by)?;
        }
        if old.is_some() || !refs.branches.contains_key(branch) {
            self.may_send(&to, &refs, branch, &tip, by, v)?;
        }
        self.judged_there(&to, branch, &tip, v, remote_vault)?;
        let (commits, objects) = self.send_objects(&to, &tip)?;
        // Records for the tip too, even when the remote already has its
        // objects: an approval given after an earlier push (or after a
        // refused one) must still reach the remote.
        let mut with_tip = commits.clone();
        if !with_tip.contains(&tip) {
            with_tip.push(tip.clone());
        }
        self.send_records(&to, &with_tip)?;
        let (private, private_skipped) = self.send_private(&commits, v, remote_vault)?;
        let outcome = to.receive(branch, &tip, by, remote_vault)?;
        Ok(SyncResult {
            branch: branch.to_string(),
            outcome,
            tip: Some(tip),
            commits: commits.len(),
            objects,
            private,
            private_skipped,
            no_place: 0,
            locked: None,
            notes: yes_notes(&to.yes_brought()),
        })
    }

    /// Sends `branch` to the repository at `remote` and lands it on `onto`
    /// there in one step (see [`Repo::land_here`] for what the remote will
    /// and will not merge by itself). The outcome is `up-to-date`,
    /// `fast-forward` or `landed`, and `tip` is `onto`'s new commit there.
    /// This repository's own `onto` is not moved: pull it when needed.
    pub fn land(
        &self,
        remote: &Path,
        branch: &str,
        onto: &str,
        by: &By,
        v: Option<&Vault>,
        remote_vault: Option<&Vault>,
    ) -> Result<SyncResult> {
        if branch == onto {
            return Err(RepoError::Usage(format!(
                "land a branch on another one: {branch:?} onto itself is a push"
            )));
        }
        let mut res = self.push(remote, branch, by, v, remote_vault)?;
        let tip = res.tip.clone().expect("push reports its tip");
        let mut to = Repo::open(remote)?;
        to.exposure_ok = self.exposure_ok;
        to.opened = self.opened.clone();
        let (outcome, new_tip) = to.land_here(branch, &tip, onto, false, by, remote_vault)?;
        res.branch = onto.to_string();
        res.outcome = outcome;
        res.tip = Some(new_tip);
        Ok(res)
    }

    /// [`Repo::land`] on the host of a shared repository, where the branch was
    /// pushed to before: `tip` is what its owner means.
    pub fn land_pushed(
        &self,
        branch: &str,
        tip: &str,
        onto: &str,
        by: &By,
    ) -> Result<(&'static str, String)> {
        self.check_pushed(branch, tip, onto)?;
        self.land_here(branch, tip, onto, false, by, None)
    }

    /// Brings `branch` from the repository at `remote`. If only the remote
    /// moved, this branch follows it (and the files, when it is checked
    /// out). If both moved, nothing here changes unless `take_remote` is
    /// set; then the local commits are kept on a `backup/...` branch and
    /// this branch takes the remote's version.
    pub fn pull(
        &self,
        remote: &Path,
        branch: &str,
        take_remote: bool,
        by: &By,
        v: Option<&Vault>,
        remote_vault: Option<&Vault>,
    ) -> Result<SyncResult> {
        self.pull_inner(remote, branch, take_remote, by, v, remote_vault, true)
    }

    /// [`Repo::pull`]. `judge`: in a repository that holds the rules itself
    /// (no remote: the shared one), judge the move like a push (T124).
    /// Off only while `clone_from` fills a new clone, before it has its
    /// remote: the source already judged those branches.
    #[allow(clippy::too_many_arguments)]
    fn pull_inner(
        &self,
        remote: &Path,
        branch: &str,
        take_remote: bool,
        by: &By,
        v: Option<&Vault>,
        remote_vault: Option<&Vault>,
        judge: bool,
    ) -> Result<SyncResult> {
        let from = Repo::open(remote)?;
        self.pull_opened(&from, branch, take_remote, by, v, remote_vault, judge)
    }

    /// [`Repo::pull_inner`] from a repository that is already open.
    #[allow(clippy::too_many_arguments)]
    fn pull_opened(
        &self,
        from: &Repo,
        branch: &str,
        take_remote: bool,
        by: &By,
        v: Option<&Vault>,
        remote_vault: Option<&Vault>,
        judge: bool,
    ) -> Result<SyncResult> {
        if from.id != self.id {
            return Err(RepoError::Usage(
                "the remote is a different repository; only clones of one repository sync".into(),
            ));
        }
        check_branch_name(branch)?;
        let Some(tip) = from.branches()?.get(branch).cloned() else {
            return Err(RepoError::Usage(format!(
                "the remote has no branch named {branch:?}"
            )));
        };
        if judge && (self.bare || self.remote().is_none()) {
            // Before any of it is here; the same is asked again below.
            let refs = self.read_refs()?;
            from.check_brought(self, &refs, branch, None, &tip, by)?;
            // One that does not go on from what is here is answered below.
            let old = refs.branches.get(branch);
            if self.bare
                && old.is_none_or(|o| {
                    from.has_object(o) && from.is_ancestor(o, &tip).unwrap_or(false)
                })
            {
                from.judged_there(self, branch, &tip, remote_vault, v)?;
            }
        }
        let (commits, objects) = from.send_objects(self, &tip)?;
        from.send_records(self, &commits)?;
        let (private, private_skipped) = from.send_private(&commits, remote_vault, v)?;
        let mut res = SyncResult {
            branch: branch.to_string(),
            outcome: "up-to-date",
            tip: Some(tip.clone()),
            commits: commits.len(),
            objects,
            private,
            private_skipped,
            no_place: 0,
            locked: None,
            notes: Vec::new(),
        };
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        let old = refs.branches.get(branch).cloned();
        if old.as_deref() == Some(tip.as_str()) {
            return Ok(res);
        }
        if branch != SEALED {
            self.check_not_followed(branch)?;
        }
        let current = refs.head == branch && !self.bare;
        // A repository that holds the locks and rules itself (the hub)
        // checks what a pull brings like a push, before anything moves:
        // otherwise a pull there moves its branches past a lock or a branch
        // rule its push side refuses (T124).
        // The shared repository: bare, or with no remote. Bare counts
        // whatever its remote setting says, so `sc remote` run there cannot
        // turn the judging off (RH-1, RH-2).
        let hub = judge && (self.bare || self.remote().is_none());
        let mut backup = None;
        if let Some(old) = &old {
            if self.ancestors(old)?.contains(&tip) {
                res.tip = Some(old.clone());
                return Ok(res); // we are ahead: nothing to bring
            }
            if !self.ancestors(&tip)?.contains(old) {
                if !take_remote {
                    res.outcome = "diverged";
                    res.tip = Some(old.clone());
                    return Ok(res);
                }
                if hub {
                    // A bare shared repository never replaces history by
                    // pull, as a push never does. A working repository
                    // with no remote (it may be a person's own) does,
                    // unless the branch is guarded by the rules at its old
                    // commit or at the current branch's (RH-15).
                    if self.bare {
                        return Err(RepoError::Behind(format!(
                            "{branch} here has commits the other side does not: the shared repository does not replace a branch's history by pull"
                        )));
                    }
                    let today = (now() / 86_400) as i64;
                    let mut rules = vec![self.branch_rules(branch, Some(old), v)?];
                    if let Some(h) = refs.branches.get(&refs.head) {
                        rules.push(self.branch_rules(&refs.head, Some(h), v)?);
                    }
                    if rules.iter().any(|g| {
                        g.hold || g.is_protected_branch(branch) || g.frozen(branch, today).is_some()
                    }) {
                        return Err(RepoError::Governance(format!(
                            "{branch} is protected, held or frozen here: its history is not replaced by a pull"
                        )));
                    }
                }
                backup = Some(old.clone());
            }
        }
        // A forward move or a new branch, judged as a push would be.
        let sealed = branch == SEALED;
        if hub && backup.is_none() && sealed {
            self.check_sealed(old.as_deref(), &tip, by)?;
        }
        if hub && backup.is_none() && !sealed {
            self.check_received_rules(&refs, branch, old.as_deref(), &tip, v)?;
        }
        if judge {
            self.check_rules_parse(branch, &tip, v)?;
        }
        if hub && !sealed {
            // File locks bind every move here, a replacement included.
            self.check_received_locks(&refs, old.as_deref(), &tip)?;
            // And the names a push would be refused (RN2-12).
            self.check_received_names(&refs, old.as_deref(), &tip)?;
            // (A history that is replaced has nothing to do with the new.)
            let old = old.as_deref().filter(|_| backup.is_none());
            self.check_brought(self, &refs, branch, old, &tip, by)?;
        }
        let mut work = Vec::new();
        if current {
            if self.read_merge_state().is_some() {
                return Err(RepoError::Usage(
                    "a merge is in progress: commit or `sc merge --abort` first".into(),
                ));
            }
            work = self.refuse_dirty()?;
        }
        let to = match judge {
            _ if sealed => Cleared::sealed(&refs, Some(&tip), Way::Pull),
            true => self.may_move(&refs, branch, Some(&tip), Way::Pull, by, v)?,
            false => Cleared::clone(branch, &tip),
        };
        // The replaced history is kept on a backup branch, made only now
        // that nothing else can refuse the pull (RH-18).
        if let Some(old) = &backup {
            self.back_up(&mut refs, branch, old, by)?;
        }
        let mut here = None;
        if current {
            let (cur, next) = self.side_by_side(old.as_deref(), &tip, v)?;
            self.checkout(&cur, &next, &BTreeMap::new(), &work, v)?;
            self.note_next(&tip, &next)?;
            here = Some(next);
        }
        self.move_branch(&mut refs, to, by)?;
        if let Some(next) = here {
            self.landed(&next)?;
        }
        res.outcome = if old.is_some() { "pulled" } else { "created" };
        res.notes = yes_notes(&self.yes_brought());
        Ok(res)
    }

    /// An empty working copy of repository `id`, on branch `head`.
    fn init_clone(dst: &Path, id: &str, head: &str) -> Result<Repo> {
        fs::create_dir_all(dst)?;
        let mut repo = Repo::init(dst)?;
        repo.id = id.to_string();
        let cfg = serde_json::to_vec_pretty(&Config {
            format: FORMAT,
            id: repo.id.clone(),
            bare: false,
        })
        .map_err(|e| RepoError::Corrupt(e.to_string()))?;
        repo.put("config.json", &cfg)?;
        let mut refs = repo.read_refs()?;
        refs.head = head.to_string();
        repo.write_refs(&refs)?;
        Ok(repo)
    }

    /// Makes a working copy of the repository at `src` in the new
    /// directory `dst`: every branch, the files of its current branch, and
    /// `src` remembered as the remote.
    pub fn clone_from(
        src: &Path,
        dst: &Path,
        by: &By,
        v: Option<&Vault>,
        remote_vault: Option<&Vault>,
    ) -> Result<(Repo, Vec<SyncResult>)> {
        Repo::clone_some(src, dst, None, by, v, remote_vault)
    }

    /// [`Repo::clone_from`] with only `branch`, which becomes the current
    /// one: a small copy for one piece of work. Its data goes in `data`/.sc
    /// and its files in `root` ([`Repo::open_apart`]).
    pub fn clone_apart(
        src: &Path,
        data: &Path,
        root: &Path,
        branch: &str,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<Repo> {
        fs::create_dir_all(root)?;
        Ok(Repo::clone_some(src, data, Some((branch, root)), by, v, v)?.0)
    }

    fn clone_some(
        src: &Path,
        dst: &Path,
        only: Option<(&str, &Path)>,
        by: &By,
        v: Option<&Vault>,
        remote_vault: Option<&Vault>,
    ) -> Result<(Repo, Vec<SyncResult>)> {
        let from = Repo::open(src)?;
        if dst.join(DIR).exists() {
            return Err(RepoError::Setup(format!(
                "{} is already a repository",
                dst.display()
            )));
        }
        let src_refs = from.read_refs()?;
        let head = only.map_or(src_refs.head.as_str(), |o| o.0);
        let mut repo = Repo::init_clone(dst, &from.id, head)?;
        if let Some((_, root)) = only {
            repo.root = root.to_path_buf();
        }
        let only = only.map(|o| o.0);
        let mut out = Vec::new();
        for b in src_refs
            .branches
            .keys()
            .filter(|b| only.is_none_or(|o| o == b.as_str()))
        {
            out.push(repo.pull_inner(src, b, false, by, v, remote_vault, false)?);
        }
        repo.set_remote(src)?;
        Ok((repo, out))
    }
}

#[cfg(test)]
pub(super) mod stream_tests {
    use super::*;

    fn sample(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 % 251) as u8).collect()
    }

    /// Streaming keys must equal the whole-buffer keys stored in every
    /// repository so far, at sizes around blake3's chunk and the reader's
    /// buffer boundaries.
    #[test]
    fn streamed_keys_match_whole_buffer_keys() {
        let d = tempfile::tempdir().unwrap();
        for n in [0, 1, 1023, 1024, 1025, 65_535, 65_536, 65_537, 3 << 20] {
            let data = sample(n);
            let p = d.path().join(format!("f{n}"));
            fs::write(&p, &data).unwrap();
            let old = crypto::hex(&crypto::public_id(&framed("blob", &data)));
            assert_eq!(blob_id(&data), old, "blob_id, {n} bytes");
            assert_eq!(hash_file(&p, true).unwrap(), old, "public file, {n} bytes");
            assert_eq!(
                hash_file(&p, false).unwrap(),
                content_hash(&data),
                "private file, {n} bytes"
            );
            let fb = FileBytes::read(&p).unwrap();
            assert_eq!(fb.object(), framed("blob", &data).as_slice());
            assert_eq!(&*fb, data.as_slice());
        }
    }

    /// An object read back is its contents, with the header gone, and a
    /// wrong kind is still refused.
    #[test]
    fn objects_read_back_in_place() {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(d.path()).unwrap();
        let data = sample(200_000);
        let full = framed("blob", &data);
        let id = crypto::hex(&crypto::public_id(&full));
        r.write_batch(&[(id.clone(), full)]).unwrap();
        assert_eq!(r.get_object("blob", &id).unwrap(), data);
        assert!(matches!(
            r.get_object("tree", &id),
            Err(RepoError::Corrupt(_))
        ));
    }

    /// Files in a shard directory other than finished objects: a leftover
    /// temporary file would mean a refused copy left debris behind.
    fn leftovers(r: &Repo, id: &str) -> Vec<String> {
        let dir = r.dir.join("objects").join(&id[..2]);
        fs::read_dir(dir)
            .map(|it| {
                it.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with('.'))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn two_repos() -> (tempfile::TempDir, Repo, Repo) {
        let d = tempfile::tempdir().unwrap();
        let a = Repo::init(&d.path().join("a")).unwrap();
        let b = Repo::init(&d.path().join("b")).unwrap();
        (d, a, b)
    }

    #[test]
    fn copied_objects_arrive_byte_exact() {
        let (_d, a, b) = two_repos();
        for n in [0, 1, 255 * 1024, 256 * 1024, 256 * 1024 + 1, 3 << 20] {
            let full = framed("blob", &sample(n));
            let id = crypto::hex(&crypto::public_id(&full));
            a.write_batch(&[(id.clone(), full.clone())]).unwrap();
            fs::create_dir_all(b.dir.join("objects").join(&id[..2])).unwrap();
            b.copy_object_from(&a, "blob", &id).unwrap();
            assert_eq!(fs::read(b.object_path(&id)).unwrap(), full, "size {n}");
            assert!(leftovers(&b, &id).is_empty());
        }
    }

    #[test]
    fn a_damaged_object_is_refused_and_leaves_nothing() {
        let (_d, a, b) = two_repos();
        let full = framed("blob", &sample(600_000));
        let id = crypto::hex(&crypto::public_id(&full));
        a.write_batch(&[(id.clone(), full.clone())]).unwrap();
        fs::create_dir_all(b.dir.join("objects").join(&id[..2])).unwrap();
        // One flipped byte past the first read buffer.
        let mut bad = full.clone();
        bad[400_000] ^= 1;
        fs::write(a.object_path(&id), &bad).unwrap();
        let e = b.copy_object_from(&a, "blob", &id).unwrap_err();
        assert!(e.to_string().contains("does not match its id"), "{e}");
        assert!(!b.object_path(&id).exists());
        assert!(leftovers(&b, &id).is_empty());
        // Cut short.
        fs::write(a.object_path(&id), &full[..1000]).unwrap();
        assert!(b.copy_object_from(&a, "blob", &id).is_err());
        assert!(!b.object_path(&id).exists());
        assert!(leftovers(&b, &id).is_empty());
    }

    #[cfg(unix)]
    pub(super) fn flushed() -> Vec<PathBuf> {
        FLUSHED.with(|f| std::mem::take(&mut *f.borrow_mut()))
    }

    /// Many threads of one process (a host) write the same commits at once.
    /// With the process id in the temporary name they shared one file: a
    /// rename put a half-written object in place, or found nothing to rename.
    #[test]
    fn threads_that_write_the_same_objects_do_not_share_a_file() {
        let (_d, a, _b) = two_repos();
        for round in 0..30u8 {
            let batch: Vec<(String, Vec<u8>)> = (0..4u8)
                .map(|i| {
                    let full = framed("commit", &[round, i].repeat(40_000));
                    (crypto::hex(&crypto::public_id(&full)), full)
                })
                .collect();
            let gate = std::sync::Barrier::new(6);
            std::thread::scope(|s| {
                let ts: Vec<_> = (0..6)
                    .map(|_| {
                        s.spawn(|| {
                            gate.wait();
                            let r = a.write_in_order(&batch);
                            // Whoever is told "written" can read it.
                            r.and_then(|()| {
                                batch
                                    .iter()
                                    .try_for_each(|(id, _)| a.get_framed("commit", id).map(|_| ()))
                            })
                        })
                    })
                    .collect();
                for t in ts {
                    t.join().unwrap().unwrap();
                }
            });
        }
    }

    /// When one blob of a push is refused, the others are already in the
    /// receiver; their directories must still be flushed, because the
    /// next push skips them as present (independent review of #57).
    #[cfg(unix)]
    #[test]
    fn a_failed_copy_still_flushes_what_arrived() {
        let (_d, a, b) = two_repos();
        let mut ids = Vec::new();
        for i in 0..20 {
            let full = framed("blob", &sample(1000 + i));
            let id = crypto::hex(&crypto::public_id(&full));
            a.write_batch(&[(id.clone(), full)]).unwrap();
            ids.push(id);
        }
        let mut bad = fs::read(a.object_path(&ids[7])).unwrap();
        bad[500] ^= 1;
        fs::write(a.object_path(&ids[7]), &bad).unwrap();
        flushed();
        assert!(b.copy_blobs_from(&a, &ids).is_err());
        let done = flushed();
        for id in ids.iter().filter(|id| b.object_path(id).is_file()) {
            let shard = b.dir.join("objects").join(&id[..2]);
            assert!(
                done.contains(&shard),
                "{id} arrived but its folder was not flushed"
            );
        }
        assert!(!b.object_path(&ids[7]).exists());
    }

    /// Same for a batch write: one object that cannot be renamed into
    /// place must not leave the others unflushed.
    #[cfg(unix)]
    #[test]
    fn a_failed_batch_still_flushes_what_was_written() {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(d.path()).unwrap();
        let batch: Vec<(String, Vec<u8>)> = (0..20)
            .map(|i| {
                let full = framed("blob", &sample(2000 + i));
                (crypto::hex(&crypto::public_id(&full)), full)
            })
            .collect();
        // A non-empty directory where one object should go: its rename fails.
        let blocked = r.object_path(&batch[3].0);
        fs::create_dir_all(blocked.join("x")).unwrap();
        flushed();
        assert!(r.write_batch(&batch).is_err());
        let done = flushed();
        let written: Vec<_> = batch
            .iter()
            .filter(|(id, _)| r.object_path(id).is_file())
            .collect();
        assert!(!written.is_empty());
        for (id, _) in written {
            let shard = r.dir.join("objects").join(&id[..2]);
            assert!(
                done.contains(&shard),
                "{id} written but its folder was not flushed"
            );
        }
    }

    #[test]
    fn a_copy_checks_the_kind_and_the_source() {
        let (_d, a, b) = two_repos();
        let full = framed("tree", b"not a blob");
        let id = crypto::hex(&crypto::public_id(&full));
        a.write_batch(&[(id.clone(), full)]).unwrap();
        fs::create_dir_all(b.dir.join("objects").join(&id[..2])).unwrap();
        let e = b.copy_object_from(&a, "blob", &id).unwrap_err();
        assert!(e.to_string().contains("is not a blob"), "{e}");
        assert!(!b.object_path(&id).exists());
        assert!(leftovers(&b, &id).is_empty());
        // Missing, and not a plain file, are damage, not I/O faults.
        let gone = "0".repeat(64);
        let e = b.copy_object_from(&a, "blob", &gone).unwrap_err();
        assert!(e.to_string().contains("is missing"), "{e}");
        assert!(matches!(
            b.copy_object_from(&a, "blob", "../../x"),
            Err(RepoError::Corrupt(_))
        ));
        #[cfg(unix)]
        {
            let target = framed("blob", b"elsewhere");
            let tid = crypto::hex(&crypto::public_id(&target));
            let outside = _d.path().join("outside");
            fs::write(&outside, &target).unwrap();
            fs::create_dir_all(a.dir.join("objects").join(&tid[..2])).unwrap();
            std::os::unix::fs::symlink(&outside, a.object_path(&tid)).unwrap();
            let e = b.copy_object_from(&a, "blob", &tid).unwrap_err();
            assert!(e.to_string().contains("not a plain file"), "{e}");
        }
    }
}

#[cfg(test)]
mod own_tests {
    use super::*;

    /// A copy to test has each file of the commit, or is an error: of two that
    /// are one file on this disk, only the last would be there.
    #[test]
    fn no_file_of_a_copy_is_written_over_another() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("r");
        fs::create_dir(&root).unwrap();
        let r = Repo::init(&root).unwrap();
        let entry = |text: &[u8]| {
            let full = framed("blob", text);
            let key = blob_id(text);
            r.write_in_order(&[(key.clone(), full)]).unwrap();
            let class = Class::Public;
            Entry { class, key }
        };
        let files = |names: [&str; 2]| -> Snapshot {
            let both = names.map(|n| (n.to_string(), entry(n.as_bytes())));
            both.into_iter().collect()
        };
        let to = |n: &str| d.path().join(n);
        r.export(&files(["a", "b"]), &to("1"), None).unwrap();
        assert_eq!(fs::read(to("1").join("a")).unwrap(), b"a");
        // As it is where a disk takes both names for one.
        let again = r.export(&files(["a", "c"]), &to("1"), None);
        assert!(matches!(again, Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists));
        let cases = r.export(&files(["A", "a"]), &to("2"), None);
        let one = fs::read_dir(to("2")).unwrap().count() == 1;
        assert_eq!(cases.is_err(), one);
    }

    /// Loading the rules reads the folders that lead to a script, and no
    /// other: these are not even there.
    #[test]
    fn scripts_are_found_without_reading_the_rest() {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(&d.path().join("r")).unwrap();
        let blob = "b".repeat(64);
        let node = |files: &[&str], dirs: &[(&str, &str)]| {
            let t = Tree {
                files: files
                    .iter()
                    .map(|n| (n.to_string(), blob.clone()))
                    .collect(),
                dirs: (dirs.iter())
                    .map(|(n, id)| (n.to_string(), id.to_string()))
                    .collect(),
            };
            let full = framed("tree", &serde_json::to_vec(&t).unwrap());
            let id = crypto::hex(blake3::hash(&full).as_bytes());
            r.write_in_order(&[(id.clone(), full)]).unwrap();
            id
        };
        let gone = "a".repeat(64);
        let deep = node(&["Run.sh", "x.py"], &[("more", &gone)]);
        let tools = node(&["run.sh"], &[("ci", &deep)]);
        let top = node(&["run.sh"], &[("src", &gone), ("tools", &tools)]);
        let found = |scripts: &[&str]| {
            let scripts: Vec<String> = scripts.iter().map(|s| s.to_string()).collect();
            let all = r.files_named(&top, &scripts)?;
            Ok::<_, RepoError>(all.into_iter().map(|(p, _)| p).collect::<Vec<_>>())
        };
        assert_eq!(
            found(&["tools/ci/run.sh", "run.sh"]).unwrap(),
            ["run.sh", "tools/ci/Run.sh"]
        );
        // It can be anywhere, so all is read.
        found(&["*/run.sh"]).unwrap_err();
    }

    /// Remembered or not, the scripts are those that the rules' own reading of
    /// each path names: in trees made at random, whose folders are the same in
    /// many places and have names that read as more than one.
    #[test]
    fn remembered_scripts_are_those_that_are_there() {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(&d.path().join("r")).unwrap();
        let mut n = 7u64;
        let mut pick = |of: usize| {
            n = n
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (n >> 33) as usize % of
        };
        // (None that leads out of the folder it is in: what is below such a
        // one is no file that a command could run by a name of the rules.)
        let names = ["a", "B", "tools", "x\\..", "a\\b"];
        let files = ["run.sh", "RUN.sh", "a.sh", "x\\..\\run.sh", "tools\\a.sh"];
        let rules = [
            "run.sh",
            "a/run.sh",
            "tools/a/run.sh",
            "a/b/run.sh",
            "*/run.sh",
            "*/a.sh",
            "*/tools/a.sh",
            "*/a/b/run.sh",
            "a*/run.sh",
            "b/a.sh",
        ];
        // Each folder with all paths below it.
        let mut made: Vec<(String, Vec<String>)> = vec![];
        for i in 0..60usize {
            let mut t = Tree {
                files: BTreeMap::new(),
                dirs: BTreeMap::new(),
            };
            let mut paths = vec![];
            for _ in 0..=pick(2) {
                let f = files[pick(files.len())];
                if t.files.insert(f.into(), "b".repeat(64)).is_none() {
                    paths.push(f.to_string());
                }
            }
            for _ in 0..if i < 5 { 0 } else { pick(4) } {
                let (name, (id, below)) = (names[pick(names.len())], &made[pick(made.len())]);
                if !t.dirs.contains_key(name) {
                    t.dirs.insert(name.into(), id.clone());
                    paths.extend(below.iter().map(|p| format!("{name}/{p}")));
                }
            }
            let full = framed("tree", &serde_json::to_vec(&t).unwrap());
            let id = crypto::hex(blake3::hash(&full).as_bytes());
            r.write_in_order(&[(id.clone(), full)]).unwrap();
            if paths.len() < 3000 {
                made.push((id, paths));
            }
        }
        for _ in 0..60 {
            let some: Vec<String> = (0..=pick(3))
                .map(|_| rules[pick(rules.len())].into())
                .collect();
            for (id, paths) in &made {
                let all = r.files_named(id, &some).unwrap();
                let all: BTreeSet<_> = all.into_iter().map(|(p, _)| p).collect();
                let named = paths.iter().filter(|p| Governance::is_one_of(&some, p));
                assert_eq!(all, named.cloned().collect(), "{some:?}");
            }
        }
        assert!(!r.named.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod checkout_paths_tests {
    use super::{
        bad_component, check_checkout_paths, check_together, go_together, has_unstorable, is_id,
        unstorable_char,
    };
    use std::collections::BTreeSet;

    /// A number below `n`; the same ones every run.
    fn dice(mut seed: u64) -> impl FnMut(usize) -> usize {
        move |n| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) as usize % n
        }
    }

    /// The short way finds nothing exactly where the long one does.
    #[test]
    fn paths_go_together_where_the_long_way_says_so() {
        let mut next = dice(5);
        let names = [
            "a",
            "A",
            "b",
            "a.b",
            "a-b",
            "a b",
            "ab",
            "\u{e9}",
            "e\u{301}",
            "\u{c9}",
            "\u{df}",
            "ss",
            "SS",
            "x",
            "y",
            "z",
            "com\u{b9}",
            "q?",
            "a\0",
            "\0",
            "c",
            "d",
            "e",
            "f",
        ];
        let mut said = [0, 0];
        for _ in 0..20_000 {
            // Mostly good ones: a list with a bad one in it says only that.
            let most = if next(3) == 0 { names.len() } else { 15 };
            let paths: BTreeSet<String> = (0..2 + next(5))
                .map(|_| {
                    let parts: Vec<&str> = (0..1 + next(3)).map(|_| names[next(most)]).collect();
                    parts.join("/")
                })
                .collect();
            let paths: Vec<&String> = paths.iter().collect();
            let long = check_together("t", &paths, true);
            let short = go_together(&paths);
            // Only a zero byte in a name may send it the long way for nothing.
            let odd = paths.iter().any(|p| p.contains('\0'));
            assert!(
                short == long.is_ok() || (!short && odd),
                "{paths:?} {long:?}"
            );
            said[usize::from(short)] += 1;
        }
        assert!(said.iter().all(|n| *n > 3000), "{said:?}");
    }

    /// A name is judged as when each of its characters is asked about.
    #[test]
    fn a_name_is_good_or_bad_as_letter_by_letter() {
        let slow = |c: &str| {
            let lower = c.to_ascii_lowercase();
            let stem = lower.split('.').next().unwrap_or("");
            let w: Vec<char> = lower.chars().collect();
            c.is_empty()
                || matches!(&*lower, "." | ".." | ".sc" | ".git")
                || c.ends_with(['.', ' '])
                || w.windows(2).any(|w| w[0] == '~' && w[1].is_ascii_digit())
                || ["con", "prn", "aux", "nul"].contains(&stem)
                || (0..10).any(|n| stem == format!("com{n}") || stem == format!("lpt{n}"))
        };
        let mut next = dice(9);
        let parts = [
            "con", "CoN", "prn", "aux", "NUL", "com", "Lpt", "1", "9", "0", ".", ".", " ", "~",
            ".git", ".Sc", "a", "B", "\u{e9}", "\u{b9}", "\\", ":", "\n", "\u{7f}", "\u{85}",
            "\u{ad}", "\u{202e}",
        ];
        let mut said = [0, 0];
        for _ in 0..50_000 {
            let c: String = (0..next(5)).map(|_| parts[next(parts.len())]).collect();
            assert_eq!(bad_component(&c), slow(&c), "{c:?}");
            assert_eq!(has_unstorable(&c), c.chars().any(unstorable_char), "{c:?}");
            said[usize::from(bad_component(&c))] += 1;
        }
        assert!(said.iter().all(|n| *n > 5000), "{said:?}");
        for b in 0..=255u8 {
            for s in [
                char::from(b).to_string(),
                char::from(b).to_string().repeat(64),
            ] {
                let hex = s.len() == 64 && "0123456789abcdef".contains(char::from(b));
                assert_eq!(is_id(&s), hex, "{s:?}");
            }
        }
    }

    fn check(list: &[&str], fold: bool) -> Result<(), String> {
        let l: Vec<String> = list.iter().map(|s| s.to_string()).collect();
        check_checkout_paths("t", &l, fold)
    }

    #[test]
    fn a_file_that_is_also_a_folder_is_found_wherever_it_sorts() {
        for (list, dir) in [
            (vec!["x", "x.txt", "x/y"], "x"),
            (vec!["x/y/z", "x/y", "x-y", "x y/a"], "x/y"),
            (vec!["a/b/c/d", "a/b/c.d", "a/b/c-d", "a/b"], "a/b"),
        ] {
            for fold in [false, true] {
                let e = check(&list, fold).unwrap_err();
                assert!(e.contains(&format!("is inside {dir:?}")), "{e}");
            }
        }
        check(&["x", "xy/z", "x.txt", "x-/a", "X.d/x"], true).unwrap();
        // Another spelling of the folder, longer or shorter once folded.
        for (file, inside, dir) in [
            ("X", "x/y", "x"),
            ("stra\u{df}e/a", "STRASSE/A/b", "STRASSE/A"),
            ("caf\u{e9}", "cafe\u{301}/b", "cafe\u{301}"),
        ] {
            let e = check(&[file, inside], true).unwrap_err();
            assert!(e.contains(&format!("is inside {dir:?}")), "{e}");
            check(&[file, inside], false).unwrap();
        }
    }

    #[test]
    fn t164_deep_folders_take_no_time() {
        let deep = "a/".repeat(2000);
        let l: Vec<String> = (0..500).map(|i| format!("{i}/{deep}f")).collect();
        let t = std::time::Instant::now();
        check_checkout_paths("t", &l, true).unwrap();
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
    }
}
