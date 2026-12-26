//! Git bridge: import a Git repository's history and export history back to
//! Git, so the studio can move over gradually (BUILD.md section 11).
//! Design and limits: `docs/git-bridge.md`.
//!
//! Only Git's plumbing runs (`rev-parse`, `for-each-ref`, `rev-list`,
//! `cat-file`, `init`, `fast-import`, `symbolic-ref`), with every `GIT_*`
//! variable removed from its environment, so neither the caller's
//! environment nor the repository's hooks or file-system monitor run code.

use super::known::Known;
use super::*;
use crate::running;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, BufWriter};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;

/// Where an imported commit came from. Kept so an export can write the same
/// Git commit again, byte for byte, when every file in it is public.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitOrigin {
    /// The Git commit id.
    pub sha: String,
    /// Git's author line: `Name <email> seconds timezone`.
    pub author: String,
    /// Git's committer line, same form.
    pub committer: String,
    /// Public files that were executable in Git.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exec: Vec<String>,
    /// The Git commit had no `.sc-visibility`; the import added the policy
    /// that classified it, and an export leaves it out again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub policy_added: bool,
}

/// How an import treats branches that only mirror the source's.
#[derive(Debug, Default)]
pub(crate) struct Mirror {
    /// The source is private, so every file is private here, whatever any
    /// policy says.
    pub private: bool,
    /// The visibility rules to go by where there is no file with them here.
    pub rules: Option<Vec<u8>>,
    /// Where the source's branches were when they last came in. A branch
    /// that is anywhere else holds somebody's own work.
    pub tips: HashMap<String, String>,
}

/// Options for [`Repo::import_git`].
#[derive(Debug, Clone, Default)]
pub struct ImportOpts {
    /// Git branches to import (default: every branch).
    pub branches: Vec<String>,
    /// Leave private files out when no vault is configured.
    pub skip_private: bool,
}

/// One branch an import or export touched.
#[derive(Debug, Clone, Serialize)]
pub struct BridgedBranch {
    /// Branch name (the same on both sides).
    pub name: String,
    /// Tip after the import: a SourceControl id (import) or a Git id (export).
    pub tip: String,
    /// `created`, `updated`, `rewritten` (a mirror whose source rewrote its
    /// history), `up-to-date` or `waits` (for a person's yes, and is where
    /// it was: [`ImportResult::asks`]).
    pub outcome: &'static str,
}

/// What [`Repo::import_git`] did.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ImportResult {
    /// Backup branches made for work that stood on a branch of the source's.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<String>,
    /// What a person has to agree to before the branches that wait move.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub asks: Vec<String>,
    /// Branches and where they are now.
    pub branches: Vec<BridgedBranch>,
    /// Git commits imported now.
    pub commits: usize,
    /// Git commits already imported earlier, skipped.
    pub known: usize,
    /// Public files the scanner flagged for a person to look at (not blocked).
    pub review: Vec<String>,
    /// Paths the policy marks `never`: not imported.
    pub never: Vec<String>,
    /// Private paths left out because of `skip_private`.
    pub private_skipped: Vec<String>,
    /// Symbolic links: not imported (SourceControl stores files only).
    pub symlinks: Vec<String>,
    /// Submodules: not imported.
    pub submodules: Vec<String>,
    /// Signed Git commits: imported, but the signature is not kept.
    pub signatures_dropped: usize,
}

/// What [`Repo::export_git`] did.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ExportResult {
    /// Branches and their Git commit now.
    pub branches: Vec<BridgedBranch>,
    /// Commits written to Git.
    pub commits: usize,
    /// Commits that came from Git and came out as the very same Git commit.
    pub identical: usize,
    /// Commits that came from Git.
    pub from_git: usize,
    /// Commits that had private files, which an export always leaves out.
    pub private_left_out: usize,
    /// A new Git repository was created.
    pub created: bool,
}

/// Most files one Git commit may list. A few small trees can list each
/// other into billions.
const MAX_FILES: usize = 1_000_000;
/// Flush imported objects to disk after this many bytes...
const FLUSH_BYTES: usize = 64 << 20;
/// ...or this many objects, whichever comes first.
const FLUSH_OBJECTS: usize = 4096;
/// Stands in for a Git blob id: the import's own `.sc-visibility`.
const IMPORT_POLICY: &str = "import-policy";
/// Most paths listed in each part of an import report.
const LIST_CAP: usize = 200;

/// An empty directory used as `core.hooksPath`, so no hook ever runs.
/// Made once per process with a random name, so nobody can plant one.
fn no_hooks() -> Result<&'static Path> {
    if let Some(d) = NO_HOOKS.get() {
        return Ok(d);
    }
    let d = scratch_dir("no-hooks")?;
    Ok(NO_HOOKS.get_or_init(|| d))
}
static NO_HOOKS: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Deletes the empty folder this process made for [`git`]: the last thing a
/// program does.
pub fn tidy() {
    if let Some(d) = NO_HOOKS.get() {
        let _ = fs::remove_dir(d);
    }
}

/// `dir` as git takes it. The real path of a folder on Windows starts with
/// `\\?\`, and git cannot read a settings file named that way.
pub(crate) fn for_git(dir: &Path) -> PathBuf {
    match dir.to_str() {
        Some(d) if cfg!(windows) => without_verbatim(d).into(),
        _ => dir.to_path_buf(),
    }
}

fn without_verbatim(d: &str) -> String {
    if let Some(share) = d.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{share}");
    }
    match d.strip_prefix(r"\\?\") {
        // Only a drive's path means the same without it.
        Some(p) if p.as_bytes().get(1) == Some(&b':') => p.into(),
        _ => d.into(),
    }
}

/// A `git` command for `dir` with a clean environment. Assumes any git
/// call can be steered by the repository's own config, and closes the
/// ways that run code: hooks (an empty hooks directory), fetching from
/// anywhere (`protocol.allow=never`, no lazy fetch in partial clones:
/// RG-1, RG-2), the file-system monitor, replace refs, and the caller's
/// `GIT_*` variables. Git does not look above `dir` for a repository
/// (RG-5, RG-6).
pub(crate) fn git(dir: &Path) -> Command {
    let mut c = crate::started::program("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            c.env_remove(k);
        }
    }
    let abs = for_git(&std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf()));
    if let Some(parent) = abs.parent() {
        c.env("GIT_CEILING_DIRECTORIES", parent);
    }
    // An unwritable hooks path still runs no hook: Git finds nothing there.
    let hooks = no_hooks().map_or_else(
        |_| std::env::temp_dir().join("sc-no-hooks-unavailable"),
        Path::to_path_buf,
    );
    c.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_PROTOCOL_FROM_USER", "0")
        .arg("--no-replace-objects")
        .arg("-C")
        .arg(&abs)
        .args(["-c", "core.fsmonitor=false", "-c", "protocol.allow=never"])
        .arg("-c")
        .arg(format!("core.hooksPath={}", hooks.display()));
    c
}

fn spawn_err(e: io::Error) -> RepoError {
    if e.kind() == io::ErrorKind::NotFound {
        RepoError::Setup("git is not installed or not on PATH; the Git bridge needs it".into())
    } else {
        RepoError::Io(e)
    }
}

/// Runs a git command and returns its standard output.
fn run(c: &mut Command, what: &str) -> Result<Vec<u8>> {
    c.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let (child, _held) = running::start(c).map_err(spawn_err)?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(RepoError::Usage(format!(
            "git {what} failed: {}",
            err.trim().lines().last().unwrap_or("no message")
        )));
    }
    Ok(out.stdout)
}

fn is_hex_id(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// A long-running `git cat-file --batch`.
struct CatFile {
    child: Child,
    _held: running::Held,
    input: Option<BufWriter<ChildStdin>>,
    output: BufReader<ChildStdout>,
}

impl CatFile {
    fn new(dir: &Path) -> Result<CatFile> {
        let mut c = git(dir);
        c.args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let (mut child, held) = running::start(&mut c).map_err(spawn_err)?;
        let input = Some(BufWriter::new(child.stdin.take().expect("piped")));
        let output = BufReader::new(child.stdout.take().expect("piped"));
        Ok(CatFile {
            child,
            _held: held,
            input,
            output,
        })
    }

    /// Reads one object, which must be of `kind` and what its id says.
    fn get(&mut self, id: &str, kind: &str) -> Result<Vec<u8>> {
        let data = self.unchecked(id, kind)?;
        if git_id(kind, &data, id.len()) != id {
            return Err(RepoError::Usage(format!(
                "Git object {id} has other contents than its id says: somebody changed the files of that repository, or they are damaged. `git fsck` there says more"
            )));
        }
        Ok(data)
    }

    /// The same, for who compares the contents with what was read before.
    fn unchecked(&mut self, id: &str, kind: &str) -> Result<Vec<u8>> {
        let input = self.input.as_mut().expect("open until drop");
        writeln!(input, "{id}")?;
        input.flush()?;
        let mut header = String::new();
        self.output.read_line(&mut header)?;
        let mut parts = header.split_whitespace();
        let (got, ty, size) = (parts.next(), parts.next(), parts.next());
        if got != Some(id) || ty != Some(kind) {
            return Err(RepoError::Usage(format!(
                "Git object {id} is missing or is not a {kind} ({})",
                header.trim()
            )));
        }
        let size: u64 = size
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| RepoError::Usage(format!("git cat-file: bad header {header:?}")))?;
        if size > MAX_OBJECT {
            return Err(RepoError::Usage(format!(
                "Git object {id} is {size} bytes; the Git bridge does not carry files over {MAX_OBJECT} bytes yet"
            )));
        }
        let mut data = vec![0; size as usize];
        self.output.read_exact(&mut data)?;
        let mut nl = [0u8; 1];
        self.output.read_exact(&mut nl)?;
        Ok(data)
    }
}

/// The id Git gives an object. Git does not compare it when it reads one, so a
/// folder could give any contents for a commit that a person looked at.
fn git_id(kind: &str, data: &[u8], hex_len: usize) -> String {
    use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
    let sha1 = hex_len == 40;
    let mut h = Context::new(if sha1 {
        &SHA1_FOR_LEGACY_USE_ONLY
    } else {
        &SHA256
    });
    h.update(format!("{kind} {}\0", data.len()).as_bytes());
    h.update(data);
    let id = h.finish();
    id.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

impl Drop for CatFile {
    fn drop(&mut self) {
        drop(self.input.take());
        let _ = self.child.wait();
    }
}

/// A Git commit, parsed.
struct GitCommit {
    tree: String,
    parents: Vec<String>,
    author: String,
    committer: String,
    message: String,
    signed: bool,
}

fn parse_commit(id: &str, raw: &[u8], hex_len: usize) -> Result<GitCommit> {
    let bad = |why: &str| RepoError::Usage(format!("Git commit {id}: {why}"));
    let (head, message) = match raw.windows(2).position(|w| w == b"\n\n") {
        Some(i) => (&raw[..i], &raw[i + 2..]),
        None => (raw, &b""[..]),
    };
    let head = std::str::from_utf8(head).map_err(|_| bad("header is not UTF-8"))?;
    let mut c = GitCommit {
        tree: String::new(),
        parents: vec![],
        author: String::new(),
        committer: String::new(),
        message: String::from_utf8_lossy(message).into_owned(),
        signed: false,
    };
    for line in head.lines() {
        if line.starts_with(' ') {
            continue; // continuation of a multi-line header (signature)
        }
        let (k, v) = line.split_once(' ').unwrap_or((line, ""));
        match k {
            // Git reads the first `tree` line; so does this.
            "tree" if c.tree.is_empty() => c.tree = v.to_string(),
            "parent" => c.parents.push(v.to_string()),
            "author" if c.author.is_empty() => c.author = v.to_string(),
            "committer" if c.committer.is_empty() => c.committer = v.to_string(),
            "gpgsig" | "gpgsig-sha256" => c.signed = true,
            _ => {}
        }
    }
    if !is_hex_id(&c.tree, hex_len) || c.parents.iter().any(|p| !is_hex_id(p, hex_len)) {
        return Err(bad("bad tree or parent id"));
    }
    Ok(c)
}

/// One file in a flattened Git tree: path, mode, blob id.
type GitFile = (String, u32, String);

/// Every file under a Git tree, with whole paths. Trees already flattened
/// are reused, so a commit that changed one directory costs one directory.
fn flatten(
    cat: &mut CatFile,
    cache: &mut HashMap<String, Arc<Vec<GitFile>>>,
    id: &str,
    hash_len: usize,
    depth: usize,
) -> Result<Arc<Vec<GitFile>>> {
    if let Some(f) = cache.get(id) {
        return Ok(f.clone());
    }
    if depth > MAX_DEPTH {
        return Err(RepoError::Usage(format!(
            "Git tree {id} is nested too deeply"
        )));
    }
    let raw = cat.get(id, "tree")?;
    let mut out = Vec::new();
    let many = || RepoError::Usage(format!("Git tree {id} lists more than {MAX_FILES} files"));
    let mut rest = &raw[..];
    while !rest.is_empty() {
        let bad = || RepoError::Usage(format!("Git tree {id} is malformed"));
        let sp = rest.iter().position(|&b| b == b' ').ok_or_else(bad)?;
        let nul = rest.iter().position(|&b| b == 0).ok_or_else(bad)?;
        if nul < sp || rest.len() < nul + 1 + hash_len {
            return Err(bad());
        }
        let mode = std::str::from_utf8(&rest[..sp])
            .ok()
            .and_then(|m| u32::from_str_radix(m, 8).ok())
            .ok_or_else(bad)?;
        let name = std::str::from_utf8(&rest[sp + 1..nul]).map_err(|_| {
            RepoError::Usage(format!(
                "Git tree {id} has a file name that is not UTF-8; SourceControl stores names as UTF-8"
            ))
        })?;
        if name.is_empty() || name.contains('/') {
            return Err(bad());
        }
        let child = crypto::hex(&rest[nul + 1..nul + 1 + hash_len]);
        rest = &rest[nul + 1 + hash_len..];
        if mode == 0o040000 {
            let inner = flatten(cat, cache, &child, hash_len, depth + 1)?;
            if out.len() + inner.len() > MAX_FILES {
                return Err(many());
            }
            for (p, m, b) in inner.iter() {
                out.push((format!("{name}/{p}"), *m, b.clone()));
            }
        } else {
            out.push((name.to_string(), mode, child));
        }
    }
    let out = Arc::new(out);
    cache.insert(id.to_string(), out.clone());
    Ok(out)
}

/// A Git identity line, `Name <email> seconds +zzzz`, that fast-import
/// accepts and that cannot smuggle a command into its stream.
fn valid_ident(s: &str) -> bool {
    if s.contains(['\n', '\0']) {
        return false;
    }
    let Some(lt) = s.find('<') else { return false };
    let Some(gt) = s.find('>') else { return false };
    if gt < lt || s[gt + 1..].contains(['<', '>']) || s[lt + 1..gt].contains('<') {
        return false;
    }
    let Some(rest) = s[gt + 1..].strip_prefix(' ') else {
        return false;
    };
    let Some((secs, tz)) = rest.split_once(' ') else {
        return false;
    };
    !secs.is_empty()
        && secs.len() <= 12
        && secs.bytes().all(|b| b.is_ascii_digit())
        && tz.len() == 5
        && (tz.starts_with('+') || tz.starts_with('-'))
        && tz[1..].bytes().all(|b| b.is_ascii_digit())
}

/// Name part of a Git identity line, cleaned for [`By`].
fn ident_name(s: &str) -> String {
    let name = s.split('<').next().unwrap_or("").trim();
    let clean: String = name
        .chars()
        .filter(|c| !c.is_control() && !crate::text::is_format_char(*c))
        .take(200)
        .collect();
    if clean.is_empty() {
        "unknown".into()
    } else {
        clean
    }
}

/// Seconds in a Git identity line.
fn ident_time(s: &str) -> u64 {
    s.rsplit(' ')
        .nth(1)
        .and_then(|t| t.parse().ok())
        .unwrap_or(0)
}

/// Path quoted for fast-import. Stored paths cannot hold control
/// characters or backslashes, but may hold `"`.
fn quote(p: &str) -> String {
    let mut s = String::with_capacity(p.len() + 2);
    s.push('"');
    for c in p.chars() {
        if c == '"' || c == '\\' {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('"');
    s
}

/// Stricter of two classes: never, then private, then public.
fn stricter(a: Class, b: Class) -> Class {
    let rank = |c: Class| match c {
        Class::Public => 0,
        Class::Private => 1,
        Class::Never => 2,
    };
    if rank(a) >= rank(b) { a } else { b }
}

/// Which list in [`ImportResult`] a path goes to.
#[derive(Clone, Copy)]
enum List {
    Review,
    Never,
    PrivateSkipped,
    Symlink,
    Submodule,
}

/// One file of a Git commit, classified.
pub(super) struct PlannedFile {
    pub(super) path: String,
    pub(super) class: Class,
    /// Git blob id, or [`IMPORT_POLICY`].
    pub(super) blob: String,
    pub(super) exec: bool,
}

/// One Git commit, read, classified and its paths checked.
struct Plan {
    gc: GitCommit,
    files: Vec<PlannedFile>,
    policy_added: bool,
}

/// Reads Git commits and classifies their files, with caches shared by
/// both passes of an import.
struct Planner {
    cat: CatFile,
    hash_len: usize,
    hex_len: usize,
    import_text: Option<Vec<u8>>,
    import_pol: Arc<Policy>,
    trees: HashMap<String, Arc<Vec<GitFile>>>,
    policies: HashMap<String, Arc<Policy>>,
    classes: HashMap<(String, String), Class>,
    safe_paths: HashSet<String>,
    have_vault: bool,
    skip_private: bool,
    res: ImportResult,
    listed: HashSet<String>,
    /// Fill the report lists (the first pass only).
    report: bool,
}

impl Planner {
    fn list(&mut self, which: List, p: &str) {
        if !self.report || !self.listed.insert(p.to_string()) {
            return;
        }
        let list = match which {
            List::Review => &mut self.res.review,
            List::Never => &mut self.res.never,
            List::PrivateSkipped => &mut self.res.private_skipped,
            List::Symlink => &mut self.res.symlinks,
            List::Submodule => &mut self.res.submodules,
        };
        if list.len() < LIST_CAP {
            list.push(p.to_string());
        }
    }

    fn blob(&mut self, id: &str) -> Result<Vec<u8>> {
        if id == IMPORT_POLICY {
            Ok(self.import_text.clone().unwrap_or_default())
        } else {
            self.cat.get(id, "blob")
        }
    }

    /// Reads and classifies one Git commit. Each file gets the stricter of
    /// this repository's class and the commit's own `.sc-visibility` class:
    /// in Git anyone can change that file in any commit, so it can narrow
    /// what is public but never widen it (RG-4).
    fn plan(&mut self, sha: &str) -> Result<Plan> {
        let short_sha = &sha[..12];
        let raw = self.cat.get(sha, "commit")?;
        let gc = parse_commit(sha, &raw, self.hex_len)?;
        let mut files: Vec<GitFile> =
            (*flatten(&mut self.cat, &mut self.trees, &gc.tree, self.hash_len, 0)?).clone();
        let own = files
            .iter()
            .find(|f| f.0 == policy::POLICY_FILE && matches!(f.1, 0o100644 | 0o100755 | 0o100664))
            .map(|f| f.2.clone());
        let policy_added = own.is_none()
            && self.import_text.is_some()
            && !files.iter().any(|f| f.0 == policy::POLICY_FILE);
        if policy_added {
            files.push((policy::POLICY_FILE.into(), 0o100644, IMPORT_POLICY.into()));
        }
        let pol_key = own.unwrap_or_else(|| IMPORT_POLICY.into());
        if pol_key != IMPORT_POLICY && !self.policies.contains_key(&pol_key) {
            let text = self.cat.get(&pol_key, "blob")?;
            let parsed = Policy::parse(&String::from_utf8_lossy(&text)).map_err(|e| {
                RepoError::Usage(format!(
                    "Git commit {short_sha}: its {} does not parse: {e}",
                    policy::POLICY_FILE
                ))
            })?;
            self.policies.insert(pol_key.clone(), Arc::new(parsed));
        }
        let mut out = Vec::with_capacity(files.len());
        let mut need_vault = 0;
        for (path, mode, blob) in files {
            match mode {
                0o120000 => {
                    self.list(List::Symlink, &path);
                    continue;
                }
                0o160000 => {
                    self.list(List::Submodule, &path);
                    continue;
                }
                0o100644 | 0o100755 | 0o100664 => {}
                m => {
                    return Err(RepoError::Usage(format!(
                        "Git commit {short_sha}: {path:?} has an unknown mode {m:o}"
                    )));
                }
            }
            if !self.safe_paths.contains(&path) {
                check_stored_path(&path).map_err(|_| {
                    RepoError::Usage(format!(
                        "Git commit {short_sha} has the path {path:?}, which is not safe on every OS (or names .sc/.git). Rename it in Git first"
                    ))
                })?;
                self.safe_paths.insert(path.clone());
            }
            let ck = (pol_key.clone(), path.clone());
            let class = match self.classes.get(&ck) {
                Some(c) => *c,
                None => {
                    let mut c = self.import_pol.classify(&path);
                    if let Some(own) = self.policies.get(&pol_key) {
                        c = stricter(c, own.classify(&path));
                    }
                    self.classes.insert(ck, c);
                    c
                }
            };
            match class {
                Class::Never => {
                    self.list(List::Never, &path);
                    continue;
                }
                Class::Private if !self.have_vault => {
                    if self.skip_private {
                        self.list(List::PrivateSkipped, &path);
                    } else {
                        need_vault += 1;
                    }
                    continue;
                }
                _ => {}
            }
            out.push(PlannedFile {
                exec: mode == 0o100755,
                path,
                class,
                blob,
            });
        }
        if need_vault > 0 {
            return Err(RepoError::NeedVault(need_vault));
        }
        Ok(Plan {
            gc,
            files: out,
            policy_added,
        })
    }
}

impl Repo {
    /// Where the history of `tip` meets what this repository's branches
    /// already have: the nearest ancestor of `tip` (fewest steps back) that
    /// some branch here contains. `None` when they share nothing.
    fn fork_point(&self, refs: &Refs, tip: &str) -> Result<Option<String>> {
        let mut known: HashSet<String> = HashSet::new();
        for b in refs.branches.values() {
            if !known.contains(b) {
                known.extend(self.ancestors(b)?);
            }
        }
        let mut seen = HashSet::new();
        let mut q = VecDeque::from([tip.to_string()]);
        while let Some(id) = q.pop_front() {
            if known.contains(&id) {
                return Ok(Some(id));
            }
            if seen.insert(id.clone()) {
                q.extend(self.read_commit(&id)?.parents);
            }
        }
        Ok(None)
    }

    /// Imports a Git repository's branches, with their whole history, into
    /// this repository. Each Git commit becomes one commit here, and
    /// remembers its Git origin. A file is classified by the stricter of
    /// this repository's `.sc-visibility` and the one in the Git commit.
    /// Running it again imports only what is new; a branch only moves
    /// forward. Two passes: the first reads and checks every new commit and
    /// writes nothing, so a public file that looks like a secret anywhere in
    /// the history, or an unsafe path, refuses the import with nothing
    /// written; the second stores them.
    pub fn import_git(
        &self,
        src: &Path,
        opts: &ImportOpts,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<ImportResult> {
        // Git's copy of what this repository follows: `sc github pull` brings
        // it in, after checks that this way would go round.
        let inside = |p: &Path| fs::canonicalize(p).ok();
        if let (Some(s), Some(own)) = (inside(src), inside(&self.dir))
            && s.starts_with(&own)
        {
            return Err(RepoError::Usage(format!(
                "{} is SourceControl's own; `sc github pull` brings in what is there",
                src.display()
            )));
        }
        self.import(src, opts, None, by, v)
    }

    /// [`Repo::import_git`] into branches that only mirror the source's: they
    /// also move back when it rewrote its history.
    pub(crate) fn import_mirror(
        &self,
        src: &Path,
        opts: &ImportOpts,
        mirror: Mirror,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<ImportResult> {
        self.import(src, opts, Some(mirror), by, v)
    }

    fn import(
        &self,
        src: &Path,
        opts: &ImportOpts,
        mirror: Option<Mirror>,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<ImportResult> {
        self.only_noted(self.import_all(src, opts, mirror, by, v))
    }

    fn import_all(
        &self,
        src: &Path,
        opts: &ImportOpts,
        mirror: Option<Mirror>,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<ImportResult> {
        self.may_allow_secrets(by)?;
        if !src.is_dir() {
            return Err(RepoError::Usage(format!(
                "{} is not a directory",
                src.display()
            )));
        }
        let fmt = run(
            git(src).args(["rev-parse", "--show-object-format"]),
            "rev-parse",
        )?;
        let hash_len = match String::from_utf8_lossy(&fmt).trim() {
            "sha1" => 20,
            "sha256" => 32,
            other => {
                return Err(RepoError::Usage(format!(
                    "unknown Git object format {other:?}"
                )));
            }
        };
        let hex_len = hash_len * 2;
        let mut branches = opts.branches.clone();
        if branches.is_empty() {
            let out = run(
                git(src).args(["for-each-ref", "--format=%(refname:strip=2)", "refs/heads/"]),
                "for-each-ref",
            )?;
            branches = String::from_utf8_lossy(&out)
                .lines()
                .map(str::to_string)
                .collect();
        }
        if branches.is_empty() {
            return Err(RepoError::Usage(format!(
                "{} has no branches to import",
                src.display()
            )));
        }
        let mut tips = Vec::new();
        for b in &branches {
            check_branch_name(b)?;
            if mirror.is_none() {
                self.check_not_followed(b)?;
            }
            let out = run(
                git(src).args([
                    "rev-parse",
                    "--verify",
                    "--end-of-options",
                    &format!("refs/heads/{b}^{{commit}}"),
                ]),
                &format!("rev-parse for branch {b:?}"),
            )?;
            let tip = String::from_utf8_lossy(&out).trim().to_string();
            if !is_hex_id(&tip, hex_len) {
                return Err(RepoError::Usage(format!(
                    "Git branch {b:?}: bad id {tip:?}"
                )));
            }
            tips.push(tip);
        }

        // Git commits imported earlier, from the origin each one remembers.
        // A commit's origin is only a claim (anyone who can add a commit
        // can write one), so every one this import builds on is checked
        // against Git below before it is trusted (RG-7).
        let mut map: HashMap<String, String> = HashMap::new();
        let mut seen = HashSet::new();
        let mut q: VecDeque<String> = self.branches()?.into_values().collect();
        while let Some(id) = q.pop_front() {
            if !seen.insert(id.clone()) {
                continue;
            }
            let c = self.read_commit(&id)?;
            if let Some(o) = &c.git
                && is_hex_id(&o.sha, hex_len)
            {
                map.entry(o.sha.clone()).or_insert(id.clone());
            }
            q.extend(c.parents);
        }

        let mut rl = git(src);
        rl.args(["rev-list", "--topo-order", "--reverse"])
            .args(&tips);
        let order = run(&mut rl, "rev-list")?;
        let order: Vec<String> = String::from_utf8_lossy(&order)
            .lines()
            .map(str::to_string)
            .collect();
        let fresh: Vec<&String> = order.iter().filter(|s| !map.contains_key(*s)).collect();

        let import_text: Option<Vec<u8>> =
            match crate::within::read_rules(&self.root, policy::POLICY_FILE, |t| {
                Policy::parse(t).is_ok()
            }) {
                _ if mirror.as_ref().is_some_and(|m| m.private) => None,
                Ok(t) => Some(t),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    mirror.as_ref().and_then(|m| m.rules.clone())
                }
                Err(e) => return Err(e.into()),
            };
        let mut pl = Planner {
            cat: CatFile::new(src)?,
            hash_len,
            hex_len,
            import_pol: Arc::new(Policy::parse(&String::from_utf8_lossy(
                import_text.as_deref().unwrap_or_default(),
            ))?),
            import_text,
            trees: HashMap::new(),
            policies: HashMap::new(),
            classes: HashMap::new(),
            safe_paths: HashSet::new(),
            have_vault: v.is_some(),
            skip_private: opts.skip_private,
            res: ImportResult::default(),
            listed: HashSet::new(),
            report: true,
        };
        pl.res.known = order.len() - fresh.len();

        // Pass 1: check everything, write nothing.
        let in_run: HashSet<&str> = fresh.iter().map(|s| s.as_str()).collect();
        // Public files, by what they held when they were judged.
        let mut scanned: HashMap<String, String> = HashMap::new();
        let mut known = match fresh.is_empty() {
            true => Known::default(),
            false => self.known_private(&pl.import_pol, v)?,
        };
        let mut asked = Asked::new(self, &mut pl, &in_run)?;
        let mut looked: HashSet<String> = HashSet::new();
        let mut path_sets: HashMap<String, [u8; 32]> = HashMap::new();
        let mut boundary: BTreeSet<String> = BTreeSet::new();
        for t in &tips {
            if map.contains_key(t) {
                boundary.insert(t.clone());
            }
        }
        for sha in &fresh {
            let plan = pl.plan(sha)?;
            let short_sha = &sha[..12];
            for p in &plan.gc.parents {
                if map.contains_key(p) {
                    boundary.insert(p.clone());
                } else if !in_run.contains(p.as_str()) {
                    return Err(RepoError::Usage(format!(
                        "Git commit {short_sha} has a parent {p} that is not in the history (a shallow clone?). Import from a full clone"
                    )));
                }
            }
            for f in &plan.files {
                known.comes(f, short_sha);
                if f.class != Class::Public {
                    if known.any_never() && looked.insert(f.blob.clone()) {
                        let data = pl.blob(&f.blob)?;
                        let hash = content_hash(&data);
                        known.holds(self, f, short_sha, &data, &hash)?;
                    }
                    continue;
                }
                if f.blob == IMPORT_POLICY || scanned.contains_key(&f.blob) {
                    continue;
                }
                let data = pl.cat.get(&f.blob, "blob")?;
                let hash = content_hash(&data);
                known.holds(self, f, short_sha, &data, &hash)?;
                let scan = crate::scan::scan_bytes(&data);
                let secrets = Secrets::of(&scan);
                match policy::check_scanned(&pl.import_pol, &f.path, Some(scan)).verdict {
                    // The rest of the history is looked at first: a person
                    // is asked about all of it once.
                    Verdict::Block => {
                        asked.about(self, f, sha, data, secrets)?;
                        if asked.found.len() >= answered::MOST {
                            return asked.too_many(self);
                        }
                    }
                    Verdict::Review => {
                        let path = f.path.clone();
                        pl.list(List::Review, &path);
                    }
                    _ => {}
                }
                scanned.insert(f.blob.clone(), hash);
            }
            let mut set = blake3::Hasher::new();
            for f in &plan.files {
                set.update(f.path.as_bytes());
                set.update(&[0]);
            }
            let set: [u8; 32] = set.finalize().into();
            if plan.gc.parents.first().and_then(|p| path_sets.get(p)) != Some(&set) {
                let all: Vec<String> = plan.files.iter().map(|f| f.path.clone()).collect();
                check_checkout_paths(&format!("Git commit {short_sha}"), &all, true).map_err(
                    |e| RepoError::Usage(format!("{e}. Rename one of them in Git first")),
                )?;
            }
            path_sets.insert(sha.to_string(), set);
            if plan.gc.signed {
                pl.res.signatures_dropped += 1;
            }
        }
        asked.done(self)?;
        // As a commit does, before anything is written (T45).
        let opens = known.opens();
        if !opens.is_empty() {
            if !self.exposure_ok || by.agent.is_some() {
                return Err(RepoError::ImportOpens {
                    files: opens.into_iter().map(|o| o.0).collect(),
                    agent: by.agent.is_some(),
                });
            }
            self.say_opened(opens.into_iter().filter(|o| o.1).map(|o| o.0));
        }
        pl.report = false;
        for sha in &boundary {
            self.verify_origin(&mut pl, sha, &map[sha], &map, v)?;
        }

        #[cfg(test)]
        stream::tests::judged();
        // Pass 2: store. Objects go to disk in batches; each commit object
        // only after everything beneath it, and after its private manifest.
        let mut keys: HashMap<(String, bool), String> = HashMap::new();
        let mut manifests: HashMap<String, (Option<String>, PrivateManifest)> = HashMap::new();
        let mut pending: Vec<(String, Vec<u8>)> = Vec::new();
        let mut pending_bytes = 0usize;
        let mut pending_private: Vec<(String, Vec<u8>)> = Vec::new();
        let mut pending_local: Vec<(String, PrivateManifest)> = Vec::new();
        let flush = |pending: &mut Vec<(String, Vec<u8>)>,
                     private: &mut Vec<(String, Vec<u8>)>,
                     local: &mut Vec<(String, PrivateManifest)>|
         -> Result<()> {
            if !private.is_empty() {
                let items: Vec<(String, &[u8])> = private
                    .iter()
                    .map(|(n, d)| (n.clone(), d.as_slice()))
                    .collect();
                v.expect("private files need the vault").put_many(&items)?;
                private.clear();
            }
            self.write_in_order(pending)?;
            pending.clear();
            for (id, m) in local.drain(..) {
                self.save_local_private(&id, &m, false)?;
            }
            Ok(())
        };
        for sha in &fresh {
            let plan = pl.plan(sha)?;
            let parents: Vec<String> = plan.gc.parents.iter().map(|p| map[p].clone()).collect();
            let mut tree_files = BTreeMap::new();
            let mut manifest = PrivateManifest::default();
            let mut exec = Vec::new();
            for f in &plan.files {
                let public = f.class == Class::Public;
                let ck = (f.blob.clone(), public);
                let key = match keys.get(&ck) {
                    Some(k) => k.clone(),
                    None => {
                        let judged = public && f.blob != IMPORT_POLICY;
                        let data = match judged {
                            true => pl.cat.unchecked(&f.blob, "blob")?,
                            false => pl.blob(&f.blob)?,
                        };
                        // The source may be anyone's, and change meanwhile.
                        if judged && scanned.get(&f.blob) != Some(&content_hash(&data)) {
                            return Err(RepoError::Usage(format!(
                                "{} in {} changed while it was being imported; run it again",
                                f.path,
                                src.display()
                            )));
                        }
                        let key = if public {
                            let full = framed("blob", &data);
                            let id = crypto::hex(&crypto::public_id(&full));
                            pending_bytes += full.len();
                            pending.push((id.clone(), full));
                            id
                        } else {
                            let h = content_hash(&data);
                            let name = blob_name(&self.id, &h);
                            if !v.expect("checked in pass 1").contains(&name)? {
                                pending_bytes += data.len();
                                pending_private.push((name, data));
                            }
                            h
                        };
                        keys.insert(ck, key.clone());
                        key
                    }
                };
                if public {
                    if f.exec {
                        exec.push(f.path.clone());
                    }
                    tree_files.insert(f.path.clone(), key);
                } else {
                    manifest.files.insert(f.path.clone(), key);
                }
            }
            let token = if manifest.files.is_empty() {
                None
            } else {
                match parents.first().and_then(|p| manifests.get(p)) {
                    Some((t, m)) if t.is_some() && m.files == manifest.files => {
                        manifest.salt.clone_from(&m.salt);
                        t.clone()
                    }
                    _ => {
                        let t = manifest.new_token()?;
                        let raw = serde_json::to_vec(&manifest)
                            .map_err(|e| RepoError::Corrupt(e.to_string()))?;
                        pending_private.push((manifest_name(&self.id, &t), raw));
                        Some(t)
                    }
                }
            };
            let tree = self.write_tree(&tree_files, &mut pending)?;
            // Which parents have other private files, and whether whoever
            // imports knew them: Git has those of every commit of this run,
            // and only a vault those of before.
            let mut knew = Vec::new();
            for (p, sha) in parents.iter().zip(&plan.gc.parents) {
                let before = boundary.contains(sha);
                let had = match before {
                    true => self.read_commit(p)?.private,
                    false => manifests.get(p).and_then(|m| m.0.clone()),
                };
                if had.is_some() && had != token {
                    let one = std::slice::from_ref(p);
                    knew.push(!before || self.replaces_private(one, token.as_ref(), v)?);
                }
            }
            let commit = Commit {
                format: FORMAT,
                parents,
                tree,
                private: token.clone(),
                replaces_private: !knew.is_empty() && !knew.contains(&false),
                message: plan.gc.message,
                by: By {
                    person: Some(ident_name(&plan.gc.author)),
                    agent: None,
                    model: None,
                },
                time: ident_time(&plan.gc.author),
                exposed: vec![],
                git: Some(GitOrigin {
                    sha: sha.to_string(),
                    author: plan.gc.author,
                    committer: plan.gc.committer,
                    exec,
                    policy_added: plan.policy_added,
                }),
            };
            let whose = Whose::Git(&manifests);
            let (id, full) = self
                .new_commit(&commit, Some(&manifest.files), whose, v)
                .map_err(|e| match e {
                    RepoError::WouldLose(_) => RepoError::ImportWouldLose(sha.to_string()),
                    e => e,
                })?;
            pending_bytes += full.len();
            pending.push((id.clone(), full));
            if token.is_some() {
                pending_local.push((id.clone(), manifest.clone()));
            }
            manifests.insert(id.clone(), (token, manifest));
            map.insert(sha.to_string(), id);
            pl.res.commits += 1;
            if pending_bytes >= FLUSH_BYTES || pending.len() >= FLUSH_OBJECTS {
                flush(&mut pending, &mut pending_private, &mut pending_local)?;
                pending_bytes = 0;
            }
        }
        flush(&mut pending, &mut pending_private, &mut pending_local)?;
        let mut res = std::mem::take(&mut pl.res);
        drop(pl);

        // Branches move last, under the lock, and only forward.
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        let mut moves = Vec::new();
        for (b, tip) in branches.iter().zip(&tips) {
            let new = map[tip].clone();
            let old = refs.branches.get(b).cloned();
            if let Some(o) = &old
                && *o != new
                && mirror.is_none()
                && !self.ancestors(&new)?.contains(o)
            {
                return Err(RepoError::Usage(format!(
                    "branch {b:?} here has commits the Git branch does not; nothing was moved. Import into a new repository, or move those commits away first"
                )));
            }
            moves.push((b.clone(), old, new));
        }
        // A repository with no commits yet takes Git's current branch.
        // Git's current branch even when this repository's default name
        // (`main`) is imported too (RI-3).
        if refs.branches.is_empty() {
            let head = run(
                git(src).args(["symbolic-ref", "--short", "-q", "HEAD"]),
                "symbolic-ref",
            )
            .map(|o| String::from_utf8_lossy(&o).trim().to_string())
            .unwrap_or_default();
            refs.head = if branches.contains(&head) {
                head
            } else if branches.contains(&refs.head) {
                refs.head.clone()
            } else {
                branches[0].clone()
            };
            // Not written yet: the moves below write it with the first
            // branch, and a refused import leaves HEAD as it was.
        }
        // Imported history is checked against the branch rules and the
        // file locks like a push, every branch before any moves (RL-15).
        // The commits name their Git authors, so an agent that runs the
        // import is held to what it may change itself: `agent-deny` paths
        // and the rules file.
        // Every branch is judged against the branches here before this
        // import, never against others it brings in: those carry the
        // incoming rules and commits, which must not decide their own
        // protection or freezes (RI-1, RI-2). The one exception is an empty
        // repository: its first branch (this repository's HEAD branch, put
        // first) sets up the rules, as a first push does, and the rest are
        // judged by that branch alone (review of #28).
        moves.sort_by_key(|(b, _, _)| *b != refs.head);
        let empty = refs.branches.is_empty();
        let mut seen = Pretend::new(&refs);
        for (b, old, new) in &moves {
            if old.as_deref() == Some(new.as_str()) {
                continue;
            }
            let refs: &Refs = &seen;
            match old {
                Some(o) if mirror.is_some() && !self.is_ancestor(o, new)? => {
                    self.check_rewrite(b, o, v)?;
                }
                _ => self.check_received_rules(refs, b, old.as_deref(), new, v)?,
            }
            // A branch new here is compared with where it forks from what
            // is already here, under that commit's rules (RV-4). With no
            // such commit, every file counts as added, under the rules of
            // every branch here (not the working tree's file, which the
            // agent can edit). An empty repository has no rules yet: its
            // first import sets them up, as its first push does.
            let base = match old {
                Some(o) => Some(Some(o.clone())),
                None if refs.branches.is_empty() => None,
                None => Some(self.fork_point(refs, new)?),
            };
            if let (Some(agent), Some(base)) = (&by.agent, base) {
                let (before, govs) = match &base {
                    Some(o) => (
                        self.snapshot_visible(o, v)?,
                        vec![self.branch_rules(b, Some(o), v)?],
                    ),
                    None => (
                        Snapshot::new(),
                        refs.branches
                            .iter()
                            .map(|(n, t)| self.branch_rules(n, Some(t), v))
                            .collect::<Result<Vec<_>>>()?,
                    ),
                };
                for ch in diff_snapshots(&before, &self.snapshot_visible(new, v)?) {
                    if ch.path == gov::GOV_FILE {
                        return Err(RepoError::Governance(format!(
                            "an agent cannot change {} on {b}, by import either; a person runs this import",
                            gov::GOV_FILE
                        )));
                    }
                    if let Some(line) = govs.iter().find_map(|g| g.agent_denied(agent, &ch.path)) {
                        return Err(RepoError::Governance(format!(
                            "agent {agent} may not change {} on {b} (line {line}), by import either; a person runs this import",
                            ch.path
                        )));
                    }
                }
            }
            self.check_received_locks(refs, old.as_deref(), new)?;
            // From a copy it goes to the shared side by a push, which asks.
            if self.bare || self.remote().is_none() {
                self.check_kept(self, refs, &self.maybe_new(self, refs, b, new)?)?;
            }
            if empty && seen.branches.is_empty() {
                seen.at(b, new);
            }
        }
        for (b, old, new) in moves {
            if old.as_deref() == Some(new.as_str()) {
                res.branches.push(BridgedBranch {
                    name: b,
                    tip: new,
                    outcome: "up-to-date",
                });
                continue;
            }
            // One whose rules would let everyone read more waits for a person,
            // and the others go on. Nothing that came in is lost.
            let to = match self.may_move(&refs, &b, Some(&new), Way::Import, by, v) {
                Err(e @ RepoError::RulesArrive { .. }) => {
                    res.asks.push(e.to_string());
                    res.branches.push(BridgedBranch {
                        name: b,
                        tip: old.unwrap_or(new),
                        outcome: "waits",
                    });
                    continue;
                }
                to => to?,
            };
            let mut here = None;
            if refs.head == b && !self.bare {
                if self.read_merge_state().is_some() {
                    return Err(RepoError::Usage(
                        "a merge is in progress: commit or `sc merge --abort` first".into(),
                    ));
                }
                if old.is_none() {
                    self.check_uncommitted_stay_private(&new, v)?;
                }
                let work = match &old {
                    Some(_) => self.refuse_dirty()?,
                    None => vec![],
                };
                let (cur, next) = self.side_by_side(old.as_deref(), &new, v)?;
                self.checkout(&cur, &next, &BTreeMap::new(), &work, v)?;
                self.note_next(&new, &next)?;
                here = Some(next);
            }
            let mut outcome = match &old {
                None => "created",
                Some(o) if !self.ancestors(&new)?.contains(o) => "rewritten",
                _ => "updated",
            };
            if outcome == "rewritten"
                && let (Some(m), Some(o)) = (&mirror, &old)
                && m.tips.get(&b) != Some(o)
            {
                // Not where the source left it: work of somebody's own.
                res.kept.push(self.back_up(&mut refs, &b, o, by)?);
                outcome = "replaced";
            }
            self.move_branch(&mut refs, to, by)?;
            if let Some(next) = here {
                self.landed(&next)?;
            }
            res.branches.push(BridgedBranch {
                name: b,
                tip: new,
                outcome,
            });
        }
        Ok(res)
    }

    /// A branch that mirrors the source's goes back with it when the source
    /// rewrote its history, but not where the rules here keep history.
    fn check_rewrite(&self, branch: &str, old: &str, v: Option<&Vault>) -> Result<()> {
        let gov = self.branch_rules(branch, Some(old), v)?;
        let today = (now() / 86_400) as i64;
        if gov.hold || gov.is_protected_branch(branch) || gov.frozen(branch, today).is_some() {
            return Err(RepoError::Governance(format!(
                "the source rewrote the history of {branch}, and the rules here keep that branch as it was (protected, held or frozen). Nothing was brought in"
            )));
        }
        Ok(())
    }

    /// After the source rewrote its history from `old` to `new`: moves
    /// `branch` along if it holds nothing of its own. `false`: it does, or a
    /// rule keeps it as it was, and a person decides. `over`: that person
    /// said to go on from the source's; what stands there is kept on a backup
    /// branch.
    pub(crate) fn follow_rewrite(
        &self,
        branch: &str,
        old: &str,
        new: &str,
        over: bool,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<bool> {
        // In a shared repository nobody looks: as for any landing there, what
        // is public and the rules are a person's to change.
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        let Some(at) = refs.branches.get(branch).cloned() else {
            return Ok(false);
        };
        if over {
            self.check_rewrite(branch, &at, v)?;
            if self.read_merge_state().is_some() {
                return Err(RepoError::Usage(
                    "a merge is in progress: commit or `sc merge --abort` first".into(),
                ));
            }
        } else if by.agent.is_some()
            || !self.is_ancestor(&at, old)?
            || self.read_merge_state().is_some()
            || self.check_rewrite(branch, &at, v).is_err()
            || self.bare && !self.same_rules(&at, new, v)?
        {
            return Ok(false);
        }
        self.check_received_locks(&refs, Some(&at), new)?;
        self.check_received_names(&refs, Some(&at), new)?;
        let to = match self.may_move(&refs, branch, Some(new), Way::Rewritten, by, v) {
            Err(RepoError::RulesArrive { .. }) if !over => return Ok(false),
            to => to?,
        };
        let mut here = None;
        if refs.head == branch && !self.bare {
            let (mut cur, next) = self.side_by_side(Some(&at), new, v)?;
            let work = self.clean_or_going_on(&mut cur, &next)?;
            self.checkout(&cur, &next, &BTreeMap::new(), &work, v)?;
            self.note_next(new, &next)?;
            here = Some(next);
        }
        if over {
            self.back_up(&mut refs, branch, &at, by)?;
        }
        self.move_branch(&mut refs, to, by)?;
        if let Some(next) = here {
            self.landed(&next)?;
        }
        Ok(true)
    }

    /// Whether the `.sc-` files of two commits are the same. Not when private
    /// files changed that cannot be read here: one of them could be a rule.
    pub(crate) fn same_rules(&self, a: &str, b: &str, v: Option<&Vault>) -> Result<bool> {
        if v.is_none() && self.read_commit(a)?.private != self.read_commit(b)?.private {
            return Ok(false);
        }
        let (a, b) = (self.snapshot_visible(a, v)?, self.snapshot_visible(b, v)?);
        let mut rules = a.keys().chain(b.keys()).filter(|p| p.starts_with(".sc-"));
        Ok(rules.all(|p| a.get(p) == b.get(p)))
    }

    /// Before the first commit nothing says that a file here was private, so
    /// no commit would ask before it stores it in the open (RV96-28). Refuses
    /// `new` when its rules would make a file public that is private now.
    fn check_uncommitted_stay_private(&self, new: &str, v: Option<&Vault>) -> Result<()> {
        let files = self.snapshot_visible(new, v)?;
        let Some(rules) = files.get(policy::POLICY_FILE) else {
            return Ok(());
        };
        let text = self.read_entry(rules, v)?;
        let then = Policy::parse(&String::from_utf8_lossy(&text))?;
        let open = self
            .working_snapshot(&Policy::load(&self.root)?)?
            .into_iter()
            .find(|(p, e)| {
                e.class == Class::Private
                    && !files.contains_key(p)
                    && then.classify(p) == Class::Public
            });
        match open {
            Some((p, _)) => Err(RepoError::Usage(format!(
                "refused: {p} is yours, private and not committed yet, and the {} that comes in would make it public. Commit it first (that asks for a vault), or move it away",
                policy::POLICY_FILE
            ))),
            None => Ok(()),
        }
    }

    /// In a repository that holds nothing but the branches that follow
    /// GitHub: makes the first branch of one's own, where GitHub's is, and
    /// makes it the current one. `own` names it for a branch of GitHub's;
    /// `first`: which one, when the current branch does not say.
    pub(crate) fn begin(&self, first: &str, own: &dyn Fn(&str) -> String, by: &By) -> Result<bool> {
        let prefix = crate::github::link::PREFIX;
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        if !refs
            .branches
            .keys()
            .all(|b| b.starts_with(prefix) || b.starts_with("backup/"))
        {
            return Ok(false);
        }
        let from = [refs.head.clone(), format!("{prefix}{first}")]
            .into_iter()
            .find(|b| b.starts_with(prefix) && refs.branches.contains_key(b));
        let Some(from) = from else {
            return Ok(false);
        };
        let tip = refs.branches[&from].clone();
        let name = own(&from[prefix.len()..]);
        // Not judged as a new branch: like a first push it only says where
        // the work here starts, at a commit that GitHub has.
        refs.head = name.clone();
        let to = self.may_move(&refs, &name, Some(&tip), Way::Branch, by, None)?;
        self.move_branch(&mut refs, to, by)?;
        Ok(true)
    }

    /// Checks that commit `id` here really is Git commit `sha`, before an
    /// import builds on it: same parents, message, author and committer,
    /// and every file it holds (public, or private when the vault is open)
    /// has Git's contents at that path. Independent of the policy, which
    /// may have changed since. A forged origin cannot make a re-import
    /// adopt other contents (RG-7).
    fn verify_origin(
        &self,
        pl: &mut Planner,
        sha: &str,
        id: &str,
        map: &HashMap<String, String>,
        v: Option<&Vault>,
    ) -> Result<()> {
        let c = self.read_commit(id)?;
        let o = c.git.clone().expect("found through its origin");
        let raw = pl.cat.get(sha, "commit")?;
        let gc = parse_commit(sha, &raw, pl.hex_len)?;
        let files = flatten(&mut pl.cat, &mut pl.trees, &gc.tree, pl.hash_len, 0)?;
        let in_git: HashMap<&str, &str> = files
            .iter()
            .filter(|f| matches!(f.1, 0o100644 | 0o100755 | 0o100664))
            .map(|f| (f.0.as_str(), f.2.as_str()))
            .collect();
        let differs = |what: &str| {
            RepoError::Usage(format!(
                "commit {} here says it was imported from Git commit {}, but its {what} differs from Git's. Nothing was imported; find out where that commit came from",
                &id[..12],
                &sha[..12]
            ))
        };
        let parents: Option<Vec<String>> = gc.parents.iter().map(|p| map.get(p).cloned()).collect();
        if parents.as_ref() != Some(&c.parents) {
            return Err(differs("parents"));
        }
        if c.message != gc.message || o.author != gc.author || o.committer != gc.committer {
            return Err(differs("message or author"));
        }
        let public = self.public_snapshot(id, &c)?;
        let mut check = |path: &str, key: &str, private: bool| -> Result<()> {
            if o.policy_added && path == policy::POLICY_FILE && !private {
                return Ok(());
            }
            let Some(blob) = in_git.get(path) else {
                return Err(differs(&format!("file list ({path:?} is not in Git)")));
            };
            let data = pl.cat.get(blob, "blob")?;
            let want = if private {
                content_hash(&data)
            } else {
                blob_id(&data)
            };
            if want != key {
                return Err(differs(&format!("contents of {path:?}")));
            }
            Ok(())
        };
        for (p, e) in public.iter() {
            check(p, &e.key, false)?;
        }
        if v.is_some() {
            for (p, h) in self.read_private(&c, id, v)?.files {
                check(&p, &h, true)?;
            }
        }
        for p in &o.exec {
            if !files.iter().any(|f| f.0 == *p && f.1 == 0o100755) {
                return Err(differs("executable files"));
            }
        }
        Ok(())
    }

    /// Writes branches and their history to a Git repository at `dst`
    /// (created, bare, if it does not exist). Only public files go out:
    /// private and `never` files are never exported. Commits that came from
    /// Git come out as the same Git commits when all their files were public.
    /// Git refuses to move a branch that is not a fast-forward.
    pub fn export_git(&self, dst: &Path, branches: &[String]) -> Result<ExportResult> {
        let refs = self.read_refs()?;
        let names: Vec<String> = if branches.is_empty() {
            let own = refs.branches.keys().filter(|b| *b != SEALED);
            own.cloned().collect()
        } else {
            branches.to_vec()
        };
        let mut tips = Vec::new();
        for b in &names {
            check_branch_name(b)?;
            if b.split('/')
                .any(|p| p.starts_with('.') || p.ends_with(".lock"))
            {
                return Err(RepoError::Usage(format!(
                    "Git does not allow the branch name {b:?}"
                )));
            }
            tips.push(
                refs.branches
                    .get(b)
                    .cloned()
                    .ok_or_else(|| RepoError::Usage(format!("no branch named {b:?}")))?,
            );
        }
        if names.is_empty() {
            return Err(RepoError::Usage("no branches to export".into()));
        }
        let mut res = ExportResult::default();
        let is_git =
            dst.exists() && run(git(dst).args(["rev-parse", "--git-dir"]), "rev-parse").is_ok();
        if !is_git {
            // Never mix Git's files into a folder that holds others: a
            // `config` file there would become Git's config (RG-8).
            if dst.exists() && fs::read_dir(dst)?.next().is_some() {
                return Err(RepoError::Usage(format!(
                    "{} is not empty and not a Git repository; export to a new folder or an existing Git repository",
                    dst.display()
                )));
            }
            fs::create_dir_all(dst)?;
            run(git(dst).args(["init", "--bare", "-q"]), "init")?;
            res.created = true;
        }

        // Parents before children.
        let mut order: Vec<String> = Vec::new();
        let mut done: HashSet<String> = HashSet::new();
        for tip in &tips {
            let mut stack = vec![(tip.clone(), false)];
            while let Some((id, expanded)) = stack.pop() {
                if done.contains(&id) {
                    continue;
                }
                if expanded {
                    done.insert(id.clone());
                    order.push(id);
                    continue;
                }
                stack.push((id.clone(), true));
                for p in self.read_commit(&id)?.parents.into_iter().rev() {
                    if !done.contains(&p) {
                        stack.push((p, false));
                    }
                }
            }
        }

        let marks_file = scratch_dir("git-export")?.join("marks");
        let mut c = git(dst);
        c.arg("fast-import")
            .arg("--quiet")
            .arg("--done")
            .arg(format!("--export-marks={}", marks_file.display()))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let (mut child, _held) = running::start(&mut c).map_err(spawn_err)?;
        let mut stderr = child.stderr.take().expect("piped");
        let err_reader = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = stderr.read_to_string(&mut s);
            s
        });
        let scratch_ref = format!("refs/heads/{}", names[0]);
        let written = (|| -> Result<HashMap<String, usize>> {
            let mut w = BufWriter::new(child.stdin.take().expect("piped"));
            let mut blob_marks: HashMap<String, usize> = HashMap::new();
            let mut commit_marks: HashMap<String, usize> = HashMap::new();
            let mut next = 1usize;
            for id in &order {
                let c = self.read_commit(id)?;
                let mut snap = (*self.public_snapshot(id, &c)?).clone();
                if c.git.as_ref().is_some_and(|o| o.policy_added) {
                    snap.remove(policy::POLICY_FILE);
                }
                for (path, e) in &snap {
                    if blob_marks.contains_key(&e.key) {
                        continue;
                    }
                    let data = self.get_object("blob", &e.key).map_err(|x| match x {
                        RepoError::TooLarge(_, n) => RepoError::Usage(format!(
                            "{path} is {n} bytes; the Git bridge does not carry files over {MAX_OBJECT} bytes yet"
                        )),
                        x => x,
                    })?;
                    write!(w, "blob\nmark :{next}\ndata {}\n", data.len())?;
                    w.write_all(&data)?;
                    w.write_all(b"\n")?;
                    blob_marks.insert(e.key.clone(), next);
                    next += 1;
                }
                let origin = c.git.as_ref();
                let synth = || {
                    let name: String =
                        c.by.display()
                            .chars()
                            .filter(|ch| !matches!(ch, '<' | '>' | '\n' | '\0'))
                            .collect();
                    let name = name.trim();
                    let name = if name.is_empty() { "unknown" } else { name };
                    format!("{name} <> {} +0000", c.time)
                };
                let author = origin
                    .map(|o| o.author.clone())
                    .filter(|a| valid_ident(a))
                    .unwrap_or_else(synth);
                let committer = origin
                    .map(|o| o.committer.clone())
                    .filter(|a| valid_ident(a))
                    .unwrap_or_else(synth);
                if c.parents.is_empty() {
                    // Otherwise fast-import would take the ref's last commit as parent.
                    writeln!(w, "reset {scratch_ref}")?;
                }
                writeln!(w, "commit {scratch_ref}\nmark :{next}")?;
                writeln!(w, "author {author}\ncommitter {committer}")?;
                write!(w, "data {}\n{}\n", c.message.len(), c.message)?;
                for (i, p) in c.parents.iter().enumerate() {
                    let m = commit_marks.get(p).ok_or_else(|| {
                        RepoError::Corrupt(format!("commit {id}: parent {p} not exported first"))
                    })?;
                    writeln!(w, "{} :{m}", if i == 0 { "from" } else { "merge" })?;
                }
                writeln!(w, "deleteall")?;
                let exec: HashSet<&str> = origin
                    .map(|o| o.exec.iter().map(String::as_str).collect())
                    .unwrap_or_default();
                for (p, e) in snap.iter() {
                    let mode = if exec.contains(p.as_str()) {
                        "100755"
                    } else {
                        "100644"
                    };
                    writeln!(w, "M {mode} :{} {}", blob_marks[&e.key], quote(p))?;
                }
                writeln!(w)?;
                commit_marks.insert(id.clone(), next);
                next += 1;
                if origin.is_some() {
                    res.from_git += 1;
                }
                if c.private.is_some() {
                    res.private_left_out += 1;
                }
            }
            for (b, tip) in names.iter().zip(&tips) {
                writeln!(w, "reset refs/heads/{b}\nfrom :{}\n", commit_marks[tip])?;
            }
            writeln!(w, "done")?;
            w.flush()?;
            Ok(commit_marks)
        })();
        let status = child.wait()?;
        let err = err_reader.join().unwrap_or_default();
        let commit_marks = match written {
            Ok(m) if status.success() => m,
            Ok(_) | Err(RepoError::Io(_)) if !status.success() => {
                let _ = fs::remove_dir_all(marks_file.parent().expect("has parent"));
                return Err(RepoError::Usage(format!(
                    "git fast-import refused the export (nothing was changed in Git): {}",
                    err.trim().lines().last().unwrap_or("no message")
                )));
            }
            Ok(_) => unreachable!("handled above"),
            Err(e) => {
                let _ = fs::remove_dir_all(marks_file.parent().expect("has parent"));
                return Err(e);
            }
        };
        let marks = fs::read_to_string(&marks_file);
        let _ = fs::remove_dir_all(marks_file.parent().expect("has parent"));
        let mut by_mark: HashMap<usize, String> = HashMap::new();
        for line in marks?.lines() {
            if let Some((m, sha)) = line.strip_prefix(':').and_then(|l| l.split_once(' '))
                && let Ok(m) = m.parse()
            {
                by_mark.insert(m, sha.to_string());
            }
        }
        for id in &order {
            let sha = by_mark.get(&commit_marks[id]);
            if let (Some(o), Some(sha)) = (self.read_commit(id)?.git.as_ref(), sha)
                && o.sha == *sha
            {
                res.identical += 1;
            }
        }
        res.commits = order.len();
        for (b, tip) in names.iter().zip(&tips) {
            res.branches.push(BridgedBranch {
                name: b.clone(),
                tip: by_mark.get(&commit_marks[tip]).cloned().unwrap_or_default(),
                outcome: "updated",
            });
        }
        if res.created && names.contains(&refs.head) {
            run(
                git(dst).args(["symbolic-ref", "HEAD", &format!("refs/heads/{}", refs.head)]),
                "symbolic-ref",
            )?;
        }
        Ok(res)
    }
}

/// What a history holds that looks like a secret, and what a person said of
/// it.
struct Asked {
    /// By Git's id of the contents. What the person named, whether each was
    /// named by itself, and whether it was asked about.
    named: HashMap<(String, answered::Place), (String, bool, bool)>,
    /// Let in here before; read when it is needed.
    answered: Option<HashSet<answered::Spot>>,
    alike: Alike,
    /// What the list says, and what is so. Both by Git's id of the contents.
    told: answered::Told,
    keys: HashMap<String, String>,
    /// The files, as the refusal names them.
    files: Vec<String>,
    found: Vec<LooksSecret>,
}

/// One place in one version of a file, by Git's id.
fn key(blob: &str, (line, column): answered::Place) -> String {
    format!("{blob}:{line}:{column}")
}

impl Asked {
    fn new(r: &Repo, pl: &mut Planner, new: &HashSet<&str>) -> Result<Asked> {
        let mut named = HashMap::new();
        // Commit by commit, and of each only the files that are named: a list
        // can name many commits of a large project.
        let mut paths: HashMap<&str, HashSet<&str>> = HashMap::new();
        for each in r.let_through.each() {
            let (_, id, path, ..) = each?;
            if new.contains(id) {
                paths.entry(id).or_default().insert(path);
            }
        }
        // Also the ones that others are said to be the same as.
        let list = &r.let_through.list;
        let same = list.iter().filter_map(|l| l.same_as.as_ref());
        for (id, path, _) in same.clone().filter_map(|n| answered::split_name(n)) {
            if new.contains(id) {
                paths.entry(id).or_default().insert(path);
            }
        }
        let mut files: HashMap<(&str, &str), String> = HashMap::new();
        for (id, paths) in &paths {
            for f in pl.plan(id)?.files {
                if let Some(p) = paths.get(f.path.as_str()) {
                    files.insert((id, p), f.blob);
                }
            }
        }
        let mut keys = HashMap::new();
        for n in list.iter().map(|l| &l.name).chain(same) {
            if let Some((id, path, place)) = answered::split_name(n)
                && let Some(b) = files.get(&(id, path))
            {
                keys.insert(n.clone(), key(b, place));
            }
        }
        for each in r.let_through.each() {
            let (name, id, path, place, one) = each?;
            let blob = files.get(&(id, path)).cloned();
            match blob {
                Some(b) => {
                    let n = named
                        .entry((b, place))
                        .or_insert_with(|| (name.to_string(), one, false));
                    n.1 |= one;
                }
                None if one => {
                    return Err(RepoError::Usage(format!(
                        "--allow-secret {name}: no commit that comes in has such a file"
                    )));
                }
                // Of a list: that commit is here already, or gone.
                None => {}
            }
        }
        Ok(Asked {
            named,
            answered: None,
            alike: Alike::default(),
            told: Default::default(),
            keys,
            files: vec![],
            found: vec![],
        })
    }

    /// The public file `f` of Git commit `sha` holds `secrets`.
    fn about(
        &mut self,
        r: &Repo,
        f: &PlannedFile,
        sha: &str,
        data: Vec<u8>,
        secrets: Secrets,
    ) -> Result<()> {
        if self.answered.is_none() {
            self.answered = Some(r.answered()?);
        }
        let blob = crypto::hex(&crypto::public_id(&framed("blob", &data)));
        let text = answered::Text::new(data);
        let before = self.found.len();
        for (place, what) in secrets.at {
            let spot = (blob.clone(), place);
            let says = text.at(place, &what);
            if !self.keys.is_empty() {
                self.told.is(key(&f.blob, place), &what, &blob, says);
            }
            if self.answered.as_ref().is_some_and(|a| a.contains(&spot)) {
                continue;
            }
            let name = |id: &str| format!("{id}:{}:{}:{}", f.path, place.0, place.1);
            if let Some(n) = self.named.get_mut(&(f.blob.clone(), place)) {
                n.2 = true;
                r.let_in(answered::noted(&name(&sha[..12]), &what, &blob));
                continue;
            }
            let name = answered::can_name(&f.path).then(|| name(sha));
            let same_as = name.as_ref().and_then(|n| self.alike.of(says, n));
            self.found.push(LooksSecret {
                name,
                what,
                commit: Some(sha.to_string()),
                path: f.path.clone(),
                line: place.0,
                column: place.1,
                same_as,
                contents: Some(blob.clone()),
            });
        }
        if secrets.more > 0 {
            self.found.push(LooksSecret {
                name: None,
                what: format!("{} more", secrets.more),
                commit: Some(sha.to_string()),
                path: f.path.clone(),
                line: 0,
                column: 0,
                same_as: None,
                contents: None,
            });
        }
        if self.found.len() > before {
            self.files
                .push(format!("{} (Git commit {})", f.path, &sha[..12]));
        }
        Ok(())
    }

    /// Refuses it before all of it was looked at.
    fn too_many<T>(mut self, r: &Repo) -> Result<T> {
        let last = self.found.last().cloned();
        self.found.extend(last.map(|l| LooksSecret {
            name: None,
            what: "too many to list, so maybe more after it".into(),
            same_as: None,
            ..l
        }));
        r.say_found(self.found);
        Err(RepoError::Blocked(self.files))
    }

    /// Refuses what is left. All the history was looked at.
    fn done(self, r: &Repo) -> Result<()> {
        let list = &r.let_through.list;
        self.told.check(list, |n| Ok(self.keys.get(n).cloned()))?;
        if !self.files.is_empty() {
            r.say_found(self.found);
            return Err(RepoError::Blocked(self.files));
        }
        if let Some((n, ..)) = self.named.values().find(|(_, one, asked)| *one && !asked) {
            return Err(RepoError::Usage(format!(
                "--allow-secret {n}: the import is not refused for this, so there is nothing to allow"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_gets_windows_paths_it_can_read() {
        for (from, to) in [
            (r"\\?\C:\a\b", r"C:\a\b"),
            (r"\\?\UNC\pc\share\a", r"\\pc\share\a"),
            (r"C:\a", r"C:\a"),
            (r"\\?\Volume{1}\a", r"\\?\Volume{1}\a"),
            ("/tmp/a", "/tmp/a"),
        ] {
            assert_eq!(without_verbatim(from), to);
        }
    }

    #[test]
    fn idents_that_could_inject_are_refused() {
        assert!(valid_ident(
            "Ada Lovelace <ada@studio.example> 1700000000 +0530"
        ));
        assert!(valid_ident("Ada <> 0 -0000"));
        assert!(!valid_ident("Ada <a> 1 +0000\nfrom :1"));
        assert!(!valid_ident("Ada <a> <b> 1 +0000"));
        assert!(!valid_ident("Ada a> 1 +0000"));
        assert!(!valid_ident("Ada <a> x +0000"));
        assert!(!valid_ident("Ada <a> 1 +00000"));
        assert!(!valid_ident("Ada <a>1 +0000"));
    }

    #[test]
    fn quoting_escapes_quotes() {
        assert_eq!(quote("a b/\"c\".txt"), "\"a b/\\\"c\\\".txt\"");
    }

    #[test]
    fn commit_headers_parse() {
        let id = "a".repeat(40);
        let raw = format!(
            "tree {t}\nparent {p}\nauthor A <a> 5 +0000\ncommitter B <b> 6 +0100\ngpgsig -----BEGIN\n more\n -----END\n\nmsg\n\nbody",
            t = "b".repeat(40),
            p = "c".repeat(40)
        );
        let c = parse_commit(&id, raw.as_bytes(), 40).unwrap();
        assert_eq!(c.parents.len(), 1);
        assert!(c.signed);
        assert_eq!(c.message, "msg\n\nbody");
        assert_eq!(ident_time(&c.author), 5);
        assert_eq!(ident_name(&c.committer), "B");
        assert!(parse_commit(&id, b"tree zz\n\nm", 40).is_err());
    }

    /// Private files that changed and cannot be read could be rules.
    #[test]
    fn rules_that_cannot_be_read_are_not_the_same() {
        let d = tempfile::tempdir().unwrap();
        let key = crate::crypto::Key::generate().unwrap();
        let v = Vault::init(&d.path().join("v"), &key).unwrap();
        let repo = Repo::init(&d.path().join("r")).unwrap();
        let commit = |name: &str, text: &str| {
            fs::write(repo.root().join(name), text).unwrap();
            let by = By {
                person: Some("tester".into()),
                agent: None,
                model: None,
            };
            let opts = CommitOpts {
                message: name.into(),
                by,
                allow_exposure: false,
                skip_private: false,
            };
            repo.commit(&opts, Some(&v)).unwrap().id
        };
        fs::write(repo.root().join(policy::POLICY_FILE), "public *.rs\n").unwrap();
        let (a, b) = (commit("plan.txt", "one"), commit("plan.txt", "two"));
        let c = commit("a.rs", "a");
        fs::remove_dir_all(repo.dir.join("local").join("private")).unwrap();
        assert!(!repo.same_rules(&a, &b, None).unwrap());
        assert!(repo.same_rules(&b, &c, None).unwrap());
        assert!(repo.same_rules(&a, &b, Some(&v)).unwrap());
    }

    /// Private files that an import brings are in the folder only where its
    /// branch is open. Of any other the list says that they never came.
    #[test]
    fn t177_the_list_of_an_import_says_whether_the_files_came() {
        let d = tempfile::tempdir().unwrap();
        let v = Vault::init(&d.path().join("v"), &crypto::Key::generate().unwrap()).unwrap();
        let src = d.path().join("g");
        fs::create_dir_all(&src).unwrap();
        let g = |args: &[&str]| {
            let mut c = git(&src);
            c.args(["-c", "user.name=t", "-c", "user.email=t@studio.example"]);
            assert!(c.args(args).output().unwrap().status.success(), "{args:?}");
        };
        g(&["init", "-q", "-b", "main"]);
        for branch in ["main", "side"] {
            if branch == "side" {
                g(&["checkout", "-q", "-b", branch]);
            }
            fs::write(src.join(policy::POLICY_FILE), "public **\nprivate *.bin\n").unwrap();
            fs::write(src.join("x.bin"), branch).unwrap();
            g(&["add", "-A"]);
            g(&["commit", "-qm", branch]);
        }
        g(&["checkout", "-q", "main"]);
        let mut repo = Repo::init(&d.path().join("r")).unwrap();
        repo.confirm_exposure();
        let by = By {
            person: Some("t".into()),
            ..Default::default()
        };
        repo.import_git(&src, &ImportOpts::default(), &by, Some(&v))
            .unwrap();
        assert_eq!(fs::read(repo.root().join("x.bin")).unwrap(), b"main");
        for (branch, came) in [("main", true), ("side", false)] {
            let id = repo.resolve(branch).unwrap();
            assert_eq!(repo.list_here(&id).unwrap().1, came, "{branch}");
        }
    }

    /// Git gives out what an object file holds without checking its id, so
    /// the source could swap one after it was judged (T45).
    #[test]
    fn t45_what_an_import_stores_is_what_it_judged() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("g");
        fs::create_dir_all(&src).unwrap();
        let g = |args: &[&str]| {
            let o = git(&src)
                .args(["-c", "user.name=t", "-c", "user.email=t@studio.example"])
                .args(args)
                .output()
                .unwrap();
            assert!(o.status.success(), "{o:?}");
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        g(&["init", "-q"]);
        for (f, text) in [
            ("a.txt", "something else\n"),
            ("b.txt", "what was judged\n"),
        ] {
            fs::write(src.join(f), text).unwrap();
        }
        g(&["add", "."]);
        g(&["commit", "-q", "-m", "x"]);
        let at = |f: &str| {
            let id = g(&["rev-parse", &format!("HEAD:{f}")]);
            src.join(".git/objects").join(&id[..2]).join(&id[2..])
        };
        let (a, b) = (at("a.txt"), at("b.txt"));
        let repo = Repo::init(&d.path().join("r")).unwrap();
        fs::write(repo.root().join(policy::POLICY_FILE), "public **\n").unwrap();
        stream::tests::when_judged(move || {
            fs::remove_file(&b).unwrap();
            fs::copy(a, b).unwrap();
        });
        let import = || repo.import_git(&src, &ImportOpts::default(), &By::default(), None);
        let e = import().unwrap_err().to_string();
        assert!(e.contains("b.txt") && e.contains("changed while"), "{e}");
        assert!(repo.branches().unwrap().is_empty());
    }
}
