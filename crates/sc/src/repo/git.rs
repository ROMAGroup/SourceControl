//! Git bridge: import a Git repository's history and export history back to
//! Git, so the studio can move over gradually (BUILD.md section 11).
//! Design and limits: `docs/git-bridge.md`.
//!
//! Only Git's plumbing runs (`rev-parse`, `for-each-ref`, `rev-list`,
//! `cat-file`, `init`, `fast-import`, `symbolic-ref`), with every `GIT_*`
//! variable removed from its environment, so neither the caller's
//! environment nor the repository's hooks or file-system monitor run code.

use super::*;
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
    /// `created`, `updated` or `up-to-date`.
    pub outcome: &'static str,
}

/// What [`Repo::import_git`] did.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ImportResult {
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

/// Flush imported objects to disk after this many bytes...
const FLUSH_BYTES: usize = 64 << 20;
/// ...or this many objects, whichever comes first.
const FLUSH_OBJECTS: usize = 4096;
/// Stands in for a Git blob id: the import's own `.sc-visibility`.
const IMPORT_POLICY: &str = "import-policy";
/// Most paths listed in each part of an import report.
const LIST_CAP: usize = 200;

/// A `git` command for `dir` with a clean environment.
fn git(dir: &Path) -> Command {
    let mut c = Command::new("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            c.env_remove(k);
        }
    }
    c.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("--no-replace-objects")
        .arg("-C")
        .arg(dir)
        .args(["-c", "core.fsmonitor=false"]);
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
    let out = c.stdin(Stdio::null()).output().map_err(spawn_err)?;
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
    input: Option<BufWriter<ChildStdin>>,
    output: BufReader<ChildStdout>,
}

impl CatFile {
    fn new(dir: &Path) -> Result<CatFile> {
        let mut child = git(dir)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(spawn_err)?;
        let input = Some(BufWriter::new(child.stdin.take().expect("piped")));
        let output = BufReader::new(child.stdout.take().expect("piped"));
        Ok(CatFile {
            child,
            input,
            output,
        })
    }

    /// Reads one object, which must be of `kind`.
    fn get(&mut self, id: &str, kind: &str) -> Result<Vec<u8>> {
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
                "Git object {id} is {size} bytes; files over {MAX_OBJECT} bytes are not supported yet"
            )));
        }
        let mut data = vec![0; size as usize];
        self.output.read_exact(&mut data)?;
        let mut nl = [0u8; 1];
        self.output.read_exact(&mut nl)?;
        Ok(data)
    }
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
            "tree" => c.tree = v.to_string(),
            "parent" => c.parents.push(v.to_string()),
            "author" => c.author = v.to_string(),
            "committer" => c.committer = v.to_string(),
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
            for (p, m, b) in flatten(cat, cache, &child, hash_len, depth + 1)?.iter() {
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
        && secs.len() <= 19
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

fn push_list(list: &mut Vec<String>, seen: &mut HashSet<String>, p: &str) {
    if list.len() < LIST_CAP && seen.insert(p.to_string()) {
        list.push(p.to_string());
    }
}

impl Repo {
    /// Imports a Git repository's branches, with their whole history, into
    /// this repository. Each Git commit becomes one commit here, classified
    /// by this repository's `.sc-visibility`, and remembers its Git origin.
    /// Running it again imports only what is new; a branch only moves
    /// forward. Refuses, with nothing moved, a public file that looks like a
    /// secret anywhere in the history, and a path that is unsafe here.
    pub fn import_git(
        &self,
        src: &Path,
        opts: &ImportOpts,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<ImportResult> {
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
        let mut map: HashMap<String, String> = HashMap::new();
        let mut seen = HashSet::new();
        let mut q: VecDeque<String> = self.branches()?.into_values().collect();
        while let Some(id) = q.pop_front() {
            if !seen.insert(id.clone()) {
                continue;
            }
            let c = self.read_commit(&id)?;
            if let Some(o) = &c.git {
                map.insert(o.sha.clone(), id.clone());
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

        // Each commit is classified by the policy in its own tree; one
        // without a policy gets this repository's, added to its tree, so
        // the history says which rules made each file public.
        let import_text: Option<Vec<u8>> = match fs::read(self.root.join(policy::POLICY_FILE)) {
            Ok(t) => Some(t),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let mut policies: HashMap<String, Arc<Policy>> = HashMap::new();
        policies.insert(
            IMPORT_POLICY.into(),
            Arc::new(Policy::parse(&String::from_utf8_lossy(
                import_text.as_deref().unwrap_or_default(),
            ))?),
        );
        let mut res = ImportResult::default();
        let mut listed: HashSet<String> = HashSet::new();
        let mut cat = CatFile::new(src)?;
        let mut trees: HashMap<String, Arc<Vec<GitFile>>> = HashMap::new();
        let mut classes: HashMap<(String, String), Class> = HashMap::new();
        // (Git blob, class) to key here; public blobs also scanned once.
        let mut keys: HashMap<(String, bool), String> = HashMap::new();
        // Paths already found safe, and each imported commit's path set (as
        // a hash), so the whole-tree checks run only when the paths change.
        let mut safe_paths: HashSet<String> = HashSet::new();
        let mut path_sets: HashMap<String, [u8; 32]> = HashMap::new();
        let mut manifests: HashMap<String, (Option<String>, PrivateManifest)> = HashMap::new();
        let mut pending: Vec<(String, Vec<u8>)> = Vec::new();
        let mut pending_bytes = 0usize;
        let mut pending_private: Vec<(String, Vec<u8>)> = Vec::new();
        let mut pending_local: Vec<(String, PrivateManifest)> = Vec::new();
        let flush = |pending: &mut Vec<(String, Vec<u8>)>,
                     private: &mut Vec<(String, Vec<u8>)>,
                     local: &mut Vec<(String, PrivateManifest)>|
         -> Result<()> {
            // Private data first: a commit object is never on disk before
            // the manifest it names.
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
                self.save_local_private(&id, &m)?;
            }
            Ok(())
        };

        for sha in &order {
            if map.contains_key(sha) {
                res.known += 1;
                continue;
            }
            let short_sha = &sha[..12];
            let gc = parse_commit(sha, &cat.get(sha, "commit")?, hex_len)?;
            if gc.signed {
                res.signatures_dropped += 1;
            }
            let mut parents = Vec::new();
            for p in &gc.parents {
                parents.push(map.get(p).cloned().ok_or_else(|| {
                    RepoError::Usage(format!(
                        "Git commit {short_sha} has a parent {p} that is not in the history (a shallow clone?). Import from a full clone"
                    ))
                })?);
            }
            let mut files: Vec<GitFile> =
                (*flatten(&mut cat, &mut trees, &gc.tree, hash_len, 0)?).clone();
            let own = files
                .iter()
                .find(|f| f.0 == policy::POLICY_FILE && f.1 != 0o120000 && f.1 != 0o160000)
                .map(|f| f.2.clone());
            let policy_added = own.is_none() && import_text.is_some();
            if policy_added {
                files.push((policy::POLICY_FILE.into(), 0o100644, IMPORT_POLICY.into()));
            }
            let pol_key = own.unwrap_or_else(|| IMPORT_POLICY.into());
            if !policies.contains_key(&pol_key) {
                let text = cat.get(&pol_key, "blob")?;
                let parsed = Policy::parse(&String::from_utf8_lossy(&text)).map_err(|e| {
                    RepoError::Usage(format!(
                        "Git commit {short_sha}: its {} does not parse: {e}",
                        policy::POLICY_FILE
                    ))
                })?;
                policies.insert(pol_key.clone(), Arc::new(parsed));
            }
            let pol = policies[&pol_key].clone();
            let mut snap: Vec<(String, Class, String)> = Vec::with_capacity(files.len());
            let mut exec = Vec::new();
            let mut blocked = Vec::new();
            let mut need_vault = 0;
            for (path, mode, blob) in files.iter() {
                match mode {
                    0o120000 => {
                        push_list(&mut res.symlinks, &mut listed, path);
                        continue;
                    }
                    0o160000 => {
                        push_list(&mut res.submodules, &mut listed, path);
                        continue;
                    }
                    0o100644 | 0o100755 | 0o100664 => {}
                    m => {
                        return Err(RepoError::Usage(format!(
                            "Git commit {short_sha}: {path:?} has an unknown mode {m:o}"
                        )));
                    }
                }
                if !safe_paths.contains(path) {
                    check_stored_path(path).map_err(|_| {
                        RepoError::Usage(format!(
                            "Git commit {short_sha} has the path {path:?}, which is not safe on every OS (or names .sc/.git). Rename it in Git first"
                        ))
                    })?;
                    safe_paths.insert(path.clone());
                }
                let class = *classes
                    .entry((pol_key.clone(), path.clone()))
                    .or_insert_with(|| pol.classify(path));
                match class {
                    Class::Never => {
                        push_list(&mut res.never, &mut listed, path);
                        continue;
                    }
                    Class::Private if v.is_none() => {
                        if opts.skip_private {
                            push_list(&mut res.private_skipped, &mut listed, path);
                        } else {
                            need_vault += 1;
                        }
                        continue;
                    }
                    _ => {}
                }
                let public = class == Class::Public;
                let ck = (blob.clone(), public);
                let key = match keys.get(&ck) {
                    Some(k) => k.clone(),
                    None => {
                        let data = if blob == IMPORT_POLICY {
                            import_text.clone().unwrap_or_default()
                        } else {
                            cat.get(blob, "blob")?
                        };
                        let key = if public {
                            match policy::check_file(&pol, path, Some(&data)).verdict {
                                Verdict::Block => {
                                    blocked.push(format!("{path} (Git commit {short_sha})"));
                                    continue;
                                }
                                Verdict::Review => {
                                    push_list(&mut res.review, &mut listed, path);
                                }
                                _ => {}
                            }
                            let full = framed("blob", &data);
                            let id = crypto::hex(&crypto::public_id(&full));
                            pending_bytes += full.len();
                            pending.push((id.clone(), full));
                            id
                        } else {
                            let h = content_hash(&data);
                            let name = blob_name(&self.id, &h);
                            let vault = v.expect("checked above");
                            if !vault.contains(&name)? {
                                pending_bytes += data.len();
                                pending_private.push((name, data));
                            }
                            h
                        };
                        keys.insert(ck, key.clone());
                        key
                    }
                };
                if public && *mode == 0o100755 {
                    exec.push(path.clone());
                }
                snap.push((path.clone(), class, key));
            }
            if need_vault > 0 {
                return Err(RepoError::NeedVault(need_vault));
            }
            if !blocked.is_empty() {
                return Err(RepoError::Blocked(blocked));
            }
            let mut set = blake3::Hasher::new();
            for (p, _, _) in &snap {
                set.update(p.as_bytes());
                set.update(&[0]);
            }
            let set: [u8; 32] = set.finalize().into();
            if parents.first().and_then(|p| path_sets.get(p)) != Some(&set) {
                let all: Vec<String> = snap.iter().map(|s| s.0.clone()).collect();
                check_checkout_paths(&format!("Git commit {short_sha}"), &all, true).map_err(
                    |e| RepoError::Usage(format!("{e}. Rename one of them in Git first")),
                )?;
            }

            let mut tree_files = BTreeMap::new();
            let mut manifest = PrivateManifest::default();
            for (p, class, key) in snap {
                match class {
                    Class::Public => tree_files.insert(p, key),
                    _ => manifest.files.insert(p, key),
                };
            }
            let token = if manifest.files.is_empty() {
                None
            } else {
                match parents.first().and_then(|p| manifests.get(p)) {
                    Some((t, m)) if t.is_some() && m.files == manifest.files => t.clone(),
                    _ => {
                        let t = random_hex(16)?;
                        let raw = serde_json::to_vec(&manifest)
                            .map_err(|e| RepoError::Corrupt(e.to_string()))?;
                        pending_private.push((manifest_name(&self.id, &t), raw));
                        Some(t)
                    }
                }
            };
            let tree = self.write_tree(&tree_files, &mut pending)?;
            let commit = Commit {
                format: FORMAT,
                parents,
                tree,
                private: token.clone(),
                message: gc.message,
                by: By {
                    person: Some(ident_name(&gc.author)),
                    agent: None,
                    model: None,
                },
                time: ident_time(&gc.author),
                exposed: vec![],
                git: Some(GitOrigin {
                    sha: sha.clone(),
                    author: gc.author,
                    committer: gc.committer,
                    exec,
                    policy_added,
                }),
            };
            let raw = serde_json::to_vec(&commit).map_err(|e| RepoError::Corrupt(e.to_string()))?;
            let full = framed("commit", &raw);
            let id = crypto::hex(&crypto::public_id(&full));
            pending_bytes += full.len();
            pending.push((id.clone(), full));
            if token.is_some() {
                pending_local.push((id.clone(), manifest.clone()));
                manifests.insert(id.clone(), (token, manifest));
            }
            path_sets.insert(id.clone(), set);
            map.insert(sha.clone(), id);
            res.commits += 1;
            if pending_bytes >= FLUSH_BYTES || pending.len() >= FLUSH_OBJECTS {
                flush(&mut pending, &mut pending_private, &mut pending_local)?;
                pending_bytes = 0;
            }
        }
        flush(&mut pending, &mut pending_private, &mut pending_local)?;
        drop(cat);

        // Branches move last, under the lock, and only forward.
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        let mut moves = Vec::new();
        for (b, tip) in branches.iter().zip(&tips) {
            let new = map[tip].clone();
            let old = refs.branches.get(b).cloned();
            if let Some(o) = &old
                && *o != new
                && !self.ancestors(&new)?.contains(o)
            {
                return Err(RepoError::Usage(format!(
                    "branch {b:?} here has commits the Git branch does not; nothing was moved. Import into a new repository, or move those commits away first"
                )));
            }
            moves.push((b.clone(), old, new));
        }
        // A repository with no commits yet takes Git's current branch.
        if refs.branches.is_empty() && !branches.contains(&refs.head) {
            let head = run(
                git(src).args(["symbolic-ref", "--short", "-q", "HEAD"]),
                "symbolic-ref",
            )
            .map(|o| String::from_utf8_lossy(&o).trim().to_string())
            .unwrap_or_default();
            refs.head = if branches.contains(&head) {
                head
            } else {
                branches[0].clone()
            };
            self.write_refs(&refs)?;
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
            if refs.head == b && !self.bare {
                if self.read_merge_state().is_some() {
                    return Err(RepoError::Usage(
                        "a merge is in progress: commit or `sc merge --abort` first".into(),
                    ));
                }
                let cur = match &old {
                    Some(o) => {
                        let dirty = self.dirty_paths()?;
                        if !dirty.is_empty() {
                            return Err(RepoError::Dirty(dirty));
                        }
                        self.snapshot_visible(o, v)?
                    }
                    None => Snapshot::new(),
                };
                self.checkout(&cur, &self.snapshot_visible(&new, v)?, v)?;
            }
            self.move_branch(&mut refs, &b, Some(new.clone()), "import", by)?;
            res.branches.push(BridgedBranch {
                name: b,
                tip: new,
                outcome: if old.is_some() { "updated" } else { "created" },
            });
        }
        Ok(res)
    }

    /// Writes branches and their history to a Git repository at `dst`
    /// (created, bare, if it does not exist). Only public files go out:
    /// private and `never` files are never exported. Commits that came from
    /// Git come out as the same Git commits when all their files were public.
    /// Git refuses to move a branch that is not a fast-forward.
    pub fn export_git(&self, dst: &Path, branches: &[String]) -> Result<ExportResult> {
        let refs = self.read_refs()?;
        let names: Vec<String> = if branches.is_empty() {
            refs.branches.keys().cloned().collect()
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
        let mut child = git(dst)
            .arg("fast-import")
            .arg("--quiet")
            .arg("--done")
            .arg(format!("--export-marks={}", marks_file.display()))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(spawn_err)?;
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
                for e in snap.values() {
                    if blob_marks.contains_key(&e.key) {
                        continue;
                    }
                    let data = self.get_object("blob", &e.key)?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
