//! Governance: business control over who may change what, and proof that
//! the rules were followed. Rules live in `.sc-governance` at the repository
//! root; see `docs/governance.md` for the reasons behind each rule and the
//! products and standards it mirrors.
//!
//! ```text
//! branch     main                         # protected branch
//! protect    build/**                     # changes here need approval on protected branches
//! owner      src/net/**  alice bob        # owners must approve changes here (implies protect)
//! approver   alice  <64 hex public key>   # who may approve, and their signing key
//! approvals  2                            # approvals needed (default 1)
//! agent-deny *  .github/**                # agents may not change these paths
//! freeze     main  2026-12-20  2027-01-05 # no changes to main these days (UTC, inclusive)
//! hold                                    # legal hold: history may not be rewound
//! audit      secrets  builtin:secrets       # an audit or red team (docs/audits.md)
//! ```
//!
//! On a protected branch, `.sc-visibility` and `.sc-governance` are always
//! protected, so neither can be weakened without a person's approval.
//! Governance is always read from the protected branch itself, never from
//! the branch being merged, so a change cannot approve its own rules.
//! A branch's own file adds to `main`'s: [`Governance::merge`] (issue #44).

use crate::crypto;
use crate::pattern::Pattern;
use globset::Glob;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// File name of the governance file at the repository root.
pub const GOV_FILE: &str = ".sc-governance";
/// Paths protected on every protected branch, whatever the file says.
pub const ALWAYS_PROTECTED: &[&str] = &[crate::policy::POLICY_FILE, GOV_FILE];

/// Errors parsing a governance file.
#[derive(Debug, thiserror::Error)]
#[error("{GOV_FILE} line {line}: {msg}")]
pub struct GovError {
    /// 1-based line.
    pub line: usize,
    /// What is wrong.
    pub msg: String,
}

/// Matches the paths a rule names, and what is under them. Case-insensitive:
/// Windows and macOS treat Build/ and build/ as one folder, so a rule must
/// not be dodged by changing case. A form that no path has is refused in a
/// new file ([`Governance::check_new`]); in one that is there already it binds
/// what it plainly means ([`Pattern::guard`]).
fn path_glob(raw: &str) -> Result<Pattern, String> {
    Pattern::guard(raw).or_else(|e| match Glob::new(raw) {
        // An `sc` before this one took it, so it can be in a commit already,
        // where an error would lock the branch. What it names is not known:
        // everything.
        Ok(_) => Ok(Pattern::all()),
        Err(_) => Err(format!("{raw:?}: {e}")),
    })
}

#[derive(Clone)]
struct PathRule {
    glob: Pattern,
    line: usize,
}

#[derive(Clone)]
struct OwnerRule {
    glob: Pattern,
    owners: Vec<String>,
    line: usize,
}

#[derive(Clone)]
struct AgentDeny {
    agent: Pattern,
    path: Pattern,
    line: usize,
}

/// A freeze window on one branch, in whole UTC days.
#[derive(Debug, Clone, Serialize)]
pub struct Freeze {
    /// Branch.
    pub branch: String,
    /// First day frozen, as days since 1970-01-01.
    pub from_day: i64,
    /// Last day frozen.
    pub to_day: i64,
    /// Line in the file.
    pub line: usize,
}

/// A parsed governance file.
#[derive(Clone, Default)]
pub struct Governance {
    branches: Vec<String>,
    protect: Vec<PathRule>,
    owners: Vec<OwnerRule>,
    approvers: BTreeMap<String, [u8; 32]>,
    agent_deny: Vec<AgentDeny>,
    freezes: Vec<Freeze>,
    /// Approvals needed on a protected change.
    pub min_approvals: usize,
    /// Legal hold: history may not be rewound on any branch.
    pub hold: bool,
    /// BLAKE3 of the file text, so evidence names the exact rules used.
    pub hash: String,
    /// How test-integrity findings are handled.
    pub integrity: IntegrityMode,
    /// Named check commands (build, tests) that prove a change works.
    pub checks: Vec<(String, String)>,
    /// Audits and red teams (`audit` lines), in file order. See `docs/audits.md`.
    pub audits: Vec<crate::audit::AuditRule>,
    runners: BTreeMap<String, [u8; 32]>,
    /// What Python loads first for scripts whose name says another language
    /// and whose first line says Python ([`Governance::runs_as_python`]).
    beside_scripts: Vec<String>,
    /// Who may put a branch in the landing queue (docs/queue.md).
    queuers: BTreeMap<String, [u8; 32]>,
    /// `queuer *`: whoever can write to the shared repository.
    anyone_queues: bool,
    tests: Vec<Pattern>,
    holdout: Vec<Pattern>,
    /// Two files merged ([`Governance::merge`]): `main`'s, then the
    /// branch's own. Empty for a single file.
    files: Vec<Governance>,
    /// Merged, and `main` protects or freezes the branch: only `main`'s
    /// `tests` and `holdout` lines and check scripts decide what a replay
    /// and the audits put back or skip.
    main_steers: bool,
}

/// How findings that a change weakens tests are handled, strictest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IntegrityMode {
    /// Agents cannot commit a change with blocking findings at all, and on
    /// a protected branch it needs a person's approval. The default.
    #[default]
    Strict,
    /// Agents may commit it on their own branches; it still needs a
    /// person's approval to reach a protected branch.
    Review,
    /// Findings are reported but never block.
    Off,
}

/// Days since 1970-01-01 for a `YYYY-MM-DD` date.
pub fn parse_day(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    if it.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) || s.len() != 10 {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Matches agent names.
fn name_glob(raw: &str) -> Result<Pattern, String> {
    Pattern::name(raw).or_else(|e| match Glob::new(raw) {
        Ok(_) => Ok(Pattern::all()),
        Err(_) => Err(format!("{raw:?}: {e}")),
    })
}

/// A person's name as used in governance and approvals.
pub fn check_person_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
}

impl Governance {
    /// Refuses path patterns in new rules that would quietly protect less
    /// than they seem to. Not part of [`Governance::parse`]: a file from
    /// before this was checked still binds, where an error would lock its
    /// branch for good.
    pub fn check_new(text: &str) -> Result<(), GovError> {
        for (i, raw) in text.lines().enumerate() {
            let err = |msg: String| GovError { line: i + 1, msg };
            let mut words = raw.split_whitespace();
            let (skip, most) = match words.next() {
                Some("protect" | "tests" | "holdout") => (0, usize::MAX),
                Some("owner") => (0, 1),
                Some("agent-deny") => (1, usize::MAX),
                _ => continue,
            };
            let paths = words.skip(skip).take(most);
            for p in paths.take_while(|p| !p.starts_with('#')) {
                if p.contains('#') {
                    return Err(err(format!(
                        "{p:?}: everything from a # on is a comment. Put a space in front of a comment, and write ? for a # in a name"
                    )));
                }
                let norm: String = unicode_normalization::UnicodeNormalization::nfc(p).collect();
                crate::policy::check_rule_form(&norm, crate::policy::Class::Never).map_err(err)?;
                Pattern::path(p, true).map_err(|e| err(format!("{p:?}: {e}")))?;
            }
        }
        Ok(())
    }

    /// Changes need a check record to land on a protected branch: the
    /// rules name checks or audits.
    pub fn needs_record(&self) -> bool {
        !self.checks.is_empty() || !self.audits.is_empty()
    }

    /// Parses governance text. An empty text means no rules: nothing is protected.
    pub fn parse(text: &str) -> Result<Governance, GovError> {
        let mut g = Governance {
            min_approvals: 1,
            hash: crypto::hex(blake3::hash(text.as_bytes()).as_bytes()),
            ..Governance::default()
        };
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let err = |msg: String| GovError { line: i + 1, msg };
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.as_slice() {
                ["branch", names @ ..] if !names.is_empty() => {
                    for n in names {
                        crate::repo::check_branch_name(n).map_err(|e| err(e.to_string()))?;
                        g.branches.push((*n).to_string());
                    }
                }
                ["protect", globs @ ..] if !globs.is_empty() => {
                    for p in globs {
                        g.protect.push(PathRule {
                            glob: path_glob(p).map_err(err)?,
                            line: i + 1,
                        });
                    }
                }
                ["owner", glob, owners @ ..] if !owners.is_empty() => {
                    for o in owners {
                        if !check_person_name(o) {
                            return Err(err(format!("bad owner name {o:?}")));
                        }
                    }
                    g.owners.push(OwnerRule {
                        glob: path_glob(glob).map_err(err)?,
                        owners: owners.iter().map(|s| (*s).to_string()).collect(),
                        line: i + 1,
                    });
                }
                ["approver", name, key] => {
                    if !check_person_name(name) {
                        return Err(err(format!("bad approver name {name:?}")));
                    }
                    let k: [u8; 32] = crypto::unhex(key)
                        .and_then(|v| v.try_into().ok())
                        .ok_or_else(|| err("approver key must be 64 hex characters (from `sc approver keygen`)".into()))?;
                    if g.approvers.insert((*name).to_string(), k).is_some() {
                        return Err(err(format!("approver {name} listed twice")));
                    }
                }
                ["approvals", n] => {
                    g.min_approvals = n
                        .parse()
                        .ok()
                        .filter(|n| (1..=20).contains(n))
                        .ok_or_else(|| err("approvals must be a number from 1 to 20".into()))?;
                }
                ["agent-deny", agent, paths @ ..] if !paths.is_empty() => {
                    for p in paths {
                        g.agent_deny.push(AgentDeny {
                            agent: name_glob(agent).map_err(err)?,
                            path: path_glob(p).map_err(err)?,
                            line: i + 1,
                        });
                    }
                }
                ["freeze", branch, from, to] => {
                    let (Some(a), Some(b)) = (parse_day(from), parse_day(to)) else {
                        return Err(err("freeze dates must be YYYY-MM-DD".into()));
                    };
                    if b < a {
                        return Err(err("freeze ends before it starts".into()));
                    }
                    g.freezes.push(Freeze {
                        branch: (*branch).to_string(),
                        from_day: a,
                        to_day: b,
                        line: i + 1,
                    });
                }
                ["hold"] => g.hold = true,
                ["integrity", mode] => {
                    g.integrity = match *mode {
                        "strict" => IntegrityMode::Strict,
                        "review" => IntegrityMode::Review,
                        "off" => IntegrityMode::Off,
                        _ => return Err(err("integrity must be strict, review or off".into())),
                    };
                }
                ["check", name, cmd @ ..] if !cmd.is_empty() => {
                    if !check_person_name(name) || g.checks.iter().any(|c| c.0 == *name) {
                        return Err(err(format!("bad or repeated check name {name:?}")));
                    }
                    // The command is everything after the name, as written.
                    let rest = line
                        .splitn(3, char::is_whitespace)
                        .nth(2)
                        .unwrap_or("")
                        .trim();
                    g.checks.push(((*name).to_string(), rest.to_string()));
                }
                ["audit", ..] => {
                    let rest = line.split_once(char::is_whitespace).map_or("", |x| x.1);
                    let rule = crate::audit::AuditRule::parse(rest).map_err(err)?;
                    if g.audits.iter().any(|a| a.name == rule.name) {
                        return Err(err(format!("audit {} listed twice", rule.name)));
                    }
                    g.audits.push(rule);
                }
                ["runner", name, key] => {
                    if !check_person_name(name) {
                        return Err(err(format!("bad runner name {name:?}")));
                    }
                    let k: [u8; 32] = crypto::unhex(key)
                        .and_then(|v| v.try_into().ok())
                        .ok_or_else(|| {
                            err(
                                "runner key must be 64 hex characters (from `sc runner keygen`)"
                                    .into(),
                            )
                        })?;
                    if g.runners.insert((*name).to_string(), k).is_some() {
                        return Err(err(format!("runner {name} listed twice")));
                    }
                }
                ["queuer", "*"] => g.anyone_queues = true,
                ["queuer", name, key] => {
                    if !check_person_name(name) {
                        return Err(err(format!("bad queuer name {name:?}")));
                    }
                    let k: [u8; 32] = crypto::unhex(key)
                        .and_then(|v| v.try_into().ok())
                        .ok_or_else(|| {
                            err(
                                "queuer key must be 64 hex characters (from `sc queue keygen`)"
                                    .into(),
                            )
                        })?;
                    if g.queuers.insert((*name).to_string(), k).is_some() {
                        return Err(err(format!("queuer {name} listed twice")));
                    }
                }
                ["holdout", globs @ ..] if !globs.is_empty() => {
                    for p in globs {
                        g.holdout.push(path_glob(p).map_err(err)?);
                    }
                }
                ["tests", globs @ ..] if !globs.is_empty() => {
                    for p in globs {
                        g.tests.push(path_glob(p).map_err(err)?);
                    }
                }
                _ => {
                    return Err(err(format!(
                        "unknown or incomplete rule {:?} (use branch, protect, owner, approver, approvals, agent-deny, freeze, hold, integrity, tests, holdout, check, audit, runner, queuer)",
                        parts.first().unwrap_or(&"")
                    )));
                }
            }
        }
        Ok(g)
    }

    /// The rules that bind `branch`: `main`'s and the branch's own file
    /// together (studio lead's decision on issue #44). The own file only ever
    /// adds: whatever `main`'s file alone refuses, the two together refuse.
    /// docs/governance.md has the choice made for each kind of line. The
    /// ones where simply joining the lists would loosen `main`'s rules:
    /// - approvals are counted per file, each against the approvers and
    ///   owners that file lists (`Repo::approval_problem`);
    /// - a check record's signature must satisfy both runner lists, and who
    ///   puts a branch in the landing queue both `queuer` lists;
    /// - `tests` and `holdout` lines, and the scripts `check` and `audit`
    ///   lines name, can hide code from a replay or an audit, so on a branch
    ///   `main` protects or freezes only `main`'s do that.
    ///
    /// `day` is the day the answer is for: a freeze of `main`'s guards only
    /// while it lasts, and its line stays in the file afterwards.
    pub fn merge(mut main: Governance, mut own: Governance, branch: &str, day: i64) -> Governance {
        if main.says_the_same_as(&own) {
            return main;
        }
        // A freeze guards as `branch` does: the shared repository asks for
        // `main`'s checks and approvals there too (review of #97).
        let guards = main.is_protected_branch(branch) || main.frozen(branch, day).is_some();
        let mut g = Governance {
            branches: [&main.branches[..], &own.branches[..]].concat(),
            min_approvals: main.min_approvals.max(own.min_approvals),
            hold: main.hold || own.hold,
            hash: if main.hash == own.hash {
                main.hash.clone()
            } else {
                format!("{}+{}", main.hash, own.hash)
            },
            integrity: main.integrity.min(own.integrity),
            main_steers: guards,
            ..Governance::default()
        };
        // One name with two commands is two checks: both run.
        for c in main.checks.iter().chain(&own.checks) {
            if !g.checks.contains(c) {
                g.checks.push(c.clone());
            }
        }
        for a in main.audits.iter().chain(&own.audits) {
            match g.audits.iter_mut().find(|x| x.is_same_audit(a)) {
                Some(x) => {
                    x.block = match (x.block, a.block) {
                        (Some(p), Some(q)) => Some(p.min(q)),
                        (p, q) => p.or(q),
                    }
                }
                None => g.audits.push(a.clone()),
            }
        }
        // A file that lists no approvers relies on the other's. Never so
        // for `main`'s demands on a branch it guards: a branch must not
        // bring the person who approves what `main` asks for.
        if own.approvers.is_empty() {
            own.approvers.clone_from(&main.approvers);
        } else if main.approvers.is_empty() && !guards {
            main.approvers.clone_from(&own.approvers);
        }
        // Where `main` asks for no checks, the branch's own runners answer.
        if !guards && !own.runners.is_empty() {
            main.runners.clear();
        }
        g.files = vec![main, own];
        g
    }

    /// Whether the two protect the same. The same text is not enough: each
    /// also has what Python loads for the scripts of its own commit
    /// ([`Governance::runs_as_python`]).
    pub(crate) fn says_the_same_as(&self, other: &Governance) -> bool {
        self.hash == other.hash && self.beside_scripts == other.beside_scripts
    }

    /// The files these rules come from: `main`'s and the branch's own when
    /// merged, or just these rules. A question any one rule can answer
    /// ("is this path protected?") asks each of them.
    pub fn files(&self) -> &[Governance] {
        if self.files.is_empty() {
            std::slice::from_ref(self)
        } else {
            &self.files
        }
    }

    /// The files whose `tests` and `holdout` lines and check scripts a
    /// replay and the audits follow.
    fn steering(&self) -> &[Governance] {
        if self.main_steers {
            &self.files()[..1]
        } else {
            self.files()
        }
    }

    /// Whether a file of these rules lists the approver `name` with this key.
    pub fn lists_approver(&self, name: &str, key: &str) -> bool {
        let has = |g: &Governance| g.approvers.get(name).is_some_and(|k| crypto::hex(k) == key);
        self.files().iter().any(has)
    }

    /// The same for a runner.
    pub fn lists_runner(&self, name: &str, key: &str) -> bool {
        let has = |g: &Governance| g.runners.get(name).is_some_and(|k| crypto::hex(k) == key);
        self.files().iter().any(has)
    }

    /// Why results signed as `runner` (or not signed) do not count here, if
    /// they do not: the rules list runners, and this is not one of them.
    pub fn refuses_runner(&self, runner: Option<(&str, &crypto::Key)>) -> Option<String> {
        self.files()
            .iter()
            .filter(|g| !g.runners.is_empty())
            .find_map(|g| match runner {
                None => Some("its rules list runners, so results must be signed".to_string()),
                Some((name, key)) => {
                    let listed = g.runners.get(name).map(|k| crypto::hex(k));
                    let is_it = listed.is_some() && listed == public_key_hex(key).ok();
                    (!is_it)
                        .then(|| format!("its rules do not list the runner {name} with this key"))
                }
            })
    }

    /// Whether these rules say who may put a branch in the landing queue:
    /// without a `queuer` line anyone who can write there may.
    pub fn limits_queuers(&self) -> bool {
        self.files().iter().any(Governance::has_queuers)
    }

    fn has_queuers(&self) -> bool {
        self.anyone_queues || !self.queuers.is_empty()
    }

    /// Who signed for this, of those that `queuer` lines name. A name counts
    /// for nothing without a signature.
    pub fn queuer(&self, vouch: Option<&Vouch>, what: &Queueing) -> Option<&str> {
        let v = vouch.filter(|v| v.holds(what))?;
        self.files().iter().find_map(|g| g.queuer_with(&v.key))
    }

    fn queuer_with(&self, key: &str) -> Option<&str> {
        let mut all = self.queuers.iter();
        all.find_map(|(n, k)| (crypto::hex(k) == key).then_some(n.as_str()))
    }

    /// Why this may not be put in line, if so. Every file that has a
    /// `queuer` line has to accept it.
    pub fn refuses_queuer(&self, vouch: Option<&Vouch>, what: &Queueing) -> Option<String> {
        let signed = vouch.filter(|v| v.holds(what));
        let accepts = |g: &Governance| {
            !g.has_queuers()
                || g.anyone_queues
                || signed.is_some_and(|v| g.queuer_with(&v.key).is_some())
        };
        if self.files().iter().all(accepts) {
            return None;
        }
        let onto = what.onto;
        Some(match (vouch, signed) {
            (None, _) => format!(
                "Only those that {GOV_FILE} on {onto} names as `queuer` put a branch in line, with their key: `sc queue add --key <file>` (or SC_QUEUER_KEY_FILE)."
            ),
            (_, None) => "Its signature is not for this commit, branch and target.".into(),
            _ => format!("{GOV_FILE} on {onto} does not name this key as a `queuer`."),
        })
    }

    /// Whether `branch` is protected.
    pub fn is_protected_branch(&self, branch: &str) -> bool {
        self.branches.iter().any(|b| b == branch)
    }

    /// Protected branches.
    pub fn protected_branches(&self) -> &[String] {
        &self.branches
    }

    /// Owners of a path (last matching owner rule wins), if any. In merged
    /// rules each file can name owners, and one of each must approve; this
    /// gives the first file's that does.
    pub fn owners_of(&self, path: &str) -> Option<(&[String], usize)> {
        self.files().iter().find_map(|g| {
            let mut last_first = g.owners.iter().rev();
            last_first
                .find(|o| o.glob.is_match(path))
                .map(|o| (o.owners.as_slice(), o.line))
        })
    }

    /// Whether a change to `path` on a protected branch needs approval, and why.
    pub fn protection(&self, path: &str) -> Option<String> {
        if ALWAYS_PROTECTED
            .iter()
            .any(|p| p.eq_ignore_ascii_case(path))
        {
            return Some("always protected: it controls what is public or who may approve".into());
        }
        self.files().iter().find_map(|g| g.protects_path(path))
    }

    /// Why this one file protects `path`, beyond [`ALWAYS_PROTECTED`].
    pub(crate) fn protects_path(&self, path: &str) -> Option<String> {
        if self.holdout.iter().any(|g| g.is_match(path)) {
            return Some("a held-out test: changing it needs a person".into());
        }
        if self.is_check_script(path) {
            return Some("a check command runs it: changing it needs a person".into());
        }
        if let Some((o, line)) = self.owners_of(path) {
            return Some(format!("owned by {} (line {line})", o.join(", ")));
        }
        self.protect
            .iter()
            .rev()
            .find(|r| r.glob.is_match(path))
            .map(|r| format!("protected (line {})", r.line))
    }

    /// The deny rule stopping `agent` from changing `path`, if any.
    pub fn agent_denied(&self, agent: &str, path: &str) -> Option<usize> {
        self.files()
            .iter()
            .flat_map(|g| &g.agent_deny)
            .find(|d| d.agent.is_match(agent) && d.path.is_match(path))
            .map(|d| d.line)
    }

    /// Whether any rule keeps agents from some paths.
    pub fn limits_agents(&self) -> bool {
        self.files().iter().any(|g| !g.agent_deny.is_empty())
    }

    /// The freeze covering `branch` on `day`, if any.
    pub fn frozen(&self, branch: &str, day: i64) -> Option<&Freeze> {
        self.files()
            .iter()
            .flat_map(|g| &g.freezes)
            .find(|f| f.branch == branch && (f.from_day..=f.to_day).contains(&day))
    }

    /// The freezes that hold on `day`, of any branch.
    pub fn freezes_on(&self, day: i64) -> impl Iterator<Item = &Freeze> {
        let all = self.files().iter().flat_map(|g| &g.freezes);
        all.filter(move |f| (f.from_day..=f.to_day).contains(&day))
    }

    /// Whether `.sc-governance` names this path as a test file (`tests` lines).
    pub fn is_listed_test(&self, path: &str) -> bool {
        let mut globs = self.steering().iter().flat_map(|g| &g.tests);
        globs.any(|g| g.is_match(path))
    }

    /// Whether a check command names this path, or runs a tool that is
    /// steered by it (`make` reads the Makefile). Whoever can edit such a
    /// file decides what the check does, so it is protected, and a replay
    /// puts it back. A script whose directory the command hides is
    /// matched by name wherever it sits (`command_scripts`). In merged rules
    /// this is what a replay and the audits follow; what is protected is
    /// asked of each file (`protects_path`).
    pub fn is_check_script(&self, path: &str) -> bool {
        let p = normalize_script_path(&path.to_ascii_lowercase());
        // An audit's script decides what the audit finds, exactly as a
        // check's decides whether it passes.
        self.steering().iter().any(|g| {
            let named = g.commands().flat_map(command_scripts);
            let mut all = named.chain(g.beside_scripts.iter().cloned());
            all.any(|s| script_matches(&s, &p))
        })
    }

    /// The commands of the checks and audits of this one file.
    fn commands(&self) -> impl Iterator<Item = &str> {
        let audits = self.audits.iter().filter_map(|a| match &a.kind {
            crate::audit::AuditKind::Command(c) => Some(c.as_str()),
            crate::audit::AuditKind::Builtin(_) => None,
        });
        self.checks.iter().map(|(_, c)| c.as_str()).chain(audits)
    }

    /// The scripts those run by a name with another language's ending
    /// (`./tools/run.sh`), as [`command_scripts`] gives them: their first line
    /// can name Python all the same.
    pub(crate) fn scripts_by_other_names(&self) -> Vec<String> {
        let mut all: Vec<String> = self.commands().flat_map(command_scripts).collect();
        all.retain(|s| {
            let ending = s.rsplit_once('.').map_or("", |(_, e)| e);
            ending != "py" && SCRIPT_EXTENSIONS.contains(&ending)
        });
        all.sort();
        all.dedup();
        all
    }

    /// Whether one of `scripts` is the file at `path`.
    pub(crate) fn is_one_of(scripts: &[String], path: &str) -> bool {
        let p = normalize_script_path(path);
        scripts.iter().any(|s| script_matches(s, &p))
    }

    /// Whether one of `scripts` can be somewhere below the folder `dir`.
    pub(crate) fn may_be_below(scripts: &[String], dir: &str) -> bool {
        // A name that this reads as more than one part: look.
        if dir.contains('\\') {
            return true;
        }
        let dir = normalize_script_path(dir);
        let depth = dir.split('/').count();
        scripts.iter().any(|s| {
            let mut parts = s.splitn(depth + 1, '/');
            let start: Vec<&str> = parts.by_ref().take(depth).collect();
            s.starts_with("*/") || parts.next().is_some() && tail_matches(&start.join("/"), &dir)
        })
    }

    /// As much of the folder `at` ("" or ending in `/`) as says which files
    /// below it `scripts` can name: two folders with the same files and the
    /// same answer have the same scripts.
    pub(crate) fn place_for(scripts: &[String], at: &str) -> String {
        let dir = normalize_script_path(at);
        let (anywhere, here): (Vec<_>, Vec<_>) = scripts.iter().partition(|s| s.starts_with("*/"));
        let here: Vec<String> = here.into_iter().cloned().collect();
        if dir.is_empty() || Governance::may_be_below(&here, &dir) {
            return format!("/{dir}");
        }
        // Of those that can be anywhere, the longest looks this far up.
        let up = anywhere.iter().map(|s| s.matches('/').count() - 1).max();
        let parts: Vec<&str> = dir.split('/').collect();
        let from = parts.len().saturating_sub(up.unwrap_or(0));
        parts[from..].join("/")
    }

    /// The script at `path` starts with a line that hands it to Python: then
    /// what Python loads first for it, from its own folder, is protected like
    /// the script (issue #71). `PYTHONSAFEPATH` does not see to that before
    /// Python 3.11, nor where that line has `-E`.
    pub(crate) fn runs_as_python(&mut self, path: &str) {
        let mut r = Reading::default();
        python_script_dir(path, &mut r);
        let names = r.names.iter().filter_map(|n| resolve("", n));
        self.beside_scripts.extend(names);
    }

    /// Whether a path is a held-out test: always taken from the protected
    /// branch when checks run, whatever the change under test contains.
    pub fn is_holdout(&self, path: &str) -> bool {
        let mut globs = self.steering().iter().flat_map(|g| &g.holdout);
        globs.any(|g| g.is_match(path))
    }

    /// Approver names, from every file.
    pub fn approver_names(&self) -> Vec<String> {
        let names = self.files().iter().flat_map(|g| g.approvers.keys());
        let names: std::collections::BTreeSet<&String> = names.collect();
        names.into_iter().cloned().collect()
    }
}

/// A person's signed approval of one exact commit. A new commit needs a new
/// approval, as GitHub dismisses approvals on push.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Approval {
    /// Format.
    pub format: u32,
    /// Repository the approval is for, so it cannot be replayed in a fork
    /// that holds the same commit.
    pub repository: String,
    /// The approved commit (the tip being merged).
    pub commit: String,
    /// The branch it may be merged into: an approval for `release` does
    /// not let the same change onto `main` (RT-H10).
    pub branch: String,
    /// Approver's name, as in `.sc-governance`.
    pub name: String,
    /// Approver's public key, hex.
    pub key: String,
    /// Seconds since the Unix epoch.
    pub time: u64,
    /// The approver allows this change through a freeze window.
    #[serde(default)]
    pub override_freeze: bool,
    /// Optional note.
    #[serde(default)]
    pub note: String,
    /// Ed25519 signature over [`Approval::signed_bytes`], hex.
    pub sig: String,
}

impl Approval {
    /// Exactly what is signed: every field but the signature, in a fixed
    /// order with a domain label, so a signature cannot be reused for
    /// anything else.
    pub fn signed_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            "sc-approval-v1",
            self.format,
            &self.repository,
            &self.commit,
            &self.branch,
            &self.name,
            &self.key,
            self.time,
            self.override_freeze,
            &self.note,
        ))
        .expect("tuple serializes")
    }

    /// Signs a new approval with the approver's 32-byte seed.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        seed: &crypto::Key,
        repository: &str,
        commit: &str,
        branch: &str,
        name: &str,
        time: u64,
        override_freeze: bool,
        note: &str,
    ) -> Result<Approval, String> {
        let kp = Ed25519KeyPair::from_seed_unchecked(seed.expose())
            .map_err(|_| "bad approver key".to_string())?;
        let mut a = Approval {
            format: 1,
            repository: repository.to_string(),
            commit: commit.to_string(),
            branch: branch.to_string(),
            name: name.to_string(),
            key: crypto::hex(kp.public_key().as_ref()),
            time,
            override_freeze,
            note: note.to_string(),
            sig: String::new(),
        };
        a.sig = crypto::hex(kp.sign(&a.signed_bytes()).as_ref());
        Ok(a)
    }

    /// Whether this is an approval of `commit` in `repository` at all: names
    /// that can be some, and a signature by the key it names. Whether that
    /// key counts is for the rules to say ([`Approval::verify`]).
    pub fn genuine(&self, repository: &str, commit: &str) -> Result<(), String> {
        for_this(&self.repository, &self.commit, repository, commit)?;
        named(&self.branch, &self.name)?;
        signed_by(&self.key, &self.sig, &self.signed_bytes())
    }

    /// Checks the signature against the key `.sc-governance` lists for this
    /// approver, and that it approves `commit`. Returns why not, if not.
    /// In merged rules either file's list will do: which file's demands it
    /// counts toward is `Repo::approval_problem`'s to say.
    pub fn verify(
        &self,
        gov: &Governance,
        repository: &str,
        commit: &str,
        branch: &str,
    ) -> Result<(), String> {
        if self.branch != branch {
            return Err(format!(
                "approves merging into {}, not {branch}",
                self.branch
            ));
        }
        if self.commit != commit {
            return Err("approves a different commit".into());
        }
        if self.repository != repository {
            return Err("approves a commit in another repository".into());
        }
        let keys = gov
            .files()
            .iter()
            .filter_map(|g| g.approvers.get(&self.name));
        let keys: Vec<&[u8; 32]> = keys.collect();
        if keys.is_empty() {
            return Err(format!("{} is not an approver in {GOV_FILE}", self.name));
        }
        let listed = *keys
            .iter()
            .find(|k| crypto::hex(**k) == self.key)
            .ok_or_else(|| {
                format!(
                    "signed with a key {GOV_FILE} does not list for {}",
                    self.name
                )
            })?;
        let sig = crypto::unhex(&self.sig).ok_or("bad signature encoding")?;
        UnparsedPublicKey::new(&ED25519, listed)
            .verify(&self.signed_bytes(), &sig)
            .map_err(|_| "signature does not verify".to_string())
    }
}

fn for_this(repository: &str, commit: &str, of: &str, this: &str) -> Result<(), String> {
    match repository == of && commit == this {
        true => Ok(()),
        false => Err("is for another commit or repository".into()),
    }
}

fn named(branch: &str, person: &str) -> Result<(), String> {
    match crate::repo::check_branch_name(branch).is_ok()
        && (person.is_empty() || check_person_name(person))
    {
        true => Ok(()),
        false => Err("names no branch or person there can be".into()),
    }
}

/// Whether `sig` is `key`'s signature of `what`, both in the one spelling that
/// `sc` writes.
fn signed_by(key: &str, sig: &str, what: &[u8]) -> Result<(), String> {
    let read = |s: &str| crypto::unhex(s).filter(|b| crypto::hex(b) == s);
    let (Some(k), Some(s)) = (read(key), read(sig)) else {
        return Err("has no key and signature that read".into());
    };
    UnparsedPublicKey::new(&ED25519, k)
        .verify(what, &s)
        .map_err(|_| "has a signature that does not verify".into())
}

/// The result of one check command.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckRun {
    /// Check name from `.sc-governance`.
    pub name: String,
    /// The command that ran.
    pub command: String,
    /// Exit status was success.
    pub ok: bool,
    /// Exit code, if the process exited normally.
    pub exit: Option<i32>,
    /// Wall time in milliseconds.
    pub ms: u64,
    /// Empty. Records of before hold the BLAKE3 of everything it printed, with
    /// which anyone reading them could confirm a guess at a private file it
    /// quoted.
    pub output_hash: String,
    /// The end of what it printed.
    pub tail: String,
}

/// What stands for the names of private files where others can read them.
pub const PRIVATE_FILE: &str = "(private file)";

/// What `sc verify` found for one commit: the checks run on a clean copy of
/// exactly that commit, and the same checks with the tests put back as
/// they were before the change ("replay").
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckRecord {
    /// Format.
    pub format: u32,
    /// Repository id.
    pub repository: String,
    /// The commit checked.
    pub commit: String,
    /// The branch it is meant for (whose rules named the checks).
    pub into: String,
    /// Where the change started (the common ancestor with `into`).
    pub base: Option<String>,
    /// Each check on the commit as it is.
    pub checks: Vec<CheckRun>,
    /// `not-needed` (no existing test was changed), `passed` or `failed`.
    pub replay: String,
    /// Test files put back to their earlier contents for the replay. Private
    /// ones are one [`PRIVATE_FILE`] together: a record is public.
    pub restored: Vec<String>,
    /// How many held-out test files were taken from the target branch
    /// instead of from the change (their names stay out of the record).
    #[serde(default)]
    pub held_out: usize,
    /// Each check during the replay.
    pub replay_checks: Vec<CheckRun>,
    /// Each audit `into`'s rules name, summed up (format 2 and later).
    /// Only how many findings at each severity are kept: findings can name private files.
    #[serde(default)]
    pub audits: Vec<AuditSummary>,
    /// Seconds since the Unix epoch.
    pub time: u64,
    /// Runner name, when signed.
    pub runner: Option<String>,
    /// Runner public key, hex, when signed.
    pub key: Option<String>,
    /// Ed25519 signature over [`CheckRecord::signed_bytes`], hex.
    pub sig: Option<String>,
}

/// One audit in a check record: what it found, by severity, without the
/// findings themselves (they can name or quote private files; the person
/// who ran `sc verify` sees them).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSummary {
    /// Name from the rules.
    pub name: String,
    /// The command as written (`builtin:secrets` for a built-in).
    pub command: String,
    /// It ran to the end and reported in the expected way.
    pub completed: bool,
    /// How many findings at each severity: info, low, medium, high, critical.
    /// No hash of the findings is kept: anyone reading the record could
    /// use one to confirm a guess at a private finding (RT VA-3).
    pub counts: [usize; 5],
}

/// Most findings at one severity a record may claim. Real audits stop
/// at `audit::MAX_FINDINGS`; this only bounds forged counts (RT VA-4).
pub const MAX_AUDIT_COUNT: usize = 1_000_000;

impl AuditSummary {
    /// Sums up one audit run.
    pub fn of(run: &crate::audit::AuditRun) -> AuditSummary {
        let mut counts = [0; 5];
        for f in &run.findings {
            counts[f.severity as usize] += 1;
        }
        AuditSummary {
            name: run.name.clone(),
            command: run.command.clone(),
            completed: run.completed,
            counts,
        }
    }

    /// How many findings reach `block` (none when `block` is `None`).
    /// The level comes from the rules at merge time, not the record.
    pub fn blocking(&self, block: Option<crate::audit::Severity>) -> usize {
        match block {
            // Saturating: forged counts must neither panic nor wrap to
            // zero (RT VA-4); `CheckRecord::verify` also refuses them.
            Some(b) => self.counts[b as usize..]
                .iter()
                .fold(0usize, |t, c| t.saturating_add(*c)),
            None => 0,
        }
    }
}

impl CheckRecord {
    /// Every check passed on the commit as it is, and something ran.
    pub fn passed(&self) -> bool {
        !(self.checks.is_empty() && self.audits.is_empty()) && self.checks.iter().all(|c| c.ok)
    }

    /// The audits whose findings reach the block level `gov` sets for
    /// them. A record `gov` accepts has exactly `gov`'s audits.
    pub fn blocking_audits(&self, gov: &Governance) -> Vec<String> {
        self.audits
            .iter()
            .filter(|a| {
                let block = gov
                    .audits
                    .iter()
                    .find(|r| r.name == a.name && r.command() == a.command)
                    .and_then(|r| r.block);
                a.blocking(block) > 0
            })
            .map(|a| a.name.clone())
            .collect()
    }

    /// Exactly what a runner signs: everything but the signature. Format 1
    /// records (no audits) keep their old bytes, so their signatures hold.
    pub fn signed_bytes(&self) -> Vec<u8> {
        if self.format < 2 {
            serde_json::to_vec(&(
                "sc-check-v1",
                self.format,
                &self.repository,
                &self.commit,
                &self.into,
                &self.base,
                &self.checks,
                &self.replay,
                &self.restored,
                self.held_out,
                &self.replay_checks,
                self.time,
                &self.runner,
                &self.key,
            ))
        } else {
            serde_json::to_vec(&(
                "sc-check-v1",
                self.format,
                &self.repository,
                &self.commit,
                &self.into,
                &self.base,
                &self.checks,
                &self.replay,
                &self.restored,
                self.held_out,
                &self.replay_checks,
                &self.audits,
                self.time,
                &self.runner,
                &self.key,
            ))
        }
        .expect("tuple serializes")
    }

    /// As [`Approval::genuine`]; one that nobody signed says so.
    pub fn genuine(&self, repository: &str, commit: &str) -> Result<(), String> {
        for_this(&self.repository, &self.commit, repository, commit)?;
        match (&self.runner, &self.key, &self.sig) {
            (None, None, None) => named(&self.into, ""),
            (Some(name), Some(key), Some(sig)) => {
                named(&self.into, name)?;
                signed_by(key, sig, &self.signed_bytes())
            }
            _ => Err("is half signed".into()),
        }
    }

    /// Signs the record as `name`.
    pub fn sign(&mut self, seed: &crypto::Key, name: &str) -> Result<(), String> {
        let kp = Ed25519KeyPair::from_seed_unchecked(seed.expose())
            .map_err(|_| "bad runner key".to_string())?;
        self.runner = Some(name.to_string());
        self.key = Some(crypto::hex(kp.public_key().as_ref()));
        self.sig = Some(crypto::hex(kp.sign(&self.signed_bytes()).as_ref()));
        Ok(())
    }

    /// Whether the rules accept this record for `commit` going into
    /// `branch`: right commit, repository and branch, and, when the rules
    /// list runners, signed by one of them. Returns why not, if not.
    pub fn verify(
        &self,
        gov: &Governance,
        repository: &str,
        commit: &str,
        branch: &str,
    ) -> Result<(), String> {
        if self.commit != commit || self.repository != repository {
            return Err("is for another commit or repository".into());
        }
        if self.into != branch {
            return Err(format!("was run for {}, not {branch}", self.into));
        }
        let want: Vec<&str> = gov.checks.iter().map(|c| c.0.as_str()).collect();
        let got: Vec<&str> = self.checks.iter().map(|c| c.name.as_str()).collect();
        if want != got
            || gov
                .checks
                .iter()
                .zip(&self.checks)
                .any(|(w, g)| w.1 != g.command)
        {
            return Err(format!(
                "ran different checks than {GOV_FILE} on {branch} names"
            ));
        }
        let want: Vec<(String, String)> = gov
            .audits
            .iter()
            .map(|a| (a.name.clone(), a.command()))
            .collect();
        let got: Vec<(String, String)> = self
            .audits
            .iter()
            .map(|a| (a.name.clone(), a.command.clone()))
            .collect();
        if want != got {
            return Err(format!(
                "ran different audits than {GOV_FILE} on {branch} names"
            ));
        }
        // Format 1 signed bytes leave the audits out, so audits on such a
        // record are not covered by its signature (RT VA-1).
        if self.format < 2 && !self.audits.is_empty() {
            return Err("has audits but is in format 1, which does not sign them".into());
        }
        // Far more findings than any audit reports: forged (RT VA-4).
        if self
            .audits
            .iter()
            .any(|a| a.counts.iter().any(|c| *c > MAX_AUDIT_COUNT))
        {
            return Err(format!(
                "has an audit with more than {MAX_AUDIT_COUNT} findings at one severity"
            ));
        }
        // Merged rules: signed by a runner every file that lists any accepts.
        let mut lists = gov.files().iter().map(|g| &g.runners);
        let Some(first) = lists.find(|r| !r.is_empty()) else {
            return Ok(());
        };
        let (Some(name), Some(key), Some(sig)) = (&self.runner, &self.key, &self.sig) else {
            return Err(format!("is not signed, and {GOV_FILE} lists runners"));
        };
        let listed = |list: &BTreeMap<String, [u8; 32]>| {
            let k = *list
                .get(name)
                .ok_or_else(|| format!("{name} is not a runner in {GOV_FILE}"))?;
            if crypto::hex(&k) != *key {
                return Err(format!(
                    "signed with a key {GOV_FILE} does not list for {name}"
                ));
            }
            Ok(k)
        };
        let runner = listed(first)?;
        for list in lists.filter(|r| !r.is_empty()) {
            listed(list)?;
        }
        let sig = crypto::unhex(sig).ok_or("bad signature encoding")?;
        UnparsedPublicKey::new(&ED25519, runner)
            .verify(&self.signed_bytes(), &sig)
            .map_err(|_| "signature does not verify".to_string())
    }
}

/// What someone puts in the landing queue: exactly this is signed for.
#[derive(Debug, Clone, Copy)]
pub struct Queueing<'a> {
    /// The repository, as in a check record.
    pub repository: &'a str,
    /// The commit that is to land.
    pub commit: &'a str,
    /// The branch it comes from.
    pub branch: &'a str,
    /// The branch it is for.
    pub onto: &'a str,
}

impl Queueing<'_> {
    fn signed_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            "sc-queue-v1",
            self.repository,
            self.commit,
            self.branch,
            self.onto,
        ))
        .expect("tuple serializes")
    }
}

/// A signature by who put something in the landing queue. Names are what
/// people say they are; this is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vouch {
    /// Public key, hex.
    pub key: String,
    /// Ed25519 signature, hex.
    pub sig: String,
}

impl Vouch {
    /// Signs for `what` with a queuer's key.
    pub fn sign(seed: &crypto::Key, what: &Queueing) -> Result<Vouch, String> {
        let kp = Ed25519KeyPair::from_seed_unchecked(seed.expose())
            .map_err(|_| "bad queuer key".to_string())?;
        Ok(Vouch {
            key: crypto::hex(kp.public_key().as_ref()),
            sig: crypto::hex(kp.sign(&what.signed_bytes()).as_ref()),
        })
    }

    /// Whether it is as long as a key and a signature are.
    pub(crate) fn is_whole(&self) -> bool {
        let hex = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
        hex(&self.key, 64) && hex(&self.sig, 128)
    }

    fn holds(&self, what: &Queueing) -> bool {
        self.is_whole() && signed_by(&self.key, &self.sig, &what.signed_bytes()).is_ok()
    }
}

/// Public key (hex) for an approver seed.
pub fn public_key_hex(seed: &crypto::Key) -> Result<String, String> {
    Ed25519KeyPair::from_seed_unchecked(seed.expose())
        .map(|kp| crypto::hex(kp.public_key().as_ref()))
        .map_err(|_| "bad approver key".to_string())
}

/// The files a check or audit command runs or is steered by, lower-case and
/// relative to the repository: the program itself, the script handed to an
/// interpreter (`python3.12 x.py`, `/bin/sh x.sh`, `env sh x.sh`,
/// `python -m pkg.mod`), commands inside `sh -c '...'`, each part of
/// `a && b; c | d`, and the file a tool reads on its own (`make` reads the
/// Makefile). Grouped shell flags (`-lc`, `-euo pipefail -c`) and wrapper
/// flags with values (`timeout 300`, `nice -n 10`) are read, a quoted
/// command string given to anything (`cmd /c "..."`, `pwsh -Command "..."`)
/// is read as a command, and any word that names a script by path counts,
/// wherever it stands.
///
/// Directories fail closed (fourth review of #51). The reader does not
/// try to follow the order in which a command moves between directories:
/// every move it finds anywhere in the command (`cd`, `pushd`, `chdir`,
/// `Set-Location`, a `-C`, `--chdir`, `--cwd`, `--directory`, `--prefix`,
/// `--working-directory` or `-WorkingDirectory` flag), before or after a
/// keyword, inside or outside a group, counts, and each script is
/// protected in every directory those moves can reach from the top of
/// the repository, including the top itself. A move to a place it cannot
/// work out (an absolute path, `~`, a variable, `cd -`, a loop that can
/// repeat a move, too many moves) makes a script's place unknown: the
/// script is then protected wherever a file of that name sits
/// (`*/name`, see `is_check_script`). This protects more than a shell
/// would run; that is the safe side. A script reached some way the
/// command does not name at all is not protected (docs/audits.md).
pub fn command_scripts(cmd: &str) -> Vec<String> {
    let mut r = Reading::default();
    scripts_in(cmd, &mut r, 0);
    let mut unknown = r.unknown || (r.loops && !r.moves.is_empty());
    let dirs = candidate_dirs(&r.moves, &mut unknown);
    let mut out = Vec::new();
    for name in &r.names {
        for d in &dirs {
            match resolve(d, name) {
                Some(p) if !p.is_empty() => out.push(p),
                Some(_) => {}
                None => out.extend(wildcard(name)),
            }
        }
        if unknown {
            out.extend(wildcard(name));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// What a command was found to name: script names relative to wherever
/// it runs, the directory moves it makes, and whether any move could not
/// be worked out.
#[derive(Default)]
struct Reading {
    names: Vec<String>,
    moves: Vec<String>,
    unknown: bool,
    loops: bool,
}

impl Reading {
    fn name(&mut self, f: &str) {
        self.name_only(f);
        // A Python script, however it is run (`./tools/runner.py`, `uv run
        // tools/runner.py`, `pypy3 ...`): Python puts its directory first
        // for every import it makes (twelfth review of #51).
        let lower = f.to_ascii_lowercase();
        if !f.contains('*') && (lower.ends_with(".py") || lower.ends_with(".pyw")) {
            python_script_dir(f, self);
        }
    }

    /// Names exactly `f`, without the directory of a Python script: for
    /// `python -m`, which does not put the module's directory first.
    fn name_only(&mut self, f: &str) {
        self.names.push(f.replace('\\', "/"));
    }

    fn move_to(&mut self, target: Option<&String>) {
        match target {
            Some(d) if is_plain_dir(d) => self.moves.push(d.replace('\\', "/")),
            _ => self.unknown = true,
        }
    }
}

/// A relative directory this reader can follow: not absolute, not home,
/// no variable, substitution, glob or drive letter.
fn is_plain_dir(d: &str) -> bool {
    !d.is_empty()
        && d != "-"
        && !d.starts_with(['/', '\\'])
        && !d.contains(['$', '~', '%', '`', '*', '?', '[', '{', ':'])
}

/// Most moves followed in a row, and most directories kept, before the
/// reader gives up and treats the place as unknown.
const MAX_MOVES: usize = 6;
const MAX_DIRS: usize = 64;

/// Every directory a command can be in: the top, and whatever any order
/// of its moves reaches from there. Sets `unknown` when a move leaves the
/// repository or there are too many to follow.
fn candidate_dirs(moves: &[String], unknown: &mut bool) -> Vec<String> {
    let mut dirs = vec![String::new()];
    if moves.len() > MAX_MOVES {
        *unknown = true;
    }
    let mut frontier = dirs.clone();
    for _ in 0..moves.len().min(MAX_MOVES) {
        let mut next = Vec::new();
        for d in &frontier {
            for m in moves {
                match resolve(d, m) {
                    Some(x) if !dirs.contains(&x) => {
                        dirs.push(x.clone());
                        next.push(x);
                    }
                    Some(_) => {}
                    None => *unknown = true,
                }
            }
        }
        if dirs.len() > MAX_DIRS {
            *unknown = true;
            dirs.truncate(MAX_DIRS);
            break;
        }
        frontier = next;
    }
    dirs
}

/// `name` seen from directory `base`, lower-case; `None` when it climbs
/// out of the top of the repository.
fn resolve(base: &str, name: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in base.split('/').chain(name.split(['/', '\\'])) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            x => parts.push(x),
        }
    }
    Some(parts.join("/").to_ascii_lowercase())
}

/// `*/name` for a script whose directory is unknown: what is left of the
/// name after its last climb out.
fn wildcard(name: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in name.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    parts.clear();
                }
            }
            x => parts.push(x),
        }
    }
    (!parts.is_empty()).then(|| format!("*/{}", parts.join("/").to_ascii_lowercase()))
}

/// Whether a protected entry from `command_scripts` covers `path`
/// (already normalized): equal, or `*/name` and the path ends in `name`.
fn script_matches(entry: &str, path: &str) -> bool {
    match entry.strip_prefix("*/") {
        Some(rest) => {
            tail_matches(rest, path)
                || path
                    .match_indices('/')
                    .any(|(i, _)| tail_matches(rest, &path[i + 1..]))
        }
        None => tail_matches(entry, path),
    }
}

/// `entry` covers `path` part by part: each `/`-separated part is equal,
/// or holds one `*` that stands for any run of characters within that
/// part (`__pycache__/runner.*` covers `__pycache__/runner.cpython-313.pyc`;
/// `tools/*.py` covers `tools/json.py`; `tools/*/__init__.*` covers
/// `tools/json/__init__.py`). A `*` never crosses a `/`.
fn tail_matches(entry: &str, path: &str) -> bool {
    let mut want = entry.split('/');
    let mut have = path.split('/');
    loop {
        match (want.next(), have.next()) {
            (None, None) => return true,
            (Some(w), Some(h)) => {
                let ok = match w.split_once('*') {
                    Some((start, end)) => {
                        h.len() >= start.len() + end.len()
                            && h.starts_with(start)
                            && h.ends_with(end)
                    }
                    None => w == h,
                };
                if !ok {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn scripts_in(cmd: &str, r: &mut Reading, depth: usize) {
    if depth > 6 {
        // Too deep to read: fail closed. Every word that looks like a
        // script is protected wherever a file of that name sits.
        r.unknown = true;
        for word in cmd.split(|c: char| {
            c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '&' | '|' | '(' | ')')
        }) {
            let word = word.trim_matches('\\');
            if looks_like_script_path(word) {
                r.name(word);
            }
        }
        return;
    }
    for words in shell_segments(cmd) {
        directory_moves(&words, r);
        // Belt and braces (review of #51): any word that names a script
        // by path is protected, wherever it stands, so a wrapper or flag
        // this reader does not know cannot hide it.
        for word in &words {
            // A quoted command string handed to anything (`cmd /c "..."`,
            // `pwsh -Command "..."`, `su -c "..."`) is read as a command
            // too (second review of #51).
            if word.contains(char::is_whitespace) {
                scripts_in(word, r, depth + 1);
                continue;
            }
            let word = match word.rsplit_once('=') {
                Some((_, v)) if word.starts_with('-') => v,
                _ => word.as_str(),
            };
            if looks_like_script_path(word) {
                r.name(word);
            }
        }
        scripts_in_words(&words, r, depth);
    }
}

/// Every directory move in one simple command, wherever it stands: a
/// `cd`-like word (after `if`, `{`, `!` or anything else) and the
/// directory after it, and a directory flag with its value (`make -C d`,
/// `-Cd`, `env --chdir=d`, `pwsh -wd d`).
fn directory_moves(words: &[String], r: &mut Reading) {
    for (i, w) in words.iter().enumerate() {
        let lower = w.to_ascii_lowercase();
        if matches!(lower.as_str(), "while" | "until" | "for" | "do" | "goto") {
            r.loops = true;
        }
        // A script run in this same shell can move it (fifth review of
        // #51): `. env.sh`, `source env.sh`, cmd's `call setup.bat`, and
        // any batch or PowerShell script.
        let after_keyword = i == 0
            || matches!(
                words[i - 1].as_str(),
                "if" | "then" | "else" | "elif" | "do" | "!" | "{" | "time" | "exec"
            );
        let tool = program_name(w);
        // A setting that makes a shell run a file first, or changes where
        // `cd` looks (`BASH_ENV=env.sh bash -c ...`, sixth review of #51).
        let moving_setting = setting_name(w).is_some_and(|k| moving_setting(&k));
        // `[Environment]::SetEnvironmentVariable(...)` can set any of them;
        // its name is in the next part of the command (ninth review of #51).
        if moving_setting
            || lower.contains("setenvironmentvariable")
            || (lower == "." && after_keyword)
            || lower == "source"
            || lower == "call"
            || [".ps1", ".bat", ".cmd"].iter().any(|e| tool.ends_with(e))
        {
            r.unknown = true;
        }
        if let Some(inline) = cd_spelling(w) {
            // Skip flags (`cd -P`, `Set-Location -Path`) and cmd's `/d`.
            match inline {
                Some(d) => r.move_to(Some(&d)),
                None => {
                    let target = words[i + 1..]
                        .iter()
                        .find(|a| !a.starts_with('-') && !a.eq_ignore_ascii_case("/d"));
                    r.move_to(target);
                }
            }
            continue;
        }
        if !w.starts_with('-') {
            continue;
        }
        let (flag, inline) = match lower.split_once('=') {
            Some((f, _)) if lower.starts_with("--") => {
                (f.to_string(), w.split_once('=').map(|x| x.1))
            }
            _ => (lower.clone(), None),
        };
        let dir_flag = w == "-C"
            || matches!(
                flag.as_str(),
                "--chdir"
                    | "--cwd"
                    | "--directory"
                    | "--prefix"
                    | "--working-directory"
                    | "-wd"
                    | "--wd"
            )
            || (flag.len() >= 4 && "-workingdirectory".starts_with(&flag));
        if dir_flag {
            match inline {
                Some(v) => r.move_to(Some(&v.to_string())),
                None => r.move_to(words.get(i + 1)),
            }
        } else if w.len() > 2 && w.starts_with("-C") && !w.starts_with("--") {
            r.move_to(Some(&w[2..].to_string()));
        }
    }
}

/// One simple command, as words.
fn scripts_in_words(words: &[String], r: &mut Reading, depth: usize) {
    let mut w: &[String] = words;
    // Leading `NAME=value` settings and wrappers that run what follows.
    // A wrapper's own flags may take values (`nice -n 10`, `timeout 300`,
    // `sudo -u x`), so skip to the first word that is a command we know
    // or a path; failing that, to the first word that is not a flag.
    loop {
        match w.first().map(String::as_str) {
            Some(x) if is_assignment(x) => w = &w[1..],
            Some(x) if is_wrapper(&program_name(x)) => {
                let mut rest = &w[1..];
                // `flock [opts] LOCKFILE cmd`: the lock file is data.
                if program_name(x) == "flock" {
                    let lock = rest.iter().position(|a| {
                        !a.starts_with('-') && !a.chars().all(|c| c.is_ascii_digit())
                    });
                    if let Some(i) = lock {
                        rest = &rest[i + 1..];
                    }
                }
                let known = rest
                    .iter()
                    .position(|a| !a.starts_with('-') && !is_assignment(a) && is_command_word(a));
                let start = match known {
                    Some(i) => i,
                    None => rest
                        .iter()
                        .position(|a| !a.starts_with('-') && !is_assignment(a))
                        .unwrap_or(rest.len()),
                };
                // A skipped word that is not a flag, a setting or a number
                // may be a flag's value that picks the directory (`sudo -D
                // tools`, fifth review of #51): the place is unknown.
                // A value joined to its flag counts the same way (`sudo
                // -Dtools`, `--chdir=d`; `nice -n10` is a number), and
                // sudo's login shell starts in the home directory (sixth
                // review of #51).
                let tool = program_name(x);
                if rest[..start].iter().any(|a| {
                    let value = if let Some(long) = a.strip_prefix("--") {
                        long.split_once('=').map(|(_, v)| v)
                    } else if a.starts_with('-') {
                        a.get(2..).filter(|v| !v.is_empty())
                    } else if is_assignment(a) {
                        None
                    } else {
                        Some(a.as_str())
                    };
                    value.is_some_and(|v| !v.starts_with(|c: char| c.is_ascii_digit()))
                        || (matches!(tool.as_str(), "sudo" | "doas")
                            && matches!(a.as_str(), "-i" | "--login"))
                }) {
                    r.unknown = true;
                }
                w = &rest[start..];
            }
            _ => break,
        }
    }
    if python_launcher(w, r, depth) {
        return;
    }
    let Some(first) = w.first() else { return };
    let tool = program_name(first);
    // Directory moves were taken by `directory_moves`.
    if cd_spelling(first).is_some() || matches!(tool.as_str(), "popd" | "pop-location") {
        return;
    }
    // `. env.sh`, `source env.sh`: the script runs here (and made the
    // place unknown in `directory_moves`).
    if tool == "." || tool == "source" {
        if let Some(f) = w.get(1).filter(|f| !f.starts_with('/')) {
            r.name(f);
        }
        return;
    }
    if !implied_files(&tool).is_empty() {
        tool_files(&tool, &w[1..], r);
        return;
    }
    if is_shell(&tool) {
        shell_args(&w[1..], r, depth);
        return;
    }
    if !is_interpreter(&tool) {
        if !first.starts_with('/') {
            r.name(first);
            // `./setup` or `tools\setup` with no extension: PowerShell runs
            // setup.ps1 and cmd runs setup.bat, in the same shell, which
            // keeps any move it makes (sixth review of #51).
            // Nor can a name whose ending is not a script's: cmd and
            // PowerShell also try their own endings on `tools\setup.local`.
            let last = first.rsplit(['/', '\\']).next().unwrap_or("");
            let plain_script = last.rsplit_once('.').is_some_and(|(stem, ext)| {
                let ext = ext.to_ascii_lowercase();
                !stem.is_empty()
                    && SCRIPT_EXTENSIONS.contains(&ext.as_str())
                    && !matches!(ext.as_str(), "bat" | "cmd" | "ps1")
            });
            if first.contains(['/', '\\']) && !plain_script {
                r.unknown = true;
                // Its shebang may name Python, which puts the file's own
                // directory first for every import (thirteenth review of
                // #51): protect that directory's Python files too.
                python_script_dir(first, r);
            }
        }
        // A program this reader does not know, given a script (`find
        // -execdir ./a.sh`, `git submodule foreach ./a.sh`, `start /D d
        // a.bat`), may run it from any directory (fifth review of #51).
        if w[1..].iter().any(|a| names_a_script(a, depth)) {
            r.unknown = true;
        }
        return;
    }
    let pwsh = matches!(tool.as_str(), "pwsh" | "powershell");
    let mut args = w[1..].iter();
    while let Some(a) = args.next() {
        let flag = a.to_ascii_lowercase();
        // `cmd /c ...`, `pwsh -Command ...`: the rest is a command.
        let command_flag = match tool.as_str() {
            "cmd" => flag == "/c" || flag == "/k",
            _ => pwsh && flag.len() >= 2 && "-command".starts_with(&flag),
        };
        if command_flag {
            let rest: Vec<String> = args.cloned().collect();
            scripts_in_words(&rest, r, depth + 1);
            return;
        }
        if pwsh && flag.len() >= 2 && "-file".starts_with(&flag) {
            if let Some(f) = args.next() {
                r.name(f);
            }
            given_a_script(args.as_slice(), r, depth);
            return;
        }
        // `pwsh -wd DIR`: the directory was taken by `directory_moves`.
        if pwsh && (flag == "-wd" || (flag.len() >= 4 && "-workingdirectory".starts_with(&flag))) {
            args.next();
            continue;
        }
        // `--check-hash-based-pycs MODE` takes a value (ninth review).
        if is_python(&tool) && flag == "--check-hash-based-pycs" {
            args.next();
            continue;
        }
        // `-m NAME`, joined (`-mNAME`) or grouped (`-Bm NAME`): eighth
        // review of #51.
        if is_python(&tool) && a.starts_with('-') && !a.starts_with("--") {
            let letters = &a[1..];
            match letters.find(['m', 'c', 'W', 'X']) {
                // `-c CODE`, joined or grouped as well (issue #67).
                Some(i) if letters[i..].starts_with('c') => {
                    let joined = &letters[i + 1..];
                    let code = if joined.is_empty() {
                        args.next().map_or("", String::as_str)
                    } else {
                        joined
                    };
                    python_code(code, r);
                    given_a_script(args.as_slice(), r, depth);
                    return;
                }
                Some(i) if letters[i..].starts_with('m') => {
                    let joined = &letters[i + 1..];
                    let m = if joined.is_empty() {
                        args.next().cloned()
                    } else {
                        Some(joined.to_string())
                    };
                    if let Some(m) = m {
                        python_module(&m, r);
                    }
                    given_a_script(args.as_slice(), r, depth);
                    return;
                }
                Some(i) if letters[i + 1..].is_empty() => {
                    // `-W arg`, `-X opt`: the value is not a script.
                    args.next();
                    continue;
                }
                _ => {}
            }
        }
        if a.starts_with('-') || a.starts_with('/') {
            continue;
        }
        r.name(a);
        if is_python(&tool) {
            python_script_dir(a, r);
            python_folder(a, r);
        }
        given_a_script(args.as_slice(), r, depth);
        return;
    }
}

/// `python tools/audit` runs `tools/audit/__main__.py` where that is a folder,
/// which Python then puts first on its search path (issue #66). Of a zip file
/// the name is all there is, and it counts already.
fn python_folder(a: &str, r: &mut Reading) {
    let lower = a.to_ascii_lowercase();
    if !lower.ends_with(".py") && !lower.ends_with(".pyw") {
        python_script_dir(&format!("{a}/__main__.py"), r);
    }
}

/// What `python -c CODE` loads (issue #67): the modules that CODE imports, and
/// anything beside the command, which Python looks at first for each of them.
/// Read without telling code from text, so more counts than would run. As for
/// `python -m`, what those modules import from a folder below does not.
fn python_code(code: &str, r: &mut Reading) {
    python_script_dir("", r);
    // Other places to load from.
    if ["sys.path", "chdir", "addsitedir"]
        .iter()
        .any(|w| code.contains(w))
    {
        r.unknown = true;
    }
    let part = |c: char| c.is_alphanumeric() || c == '_' || c == '.';
    for w in code.split(|c: char| !part(c) && !matches!(c, '/' | '\\' | '-')) {
        if looks_like_script_path(w) {
            r.name(w);
        }
    }
    // A name that is worked out while it runs: any word can be one.
    let any = ["__import__", "import_module", "runpy", "find_spec"]
        .iter()
        .any(|w| code.contains(w));
    // `from BASE import NAME, NAME`, or `import NAME, NAME`.
    let (mut base, mut from, mut import, mut round) = (None, false, false, 0);
    let mut rest = code;
    while let Some(c) = rest.chars().next() {
        let len = rest.find(|c| !part(c)).unwrap_or(rest.len());
        if len == 0 {
            match c {
                '(' => round += 1,
                ')' => round -= 1,
                ';' | ':' => (base, from, import) = (None, false, false),
                '\n' if round < 1 => (base, from, import) = (None, false, false),
                _ => {}
            }
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let w = rest[..len].trim_matches('.');
        rest = &rest[len..];
        match w {
            "" => {}
            "from" => (base, from, import) = (None, true, false),
            "import" => (from, import) = (false, true),
            _ if from => {
                python_module_files(w, r);
                base = Some(w);
                from = false;
            }
            _ if import || any => {
                python_module_files(w, r);
                if let Some(b) = base.filter(|_| import) {
                    python_module_files(&format!("{b}.{w}"), r);
                }
            }
            _ => {}
        }
    }
}

/// Python puts a script's own directory first on its search path, so
/// every `import` the script makes, of the standard library, of a package
/// or of its own helpers, loads a file there first if one exists (eleventh
/// review of #51). Protect every file in that directory Python can import:
/// modules with any ending, packages, and compiled copies.
fn python_script_dir(script: &str, r: &mut Reading) {
    let dir = match script.replace('\\', "/").rsplit_once('/') {
        Some((d, _)) => format!("{d}/"),
        None => String::new(),
    };
    for ending in PYTHON_ENDINGS {
        r.name_only(&format!("{dir}*.{ending}"));
        r.name_only(&format!("{dir}*/__init__.{ending}"));
    }
    r.name_only(&format!("{dir}__pycache__/*"));
    r.name_only(&format!("{dir}*/__pycache__/__init__.*"));
}

/// Whether a script's first line hands it to Python (`#!/usr/bin/python3 -E`,
/// `#!/usr/bin/env -S uv run --script`). When it cannot be told, it does.
pub(crate) fn first_line_is_python(script: &[u8]) -> bool {
    let line = script.split(|b| *b == b'\n').next().unwrap_or_default();
    let Some(line) = line.strip_prefix(b"#!") else {
        return false;
    };
    let line = String::from_utf8_lossy(line);
    // `env -S` puts variables in.
    if line.contains("${") {
        return true;
    }
    // It also takes quotes and backslashes out, and some of those stand for a
    // space. In a path of Windows they are what they look like.
    let mut read = String::new();
    let mut chars = line.chars().filter(|c| !matches!(c, '"' | '\''));
    while let Some(c) = chars.next() {
        read.push(match c {
            '\\' => match chars.next() {
                Some('_' | 'f' | 'n' | 'r' | 't' | 'v') | None => ' ',
                Some(c) => c,
            },
            c => c,
        });
    }
    let starts_it = |w: &str| {
        let w = program_name(w);
        is_python(&w) || PYTHON_LAUNCHERS.contains(&w.as_str())
    };
    let plain = line.replace(['"', '\''], "");
    let mut words = plain.split_whitespace().chain(read.split_whitespace());
    words.any(|w| {
        // `-Spython3`, `-vSpython3`, `--split-string=python3`.
        let joined = w.starts_with('-');
        starts_it(w) || joined && w.char_indices().any(|(i, _)| starts_it(&w[i..]))
    })
}

/// Endings Python imports a module from (`.pyw` on Windows; `.so` and
/// `.pyd` extension modules, whatever comes before the ending).
const PYTHON_ENDINGS: &[&str] = &["py", "pyc", "pyw", "so", "pyd"];

/// Tools that set up a Python environment and run a command in it
/// (`uv run`, `poetry run`). They read their own config, which can set
/// the directory, the search path or a named script, so the place is
/// unknown and that config is protected (eleventh review of #51).
const PYTHON_LAUNCHERS: &[&str] = &[
    "uv",
    "uvx",
    "pipx",
    "poetry",
    "pipenv",
    "pdm",
    "hatch",
    "rye",
    "conda",
    "mamba",
    "micromamba",
    "pixi",
];

/// Files those launchers read for settings and named scripts.
const LAUNCHER_FILES: &[&str] = &[
    "pyproject.toml",
    "uv.toml",
    "poetry.toml",
    "pipfile",
    "pdm.toml",
    ".pdm.toml",
    "hatch.toml",
    "pixi.toml",
    ".python-version",
    ".env",
    // Lock files pick which package each name installs from.
    "uv.lock",
    "poetry.lock",
    "pdm.lock",
    "pipfile.lock",
    "pixi.lock",
];

/// `uv run [opts] CMD`, `uv run -m mod`, `poetry run CMD`: read what the
/// launcher runs, with the place unknown. Returns false when `w` is not a
/// launcher's `run`.
fn python_launcher(w: &[String], r: &mut Reading, depth: usize) -> bool {
    let tool = match w.first() {
        Some(t) => program_name(t),
        None => return false,
    };
    if !PYTHON_LAUNCHERS.contains(&tool.as_str()) {
        return false;
    }
    // `uvx` is `uv tool run`.
    let run = if tool == "uvx" {
        0
    } else {
        match w.iter().position(|a| a == "run") {
            Some(i) => i,
            None => return false,
        }
    };
    r.unknown = true;
    for f in LAUNCHER_FILES {
        r.name(f);
    }
    let rest = &w[run + 1..];
    // `uv run -m mod` / `uv run -mmod`: Python is implied.
    let module = rest
        .iter()
        .position(|a| !a.starts_with('-') || a.starts_with("-m"));
    if let Some(i) = module.filter(|&i| rest[i].starts_with("-m")) {
        let mut words = vec!["python".to_string()];
        words.extend(rest[i..].iter().cloned());
        scripts_in_words(&words, r, depth + 1);
        return true;
    }
    // Otherwise the command starts at the first word we know; failing
    // that, every word that names a script is protected everywhere.
    match rest
        .iter()
        .position(|a| !a.starts_with('-') && is_command_word(a))
    {
        Some(i) => {
            // `uv run DIR` is `python DIR`.
            if rest[i].contains(['/', '\\']) {
                python_folder(&rest[i], r);
            }
            scripts_in_words(&rest[i..], r, depth + 1);
        }
        None => {
            for a in rest {
                if names_a_script(a, depth) {
                    r.name(a);
                }
            }
        }
    }
    true
}

/// A script handed another script (`bash each.sh ./a.sh`, `python
/// each.py ./a.sh`) can run it from anywhere, like `find -execdir`: the
/// place is unknown (sixth review of #51).
fn given_a_script(rest: &[String], r: &mut Reading, depth: usize) {
    if rest.iter().any(|a| names_a_script(a, depth)) {
        r.unknown = true;
    }
}

/// The files `python -m a.b.c` runs: the module or package itself, and
/// every parent package's `__init__` first. Python finds each by more
/// than one ending (`.py`, `.pyc`, `.so`, `.pyd`) and a package directory
/// wins over a module, so each counts with any ending beside it, and so
/// does its compiled copy in `__pycache__`, which Python can load without
/// reading the source (eighth and ninth reviews of #51).
fn python_module(m: &str, r: &mut Reading) {
    python_module_files(m, r);
    // `-m` puts the command's directory first on the search path before
    // Python's module runner imports its own helpers, so a standard-library
    // name planted there runs first: protect each of them, as a module, a
    // package and a compiled copy (tenth review of #51).
    for n in crate::python_stdlib::NAMES
        .iter()
        .chain(crate::python_stdlib::NEWER)
    {
        r.name(&format!("{n}.*"));
        r.name(&format!("{n}/*"));
        r.name(&format!("{n}/__pycache__/*"));
        r.name(&format!("__pycache__/{n}.*"));
    }
}

fn python_module_files(m: &str, r: &mut Reading) {
    let path = m.replace('.', "/");
    let mut stems = vec![
        path.clone(),
        format!("{path}/__main__"),
        format!("{path}/__init__"),
    ];
    let parts: Vec<&str> = path.split('/').collect();
    for n in 1..parts.len() {
        stems.push(format!("{}/__init__", parts[..n].join("/")));
    }
    for stem in stems {
        let (dir, file) = match stem.rsplit_once('/') {
            Some((d, f)) => (format!("{d}/"), f),
            None => (String::new(), stem.as_str()),
        };
        r.name_only(&format!("{stem}.py"));
        r.name(&format!("{stem}.*"));
        r.name(&format!("{dir}__pycache__/{file}.*"));
    }
}

/// A shell's arguments: one-letter flags may be grouped (`-lc`,
/// `-euo pipefail`); `o`/`O` take the next word as their value, as do
/// `--rcfile` and `--init-file`. With `c`, the first word that is not an
/// option is a command string; without it, the script to run.
fn shell_args(args: &[String], r: &mut Reading, depth: usize) {
    let mut command = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a == "--rcfile" || a == "--init-file" {
            if let Some(f) = args.get(i + 1) {
                r.name(f);
            }
            i += 2;
            continue;
        }
        if a.starts_with("--") {
            i += 1;
            continue;
        }
        if (a.starts_with('-') || a.starts_with('+')) && a.len() > 1 {
            let letters = &a[1..];
            if letters.contains('c') {
                command = true;
            }
            let values = letters.chars().filter(|c| matches!(c, 'o' | 'O')).count();
            i += 1 + values;
            continue;
        }
        break;
    }
    let Some(word) = args.get(i) else { return };
    if command {
        scripts_in(word, r, depth + 1);
    } else {
        if !word.starts_with('/') {
            r.name(word);
        }
        given_a_script(&args[i + 1..], r, depth);
    }
}

fn is_shell(tool: &str) -> bool {
    matches!(tool, "sh" | "bash" | "zsh" | "dash" | "ksh")
}

fn is_interpreter(tool: &str) -> bool {
    is_python(tool)
        || matches!(
            tool,
            "node" | "deno" | "bun" | "pwsh" | "powershell" | "ruby" | "perl" | "php" | "cmd"
        )
}

fn is_wrapper(tool: &str) -> bool {
    matches!(
        tool,
        "env"
            | "exec"
            | "time"
            | "nice"
            | "nohup"
            | "command"
            | "call"
            | "timeout"
            | "ionice"
            | "stdbuf"
            | "taskset"
            | "chrt"
            | "setsid"
            | "sudo"
            | "doas"
            | "xvfb-run"
            | "unbuffer"
            | "caffeinate"
            | "xargs"
            | "flock"
    )
}

/// The files a tool such as `make` reads: its default file, and a file it
/// is told to read instead (`make -f build.mk`, `just --justfile f`). The
/// folder `-C dir` (`--directory`, npm's `--prefix`) moves it to is taken
/// by `directory_moves`.
fn tool_files(tool: &str, args: &[String], r: &mut Reading) {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if a.starts_with("--") => (f, Some(v)),
            _ => (a, None),
        };
        match flag {
            "-C" | "--directory" | "--prefix" | "--cwd" | "--working-directory" => {
                if inline.is_none() {
                    i += 1;
                }
            }
            "-f" | "--file" | "--makefile" | "--justfile" => {
                let f = match inline {
                    Some(v) => Some(v.to_string()),
                    None => {
                        i += 1;
                        args.get(i).cloned()
                    }
                };
                if let Some(f) = f
                    && !f.starts_with('/')
                    && !f.contains(':')
                {
                    r.name(&f);
                }
            }
            _ if flag.len() > 2 && flag.starts_with("-f") && inline.is_none() => {
                r.name(&flag[2..]);
            }
            _ => {}
        }
        i += 1;
    }
    for f in implied_files(tool) {
        r.name(f);
    }
}

/// Commands that move to another directory: `cd`, `pushd`, `chdir`,
/// and PowerShell's `Set-Location`, `sl` and `Push-Location`.
fn is_cd(tool: &str) -> bool {
    matches!(
        tool,
        "cd" | "pushd" | "chdir" | "set-location" | "sl" | "push-location"
    )
}

/// The name a word sets in the environment, upper-case: `NAME=v`,
/// `NAME+=v` (bash appends), and PowerShell's `$env:NAME=v`, `$env:NAME`
/// and `env:NAME` (`Set-Item env:NAME v`). Windows names ignore case, so
/// `set pythonpath=d` counts (eighth review of #51).
fn setting_name(w: &str) -> Option<String> {
    let lower = w.to_ascii_lowercase();
    let ps = lower
        .strip_prefix("$env:")
        .or_else(|| lower.strip_prefix("${env:"))
        .or_else(|| lower.strip_prefix("env:"));
    let name = match ps {
        Some(rest) => rest.split(['=', '}']).next().unwrap_or("").trim(),
        None if is_assignment(w) => lower.split_once('=').map(|(k, _)| k)?,
        None => return None,
    };
    let name = name.strip_suffix('+').unwrap_or(name);
    (!name.is_empty()).then(|| name.to_ascii_uppercase())
}

/// A setting that makes a shell run a file first, or picks which file a
/// name runs: `BASH_ENV`, `CDPATH`, any search path (`PATH`,
/// `PYTHONPATH`), `PATHEXT` (sixth to eighth reviews of #51).
fn moving_setting(k: &str) -> bool {
    matches!(
        k,
        "BASH_ENV" | "ENV" | "ZDOTDIR" | "CDPATH" | "PROMPT_COMMAND" | "HOME" | "PATHEXT"
    ) || k.starts_with("BASH_FUNC_")
        || k.ends_with("PATH")
}

/// Whether `w` is a directory move, and the directory written in the same
/// word if there is one: `cd`, an escaped `c\d`, and cmd's run-together
/// `cd/d`, `chdir/d`, `cd..\other` (fifth review of #51).
fn cd_spelling(w: &str) -> Option<Option<String>> {
    let lower = w.to_ascii_lowercase();
    if is_cd(&program_name(w)) || is_cd(&lower.replace('\\', "")) {
        return Some(None);
    }
    for name in ["chdir", "pushd", "cd"] {
        if let Some(rest) = lower.strip_prefix(name)
            && rest.starts_with(['.', '/', '\\'])
        {
            let rest = &w[name.len()..];
            let rest = match rest.get(..2) {
                Some(d) if d.eq_ignore_ascii_case("/d") => &rest[2..],
                _ => rest,
            };
            return Some((!rest.is_empty()).then(|| rest.to_string()));
        }
    }
    None
}

/// Whether an argument names a script: a script path (also as a
/// `--flag=value`), or a command string that names one.
fn names_a_script(a: &str, depth: usize) -> bool {
    if a.contains(char::is_whitespace) {
        let mut sub = Reading::default();
        scripts_in(a, &mut sub, depth + 1);
        return !sub.names.is_empty();
    }
    let v = match a.rsplit_once('=') {
        Some((_, v)) if a.starts_with('-') => v,
        _ => a,
    };
    looks_like_script_path(v)
}

/// Files a tool reads on its own (`make` reads the Makefile).
fn implied_files(tool: &str) -> &'static [&'static str] {
    match tool {
        "make" | "gmake" => &["makefile", "gnumakefile"],
        "npm" | "yarn" | "pnpm" | "npx" => &["package.json"],
        "just" => &["justfile"],
        "tox" => &["tox.ini"],
        "nox" => &["noxfile.py"],
        _ => &[],
    }
}

/// A word that starts a command this reader understands, or a path.
fn is_command_word(w: &str) -> bool {
    let tool = program_name(w);
    is_shell(&tool)
        || is_interpreter(&tool)
        || is_wrapper(&tool)
        || !implied_files(&tool).is_empty()
        || is_cd(&tool)
        || tool == "popd"
        || tool == "pop-location"
        || w.contains(['/', '\\'])
}

const SCRIPT_EXTENSIONS: &[&str] = &[
    "sh", "bash", "zsh", "py", "js", "mjs", "cjs", "ts", "rb", "pl", "php", "ps1", "bat", "cmd",
];

/// A relative path to a script: a known script extension, or a path with
/// a `/` whose last part has no extension (`./run_tests`). Data files
/// such as `tests/input.txt` are not scripts.
fn looks_like_script_path(w: &str) -> bool {
    if w.is_empty() || w.starts_with(['/', '-', '$']) || w.contains(char::is_whitespace) {
        return false;
    }
    let w = w.replace('\\', "/");
    let last = w.rsplit('/').next().unwrap_or("");
    if last.is_empty() || last == "." || last == ".." {
        return false;
    }
    match last.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => {
            SCRIPT_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
        }
        _ => w.contains('/'),
    }
}

/// Splits a command into simple commands at `;`, `&&`, `||`, `|`, `&`,
/// parentheses and newlines, each a list of words with quotes removed.
fn shell_segments(cmd: &str) -> Vec<Vec<String>> {
    let mut segs = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = cmd.chars().peekable();
    let end_word = |word: &mut String, in_word: &mut bool, words: &mut Vec<String>| {
        if *in_word {
            words.push(std::mem::take(word));
            *in_word = false;
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_word = true;
                for d in chars.by_ref() {
                    if d == '\'' {
                        break;
                    }
                    word.push(d);
                }
            }
            '"' => {
                in_word = true;
                while let Some(d) = chars.next() {
                    match d {
                        '"' => break,
                        '\\' if matches!(chars.peek(), Some('"') | Some('\\')) => {
                            word.push(chars.next().unwrap_or('\\'))
                        }
                        _ => word.push(d),
                    }
                }
            }
            ';' | '&' | '|' | '(' | ')' | '\n' | '\r' => {
                end_word(&mut word, &mut in_word, &mut words);
                if !words.is_empty() {
                    segs.push(std::mem::take(&mut words));
                }
            }
            c if c.is_whitespace() => end_word(&mut word, &mut in_word, &mut words),
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    end_word(&mut word, &mut in_word, &mut words);
    if !words.is_empty() {
        segs.push(words);
    }
    segs
}

fn is_assignment(w: &str) -> bool {
    match w.split_once('=') {
        Some((k, _)) => {
            // bash's `NAME+=value` appends.
            let k = k.strip_suffix('+').unwrap_or(k);
            !k.is_empty()
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !k.starts_with(|c: char| c.is_ascii_digit())
        }
        None => false,
    }
}

/// `/usr/bin/Python3.12.exe` is `python3.12`.
fn program_name(w: &str) -> String {
    let w = w.replace('\\', "/").to_ascii_lowercase();
    let base = w.rsplit('/').next().unwrap_or("");
    base.strip_suffix(".exe").unwrap_or(base).to_string()
}

/// `python`, `python3`, `python3.12`, `pythonw`, `py`.
fn is_python(tool: &str) -> bool {
    if tool == "py" || tool == "pythonw" {
        return true;
    }
    // PyPy (`pypy`, `pypy3`, `pypy3.10`) puts the script's directory first too.
    // The letters are other builds of the same (`python3.13t`, `python3.13d`).
    tool.strip_prefix("python")
        .or_else(|| tool.strip_prefix("pypy"))
        .map(|v| v.trim_end_matches(['t', 'd', 'm']))
        .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// Lower-case, `/`-separated, without `.` parts, `..` applied, no leading `/`.
fn normalize_script_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            x => parts.push(x),
        }
    }
    parts.join("/").to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signature is for one commit of one branch onto another in one
    /// repository, by a key that every file with `queuer` lines names.
    #[test]
    fn t600_a_queuers_signature_holds_for_nothing_else() {
        let key = |n: u8| crypto::Key::from_slice(&[n; 32]).unwrap();
        let line = |who: &str, n| format!("queuer {who} {}\n", public_key_hex(&key(n)).unwrap());
        let g = |t: &str| Governance::parse(t).unwrap();
        let what = Queueing {
            repository: "r",
            commit: "c",
            branch: "b",
            onto: "main",
        };
        let v = Vouch::sign(&key(1), &what).unwrap();
        let ok = |g: &Governance, v: Option<&Vouch>| g.refuses_queuer(v, &what).is_none();
        let ann = g(&line("ann", 1));
        assert!(ok(&ann, Some(&v)) && !ok(&ann, None));
        assert_eq!(ann.queuer(Some(&v), &what), Some("ann"));
        for other in [
            Queueing {
                repository: "x",
                ..what
            },
            Queueing {
                commit: "x",
                ..what
            },
            Queueing {
                branch: "x",
                ..what
            },
            Queueing { onto: "x", ..what },
        ] {
            assert!(ann.refuses_queuer(Some(&v), &other).is_some(), "{other:?}");
            assert_eq!(ann.queuer(Some(&v), &other), None);
        }
        // Someone else's signature under her key, hers under another, and
        // one that is right by a key nobody named.
        let eve = Vouch::sign(&key(2), &what).unwrap();
        for (k, s) in [(&v.key, &eve.sig), (&eve.key, &v.sig), (&eve.key, &eve.sig)] {
            let made_up = Vouch {
                key: k.clone(),
                sig: s.clone(),
            };
            assert!(!ok(&ann, Some(&made_up)));
            assert_eq!(ann.queuer(Some(&made_up), &what), None);
        }
        // No line, or `*`: anyone, and nobody is named who did not sign.
        assert!(!g("").limits_queuers() && ok(&g(""), None) && ok(&g(""), Some(&eve)));
        assert!(ok(&g("queuer *\n"), None));
        assert_eq!(g("queuer *\n").queuer(Some(&eve), &what), None);
        // `main`'s list and the branch's own: both have to accept it.
        let both = |own: &str| Governance::merge(ann.clone(), g(own), "rel", 0);
        assert!(both("queuer *\n").limits_queuers());
        assert!(!ok(&both("queuer *\n"), None) && ok(&both("queuer *\n"), Some(&v)));
        assert!(!ok(&both("hold\n"), None) && ok(&both("hold\n"), Some(&v)));
        assert!(!ok(&both(&line("eve", 2)), Some(&v)));
        assert!(!ok(&both(&line("eve", 2)), Some(&eve)));
        assert!(Governance::parse(&(line("ann", 1) + &line("ann", 2))).is_err());
        for bad in ["queuer ann nokey\n", "queuer ann\n", "queuer\n"] {
            assert!(Governance::parse(bad).is_err(), "{bad}");
        }
    }

    /// Every kind of line in both files, with a freeze of `main`'s on the
    /// branch that is absent, over, to come or on (reviews of #97). Over and
    /// to come must answer like absent; on must guard as `branch` does.
    #[test]
    fn a_freeze_guards_like_branch_and_only_while_it_lasts() {
        let k = |n: u8| format!("{n:02x}").repeat(32);
        let lines = [
            String::new(),
            "branch rel".into(),
            "protect q".into(),
            "owner q ann".into(),
            format!("approver ann {}", k(1)),
            format!("approver bob {}", k(2)),
            "approvals 3".into(),
            "agent-deny * q".into(),
            "freeze rel 2024-10-04 2024-10-04".into(),
            "hold".into(),
            "integrity off".into(),
            "integrity review".into(),
            "check t sh q".into(),
            "audit a block=low sh q".into(),
            format!("runner ci {}", k(3)),
            format!("runner mine {}", k(4)),
            format!("queuer ann {}", k(5)),
            "queuer *".into(),
            "tests q".into(),
            "holdout q".into(),
        ];
        // What each question about the merged rules answers. `line`s aside,
        // nothing else of a file is ever asked.
        let answers = |g: &Governance| {
            let per_file: Vec<_> = g
                .files()
                .iter()
                .map(|f| {
                    (
                        f.protects_path("q"),
                        f.min_approvals,
                        format!(
                            "{:?} {:?} {:?} {}",
                            f.approvers, f.runners, f.queuers, f.anyone_queues
                        ),
                    )
                })
                .collect();
            (
                (g.is_protected_branch("rel"), g.frozen("rel", DAY).is_some()),
                (g.protection("q"), g.agent_denied("x", "q")),
                (
                    g.is_listed_test("q"),
                    g.is_holdout("q"),
                    g.is_check_script("q"),
                ),
                (g.min_approvals, g.hold, g.integrity, g.needs_record()),
                (
                    g.checks.clone(),
                    format!("{:?}", g.audits),
                    g.approver_names(),
                ),
                per_file,
            )
        };
        const DAY: i64 = 20_000; // 2024-10-04
        let merge = |main: &str, own: &str| {
            let g = |t: &str| Governance::parse(t).unwrap();
            Governance::merge(g(main), g(own), "rel", DAY)
        };
        for main in &lines {
            for own in &lines {
                let with = |last: &str| answers(&merge(&format!("{main}\n{last}\n"), own));
                let absent = with("");
                for (when, days) in [
                    ("over", "2024-10-01 2024-10-03"),
                    ("to come", "2024-10-05 2024-10-31"),
                    ("another branch's", "2024-10-04 2024-10-04"),
                ] {
                    let b = if when == "another branch's" {
                        "other"
                    } else {
                        "rel"
                    };
                    let r = with(&format!("freeze {b} {days}"));
                    assert_eq!(r, absent, "{when}: main {main:?}, own {own:?}");
                }
                let mut on = with("freeze rel 2024-10-01 2024-10-31");
                if main == "branch rel" {
                    continue; // named twice is an error, and it guards anyway
                }
                let branch = with("branch rel");
                assert!(on.0.1, "main {main:?}, own {own:?}");
                on.0 = branch.0;
                assert_eq!(on, branch, "on: main {main:?}, own {own:?}");
            }
        }
    }

    #[test]
    fn parses_every_rule_and_names_bad_lines() {
        let k = crypto::Key::generate().unwrap();
        let pk = public_key_hex(&k).unwrap();
        let g = Governance::parse(&format!(
            "branch main release\nprotect build/\nowner src/net/** alice bob\napprover alice {pk}\napprovals 2\nagent-deny * .github/**\nfreeze main 2026-12-20 2027-01-05\nhold\n"
        ))
        .unwrap();
        assert!(g.is_protected_branch("release") && !g.is_protected_branch("dev"));
        assert!(g.protection("build/out.bin").is_some());
        assert!(
            g.protection("BUILD/out.bin").is_some(),
            "case must not dodge a rule"
        );
        assert!(g.protection(".sc-visibility").is_some());
        assert!(g.protection("src/main.rs").is_none());
        assert_eq!(g.owners_of("src/net/tcp.rs").unwrap().0, ["alice", "bob"]);
        assert_eq!(
            g.agent_denied("claude", ".github/workflows/ci.yml"),
            Some(6)
        );
        assert!(g.frozen("main", parse_day("2026-12-25").unwrap()).is_some());
        assert!(g.frozen("main", parse_day("2027-01-06").unwrap()).is_none());
        assert!(g.hold && g.min_approvals == 2);
        let e = Governance::parse("branch main\nprotec x\n").err().unwrap();
        assert_eq!(e.line, 2);
        assert!(Governance::parse("approver alice abcd").is_err());
        assert!(Governance::parse("freeze main 2027-01-05 2026-12-20").is_err());
    }

    #[test]
    fn days_match_the_calendar() {
        assert_eq!(parse_day("1970-01-01"), Some(0));
        assert_eq!(parse_day("2000-03-01"), Some(11_017));
        assert_eq!(parse_day("2026-12-11"), Some(20_798));
        assert!(parse_day("2026-13-01").is_none() && parse_day("26-1-1").is_none());
    }

    #[test]
    fn approvals_verify_only_for_the_listed_key_and_commit() {
        let k = crypto::Key::generate().unwrap();
        let other = crypto::Key::generate().unwrap();
        let g = Governance::parse(&format!("approver alice {}\n", public_key_hex(&k).unwrap()))
            .unwrap();
        let c = "a".repeat(64);
        let a = Approval::sign(&k, "r", &c, "main", "alice", 1, false, "").unwrap();
        assert!(a.verify(&g, "r", &c, "main").is_ok());
        assert!(a.verify(&g, "r", &"b".repeat(64), "main").is_err());
        let mut t = a.clone();
        t.override_freeze = true;
        assert!(
            t.verify(&g, "r", &c, "main").is_err(),
            "edited approval must fail"
        );
        let forged = Approval::sign(&other, "r", &c, "main", "alice", 1, false, "").unwrap();
        assert!(
            forged.verify(&g, "r", &c, "main").is_err(),
            "unlisted key must fail"
        );
        let mut renamed = a.clone();
        renamed.name = "bob".into();
        assert!(renamed.verify(&g, "r", &c, "main").is_err());
        assert!(
            a.verify(&g, "fork", &c, "main").is_err() && a.verify(&g, "r", &c, "release").is_err(),
            "replay in another repository must fail"
        );
    }
    /// The last `owner` line that matches decides, whatever is named before:
    /// `owner **` after another takes over what that one had.
    #[test]
    fn the_last_owner_line_decides() {
        let g = Governance::parse("owner src/net/** dana\nowner ** bob\n").unwrap();
        assert_eq!(g.owners_of("src/net/a.rs").unwrap().0, ["bob"]);
        let g = Governance::parse("owner ** bob\nowner src/net/** dana\n").unwrap();
        assert_eq!(g.owners_of("src/net/a.rs").unwrap().0, ["dana"]);
        assert_eq!(g.owners_of("a.rs").unwrap().0, ["bob"]);
    }

    /// A rule that names everything must cover everything: `protect **`
    /// matched no file at all, so a branch that said "all of it needs a
    /// person" let any agent merge anything.
    #[test]
    fn every_way_to_name_a_path_covers_it() {
        let all = ["main.txt", "a/b", "a/b/c.rs", ".hidden", "a/.x/y"];
        for (glob, yes, no) in [
            // Refused in a new file; these are for files that are there.
            ("./a", &["a", "a/b"][..], &["x/a", "x/a/b"][..]),
            ("./a/", &["a/b"], &["x/a/b", "ab"]),
            (".\\a\\b", &["a/b", "a/b/c.rs"], &["x/a/b", "a/c"]),
            ("a\\b", &["a/b", "a/b/c.rs"], &["x/a/b", "a/c"]),
            ("a//b", &["a/b"], &["x/a/b"]),
            ("a/./b", &["a/b"], &["x/a/b"]),
            ("a/.", &["a/b"], &["b"]),
            (
                "{./a,z//}/c.rs",
                &["a/c.rs", "z/c.rs"],
                &["c.rs", "x/a/c.rs"],
            ),
            ("{a/,b/}/c.rs", &["a/c.rs", "b/c.rs"], &["c.rs"]),
            (".", &all[..], &[]),
            ("./", &all[..], &[]),
            // The character itself, as Unix read it, or a folder.
            ("a\\[b]", &["a[b]", "a/b"], &["ab"]),
            ("a\\*", &["a*", "a/b"], &["ab"]),
            // Out of the repository: no file here.
            ("../a", &[], &["a", "x/a"]),
            ("a/../b", &[], &["b", "a/b"]),
            // `**` as one of the choices.
            ("{**/**,a}", &all[..], &[]),
            ("{/**,a}", &all[..], &[]),
            ("{a,**}/b", &["b", "a/b", "x/y/b"], &["ab"]),
            // Capitals in every alphabet, and letters written in two.
            (
                "\u{c9}t/",
                &["\u{e9}t/k", "\u{c9}T/k", "e\u{301}t/k"],
                &["et/k"],
            ),
            (
                "e\u{301}t/",
                &["\u{e9}t/k", "\u{c9}t/k", "E\u{301}t/k"],
                &["et/k"],
            ),
            ("**", &all[..], &[][..]),
            ("/**", &all[..], &[]),
            ("**/", &all[..], &[]),
            ("**/*", &all[..], &[]),
            ("**/**", &all[..], &[]),
            ("*", &all[..], &[]),
            ("/", &all[..], &[]),
            ("a/**", &["a/b", "A/b/c.rs"], &["main.txt", "x/a/b"]),
            ("a/", &["a/b", "x/a/b"], &["ab", "b/c"]),
            ("**/b", &["b", "a/b", "a/b/c.rs"], &["ab", "a/bc"]),
            ("a/**/c.rs", &["a/c.rs", "a/b/c.rs"], &["c.rs"]),
            ("{a,z}/**", &["a/b", "z/q"], &["main.txt"]),
            ("**/**x/y", &["a/bx/y", "x/y"], &["a/b"]),
            // From the root only, and one folder deep.
            ("/a", &["a", "a/b"], &["x/a", "x/a/b"]),
            ("/main.txt", &["main.txt"], &["a/main.txt"]),
            ("a/*.rs", &["a/c.rs"], &["a/b/c.rs", "c.rs"]),
            ("/*.txt", &["main.txt"], &["a/main.txt"]),
            // A comma belongs to the name.
            ("a,b.txt", &["a,b.txt", "x/a,b.txt"], &["a", "b.txt"]),
        ] {
            for rule in ["protect GLOB", "owner GLOB bob", "agent-deny * GLOB"] {
                let g = Governance::parse(&rule.replace("GLOB", glob)).unwrap();
                let hit = |p: &str| g.protection(p).is_some() || g.agent_denied("x", p).is_some();
                for p in yes {
                    assert!(hit(p), "`{rule}` with {glob} leaves out {p}");
                }
                for p in no {
                    assert!(!hit(p), "`{rule}` with {glob} takes in {p}");
                }
            }
            let g = Governance::parse(&format!("tests {glob}\nholdout {glob}")).unwrap();
            for p in yes {
                assert!(g.is_listed_test(p) && g.is_holdout(p), "{glob}: {p}");
            }
        }
    }

    /// By what the kernel and `env -S` make of the line, quotes and joined
    /// flags included.
    #[test]
    fn t130_a_first_line_names_python_however_it_is_written() {
        for (line, python) in [
            ("#!/usr/bin/python3 -E", true),
            ("#! /usr/bin/env python3.9\r", true),
            ("#!/usr/bin/env python3.13t", true),
            ("#!/usr/bin/env -Spython3 -E", true),
            ("#!/usr/bin/env -vSpython3 -E", true),
            ("#!/usr/bin/env -S/opt/x/python3 -E", true),
            ("#!/usr/bin/env --split-string=python3 -E", true),
            ("#!/usr/bin/env -S 'python3' -E", true),
            ("#!/usr/bin/env -S \"py\"thon3 -E", true),
            ("#!/usr/bin/env -S pyth\\on3", true),
            ("#!/usr/bin/env -S pyt\"h\\on\"3", true),
            ("#!/usr/bin/env -S -i\\_python3\\_-E", true),
            ("#!/usr/bin/env -S ${PY} -E", true),
            ("#!/usr/bin/env -S A=1 uv run --script", true),
            ("#!/usr/bin/env -Suv run --script", true),
            ("#!C:\\Python313\\python.exe", true),
            ("#!\"C:\\Program Files\\Python313\\python.exe\" -E", true),
            ("#!/bin/sh", false),
            ("#!/bin/bash -eu", false),
            ("#!/usr/bin/env -S bash -eu", false),
            ("#!/usr/bin/env node", false),
            ("#!/usr/bin/perl -w", false),
            ("# python3", false),
            ("", false),
        ] {
            let script = format!("{line}\necho python3\n");
            assert_eq!(first_line_is_python(script.as_bytes()), python, "{line}");
        }
    }

    /// No folder is passed over that can have a script in it.
    #[test]
    fn t130_only_folders_without_a_script_are_passed_over() {
        let below = |s: &str, dir| Governance::may_be_below(&[s.to_string()], dir);
        for (script, dir, there) in [
            ("tools/run.sh", "tools", true),
            ("tools/run.sh", "Tools", true),
            ("a/b/run.sh", "a", true),
            ("a/b/run.sh", "a/B", true),
            ("a/b/run.sh", "a/c", false),
            ("a/b/run.sh", "b", false),
            ("a/b/run.sh", "a/b/c", false),
            ("run.sh", "run.sh", false),
            ("tools/run.sh", "src", false),
            ("*/run.sh", "src/deep", true),
            ("a*/run.sh", "abc", true),
            ("a*/run.sh", "bc", false),
            // One folder, on Unix.
            ("a/b/run.sh", "a\\b", true),
            // One folder whose name leads out of it again, for this reader.
            ("run.sh", "a\\..", true),
        ] {
            assert_eq!(below(script, dir), there, "{script} in {dir}");
        }
    }
}
