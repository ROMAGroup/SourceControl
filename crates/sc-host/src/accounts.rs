//! People, their agents, their tokens, and what each may do.
//!
//! A token is a random 256-bit value that is shown once. It decides the name
//! everything is recorded under: what a client says about itself counts for
//! nothing. [`allow`] is the one place that decides what a token may do, and
//! it asks the database each time, so a revoked token stops at once.

use crate::clock::now_ms;
use crate::db::{Tx, View};
use crate::error::DbError;
use crate::record::{self, Line, Outcome, words};
use rusqlite::{Connection, Row};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::Duration;

/// Every token starts with this, so scanners know one when they see it.
pub const TOKEN_PREFIX: &str = "sct_";
/// Longest life of a token.
pub const LONGEST: Duration = Duration::from_secs(366 * DAY);
/// Life of a person's token and of an agent's, if nothing is said.
pub const USUAL: (Duration, Duration) =
    (Duration::from_secs(90 * DAY), Duration::from_secs(7 * DAY));
const DAY: u64 = 24 * 3600;
/// Longest time an invite waits to be used.
pub const LONGEST_INVITE: Duration = Duration::from_secs(14 * DAY);
/// How long a renewed token goes on beside the new one.
const OVERLAP: Duration = Duration::from_secs(DAY);
/// Renewing goes on for this long, in ms. Then someone who runs the host must
/// say again that this computer is welcome: a token that was stolen and never
/// missed would otherwise work for ever.
const RENEWED_FOR: i64 = 366 * 24 * 3_600_000;
/// Sign-ins one account can have that still work: a renewed token and the one
/// before it are one.
const TOKENS_EACH: i64 = 50;
/// Lines that are over, in the list a person gets of theirs, and kept at most
/// for one account.
const ENDED_SHOWN: usize = 200;
/// How long one that is over is kept, in ms.
const ENDED_FOR: i64 = 30 * 24 * 3_600_000;
/// Room for that list, in bytes, so that it fits into one answer.
const LIST: usize = 900_000;
/// `last_used` is written at most this often, not at every request.
const LAST_USED_EVERY: i64 = 3_600_000;

words! {
    /// What an account may do with one repository. Each contains the ones
    /// before it. The words are this system's permission keys (About's
    /// org-model: `<area>.<action>`).
    #[derive(PartialOrd, Ord)]
    Permission {
        /// Clone and pull.
        Read = "repositories.read",
        /// Also push.
        Push = "repositories.push",
        /// Also its settings and numbers.
        Admin = "repositories.admin",
    }
}

words! {
    /// Who an account belongs to.
    Kind {
        /// A human.
        Person = "person",
        /// An AI agent, started by a person.
        Agent = "agent",
    }
}

/// Why something about an account was not done.
#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    /// Database trouble.
    #[error(transparent)]
    Db(#[from] DbError),
    /// No such thing here.
    #[error("there is no {0}")]
    Missing(String),
    /// The name is in use, also by one that differs only in case.
    #[error("{0} exists already (upper and lower case count as the same)")]
    Taken(String),
    /// Not a usable value.
    #[error("{0}")]
    Bad(String),
}

type Result<T> = std::result::Result<T, AccountError>;

/// A token's text. Printed only by the command that makes one.
pub struct Token(String);

impl Token {
    /// A new random one.
    pub fn random() -> std::result::Result<Token, DbError> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|_| std::io::Error::other("random failed"))?;
        Ok(Token(format!("{TOKEN_PREFIX}{}", sc::crypto::hex(&b))))
    }

    /// Reads one, exactly as it was given out.
    pub fn parse(s: &str) -> Option<Token> {
        let hex = s.strip_prefix(TOKEN_PREFIX)?;
        let lower = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        (hex.len() == 64 && hex.bytes().all(lower)).then(|| Token(s.to_string()))
    }

    /// The text itself.
    pub fn reveal(&self) -> &str {
        &self.0
    }

    /// What is stored. A plain hash is enough: there is nothing to guess in
    /// 256 random bits, and looking one up tells a stranger nothing about
    /// how close a guess was.
    pub(crate) fn hash(&self) -> [u8; 32] {
        blake3::derive_key("sc-host token v1", self.0.as_bytes())
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(hidden)")
    }
}

/// Who a good token belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Who {
    /// The token's number, for the record.
    pub token: i64,
    /// The account.
    pub account: i64,
    /// Person or agent.
    pub kind: Kind,
    /// The account's name.
    pub name: String,
    /// The person: the account itself, or who started the agent.
    pub person: i64,
    /// That person's name.
    pub person_name: String,
    /// An agent's model.
    pub model: Option<String>,
    /// May see the host's own numbers.
    pub host_admin: bool,
    #[serde(skip)]
    pub(crate) limited: bool,
    #[serde(skip)]
    pub(crate) last_used: Option<i64>,
    /// The token works until.
    #[serde(skip)]
    pub expires: i64,
    #[serde(skip)]
    pub(crate) life: i64,
    /// It is a runner's: good for taking runs, and nothing else.
    #[serde(skip)]
    pub runner: bool,
    /// The run whose pass this is. Everything above is then about who started
    /// it.
    #[serde(skip)]
    pub run: Option<RunOf>,
}

/// A run, as what it does is judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOf {
    /// Its number.
    pub id: i64,
    /// The one branch it can move.
    pub branch: String,
    /// Its repository.
    pub repository: i64,
}

/// What a connection signed in with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignedIn {
    /// The token of this number.
    Token(i64),
    /// The pass of this run ([`crate::runs`]).
    Run(i64),
}

impl From<i64> for SignedIn {
    fn from(token: i64) -> SignedIn {
        SignedIn::Token(token)
    }
}

impl Who {
    /// To ask about them again.
    pub fn signed_in(&self) -> SignedIn {
        match &self.run {
            Some(r) => SignedIn::Run(r.id),
            None => SignedIn::Token(self.token),
        }
    }

    /// The name for commits, locks and the journal.
    pub fn by(&self) -> sc::repo::By {
        let agent = self.kind == Kind::Agent;
        sc::repo::By {
            person: Some(self.person_name.clone()),
            agent: agent.then(|| self.name.clone()),
            model: self.model.clone(),
        }
    }

    /// A person with all they may do, not an agent or a limited token.
    pub fn for_themselves(&self) -> bool {
        self.kind == Kind::Person && self.whole()
    }

    /// With all that the account may do: the token was not limited, and no
    /// runner has it for a run.
    pub fn whole(&self) -> bool {
        !self.limited && self.run.is_none()
    }

    /// From when on [`renew`] replaces the token, if ever: in the last half
    /// of the time a sign-in of its line lasts.
    pub fn renews(&self) -> Option<i64> {
        self.for_themselves().then(|| self.expires - self.life / 2)
    }

    /// Whether [`used`] has something to write.
    pub fn due(&self) -> bool {
        self.last_used
            .is_none_or(|t| now_ms() - t >= LAST_USED_EVERY)
    }
}

const WHO: &str =
    "SELECT t.id, a.id, a.kind, a.name, p.id, p.name, a.model, a.host_admin, t.limited, t.last_used, t.expires, t.life,
            EXISTS (SELECT 1 FROM runners WHERE account = a.id)
     FROM tokens AS t JOIN accounts AS a ON a.id = t.account
     JOIN accounts AS p ON p.id = coalesce(a.person, a.id)
     WHERE t.revoked IS NULL AND t.expires > ?2 AND t.invite = 0 AND a.active = 1 AND p.active = 1";

fn who(r: &Row<'_>) -> rusqlite::Result<Who> {
    Ok(Who {
        token: r.get(0)?,
        account: r.get(1)?,
        kind: r.get(2)?,
        name: r.get(3)?,
        person: r.get(4)?,
        person_name: r.get(5)?,
        model: r.get(6)?,
        host_admin: r.get(7)?,
        limited: r.get(8)?,
        last_used: r.get(9)?,
        expires: r.get(10)?,
        life: r.get(11)?,
        runner: r.get(12)?,
        run: None,
    })
}

/// Who `token` belongs to, if it works now. `None` for every other reason,
/// so an answer never tells a stranger which it was.
pub fn sign_in(v: &View<'_>, token: &Token) -> std::result::Result<Option<Who>, DbError> {
    v.one(
        &format!("{WHO} AND t.hash = ?1"),
        (&token.hash()[..], now_ms()),
        who,
    )
}

/// Whose name what is asked goes under, if the token still works or the run
/// still may go on.
pub fn still(v: &View<'_>, s: impl Into<SignedIn>) -> std::result::Result<Option<Who>, DbError> {
    match s.into() {
        SignedIn::Token(t) => v.one(&format!("{WHO} AND t.id = ?1"), (t, now_ms()), who),
        SignedIn::Run(run) => crate::runs::works(v, run),
    }
}

/// What a request may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Go on, as this account, in this repository.
    Yes(Who, Place),
    /// The token no longer works.
    SignInAgain,
    /// The repository can be seen, and this is not allowed there.
    No(Who),
    /// There is none, or this account may not know that there is.
    Unknown(Who),
}

/// A repository, as the host holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// Its number: also its directory's name.
    pub id: i64,
    /// Its name.
    pub name: String,
}

/// What `w` may do by a row whose columns from the third on are the permission
/// of the account, of its person and of the token's limits.
fn least(r: &Row<'_>, w: &Who) -> rusqlite::Result<Option<Permission>> {
    let own: Option<Permission> = r.get(2)?;
    let persons: Option<Permission> = r.get(3)?;
    let limit: Option<Permission> = r.get(4)?;
    // `None` is less than any permission, so the least one counts.
    let may = own.min(persons);
    Ok(if w.limited { may.min(limit) } else { may })
}

/// The one place that decides whether the holder of token `token` may do
/// `need` in `repository`. An agent never gets more than the person it works
/// for, and a limited token never more than its limits.
pub fn allow(
    v: &View<'_>,
    signed_in: impl Into<SignedIn>,
    repository: &str,
    need: Permission,
) -> std::result::Result<Verdict, DbError> {
    let Some(w) = still(v, signed_in)? else {
        return Ok(Verdict::SignInAgain);
    };
    let found = v.one(
        "SELECT r.id, r.name,
                (SELECT permission FROM grants WHERE account = ?2 AND repository = r.id),
                (SELECT permission FROM grants WHERE account = ?3 AND repository = r.id),
                (SELECT permission FROM token_limits WHERE token = ?4 AND repository = r.id)
         FROM repositories AS r WHERE r.name = ?1",
        (repository, w.account, w.person, w.token),
        |r| {
            Ok((
                Place {
                    id: r.get(0)?,
                    name: r.get(1)?,
                },
                least(r, &w)?,
            ))
        },
    )?;
    // A run has its own repository, and never more than to push there.
    let found = match &w.run {
        Some(run) => found
            .filter(|(p, _)| p.id == run.repository)
            .map(|(p, may)| (p, may.min(Some(Permission::Push)))),
        None => found,
    };
    Ok(match found {
        Some((place, Some(may))) if may >= need => Verdict::Yes(w, place),
        Some((_, Some(_))) => Verdict::No(w),
        _ => Verdict::Unknown(w),
    })
}

/// The repositories the holder of `token` can see, and what they may do
/// there: [`allow`]'s answer for each ([`least`]), in one pass over what the
/// account was given.
pub fn visible(
    v: &View<'_>,
    signed_in: impl Into<SignedIn>,
) -> std::result::Result<Vec<(String, Permission)>, DbError> {
    let Some(w) = still(v, signed_in)? else {
        return Ok(Vec::new());
    };
    let all = v.all(
        "SELECT r.id, r.name, o.permission,
                (SELECT permission FROM grants WHERE account = ?2 AND repository = r.id),
                (SELECT permission FROM token_limits WHERE token = ?3 AND repository = r.id)
         FROM grants AS o JOIN repositories AS r ON r.id = o.repository
         WHERE o.account = ?1 ORDER BY r.name",
        (w.account, w.person, w.token),
        |r| Ok((r.get(1)?, least(r, &w)?)),
    )?;
    Ok(all.into_iter().filter_map(|(n, p)| Some((n, p?))).collect())
}

/// Those of `tokens`, each with its run, that do not work any more.
pub fn over(v: &View<'_>, tokens: &[SignedIn]) -> std::result::Result<Vec<SignedIn>, DbError> {
    let mut out = Vec::new();
    for t in tokens {
        if still(v, *t)?.is_none() {
            out.push(*t);
        }
    }
    Ok(out)
}

/// Notes that a token was used. Call it only when [`Who::due`]. The one it
/// renewed goes on for a day from its first use, not before: until then,
/// nobody may know the new one.
pub fn used(tx: &Tx<'_>, token: i64) -> std::result::Result<(), DbError> {
    let now = now_ms();
    tx.run(
        "UPDATE tokens SET last_used = ?2 WHERE id = ?1",
        (token, now),
    )?;
    tx.run(
        "UPDATE tokens SET expires = max(created + 1, min(expires, ?2))
         WHERE (id, line) = (SELECT after, line FROM tokens WHERE id = ?1)",
        (token, now + ms(OVERLAP)),
    )?;
    Ok(())
}

// ---- changes, each with its line in the record ----

/// The name the record gives to whoever can run commands on this machine.
pub const OPERATOR: &str = "(this machine)";

pub(crate) fn note(
    tx: &Tx<'_>,
    what: &'static str,
    repository: Option<&str>,
    more: String,
) -> Result<()> {
    let l = Line {
        what,
        who: OPERATOR.into(),
        repository: repository.map(str::to_string),
        note: Some(more),
        ..Line::default()
    };
    record::add(tx, &l, Outcome::Done, None, 1)?;
    Ok(())
}

/// A name that is safe in an address, a log and on a screen, and that no
/// other can be mistaken for.
fn check_name(what: &str, s: &str) -> Result<()> {
    if !sc::ring::is_name(s) {
        return Err(AccountError::Bad(format!(
            "the name of {what} is 1 to 64 letters, digits, `-`, `_` or `.`, and starts and ends with a letter or digit"
        )));
    }
    Ok(())
}

pub(crate) fn account_id(v: &View<'_>, name: &str) -> Result<(i64, Kind)> {
    v.one(
        "SELECT id, kind FROM accounts WHERE name = ?1",
        [name],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?
    .ok_or_else(|| AccountError::Missing(format!("account named {name}")))
}

pub(crate) fn repository_id(v: &View<'_>, name: &str) -> Result<i64> {
    v.one("SELECT id FROM repositories WHERE name = ?1", [name], |r| {
        r.get(0)
    })?
    .ok_or_else(|| AccountError::Missing(format!("repository named {name}")))
}

/// Adds a person (`agent_of` is `None`; the name is what the host calls them) or an
/// agent with the person who started it and its model.
pub fn add_account(
    tx: &Tx<'_>,
    name: &str,
    agent_of: Option<(&str, &str)>,
    host_admin: bool,
    max_bytes: u64,
) -> Result<i64> {
    check_name("an account", name)?;
    if tx
        .one("SELECT 1 FROM accounts WHERE name = ?1", [name], |_| Ok(()))?
        .is_some()
    {
        return Err(AccountError::Taken(name.into()));
    }
    let (kind, person, model) = match agent_of {
        None => (Kind::Person, None, None),
        Some((person, model)) => {
            let (id, kind) = account_id(tx, person)?;
            if kind != Kind::Person {
                return Err(AccountError::Bad(format!(
                    "{person} is an agent: name the person who started this one"
                )));
            }
            if host_admin {
                return Err(AccountError::Bad("an agent cannot be a host admin".into()));
            }
            check_name("a model", model)?;
            (Kind::Agent, Some(id), Some(model.to_string()))
        }
    };
    tx.run(
        "INSERT INTO accounts (kind, name, person, model, host_admin, max_bytes, created)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![kind, name, person, model, host_admin, max_bytes, now_ms()],
    )?;
    let id = tx.last_id();
    note(tx, "account.add", None, format!("{} {name}", kind.word()))?;
    Ok(id)
}

/// Switches an account off or on. Off stops all its tokens, and those of a
/// person's agents, at once.
pub fn set_active(tx: &Tx<'_>, name: &str, on: bool) -> Result<()> {
    let (id, _) = account_id(tx, name)?;
    tx.run("UPDATE accounts SET active = ?2 WHERE id = ?1", (id, on))?;
    note(
        tx,
        if on { "account.on" } else { "account.off" },
        None,
        name.into(),
    )
}

/// Adds a repository's row. Making its directory is the caller's.
pub fn add_repository(tx: &Tx<'_>, name: &str, max_bytes: u64) -> Result<i64> {
    check_name("a repository", name)?;
    if repository_id(tx, name).is_ok() {
        return Err(AccountError::Taken(name.into()));
    }
    tx.run(
        "INSERT INTO repositories (name, max_bytes, created) VALUES (?1, ?2, ?3)",
        (name, max_bytes, now_ms()),
    )?;
    let id = tx.last_id();
    note(tx, "repository.add", Some(name), "added".into())?;
    Ok(id)
}

/// Gives `account` a permission in `repository`, or takes it away (`None`).
pub fn set_grant(
    tx: &Tx<'_>,
    account: &str,
    repository: &str,
    p: Option<Permission>,
) -> Result<()> {
    let ((a, _), r) = (account_id(tx, account)?, repository_id(tx, repository)?);
    match p {
        Some(p) => tx.run(
            "INSERT INTO grants (account, repository, permission) VALUES (?1, ?2, ?3)
             ON CONFLICT (account, repository) DO UPDATE SET permission = excluded.permission",
            (a, r, p),
        )?,
        None => tx.run(
            "DELETE FROM grants WHERE account = ?1 AND repository = ?2",
            (a, r),
        )?,
    };
    let what = p.map_or("nothing", Permission::word);
    note(
        tx,
        "grant.set",
        Some(repository),
        format!("{account}: {what}"),
    )
}

/// Makes a token for `account` that works for `life`. With `only`, it can do
/// just that, whatever the account may do. Returns its number; the token is
/// the caller's to show, once.
pub fn make_token(
    tx: &Tx<'_>,
    token: &Token,
    account: &str,
    label: &str,
    life: Option<Duration>,
    only: &[(String, Permission)],
) -> Result<i64> {
    make(tx, token, account, label, life, only, false)
}

/// Makes a code that [`join`] exchanges for a token like the one
/// [`make_token`] would make, within `life`.
pub fn make_invite(
    tx: &Tx<'_>,
    code: &Token,
    account: &str,
    label: &str,
    life: Duration,
    only: &[(String, Permission)],
) -> Result<i64> {
    if life > LONGEST_INVITE {
        return Err(AccountError::Bad(
            "an invite waits for 14 days at most".into(),
        ));
    }
    make(tx, code, account, label, Some(life), only, true)
}

fn check_label(label: &str) -> Result<()> {
    if label.chars().count() > 64 || label.chars().any(char::is_control) {
        return Err(AccountError::Bad(
            "a label is one line of at most 64 characters".into(),
        ));
    }
    Ok(())
}

fn usual(kind: Kind) -> Duration {
    match kind {
        Kind::Person => USUAL.0,
        Kind::Agent => USUAL.1,
    }
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX / 2)
}

fn make(
    tx: &Tx<'_>,
    token: &Token,
    account: &str,
    label: &str,
    life: Option<Duration>,
    only: &[(String, Permission)],
    invite: bool,
) -> Result<i64> {
    let (a, kind) = account_id(tx, account)?;
    let life = life.unwrap_or(usual(kind));
    if life.is_zero() || life > LONGEST {
        return Err(AccountError::Bad("a token works for 1 to 366 days".into()));
    }
    check_label(label)?;
    let now = now_ms();
    let limits = only
        .iter()
        .map(|(r, p)| Ok((repository_id(tx, r)?, *p)))
        .collect::<Result<Vec<_>>>()?;
    let new = New {
        account: a,
        label,
        limited: !limits.is_empty(),
        now,
        expires: now + ms(life),
        origin: if invite {
            Origin::Invite
        } else {
            Origin::Hand(None)
        },
    };
    let id = insert_token(tx, token, &new)?;
    for (r, p) in limits {
        tx.run(
            "INSERT OR REPLACE INTO token_limits (token, repository, permission) VALUES (?1, ?2, ?3)",
            (id, r, p),
        )?;
    }
    let what = if invite { "token.invite" } else { "token.make" };
    note(tx, what, None, format!("token {id} for {account}"))?;
    Ok(id)
}

/// Where a token comes from. Each belongs to a line: it begins with an invite
/// or a token made by hand, and renewing puts the next one in. Ending any of
/// them ends the line, or whoever copied one would keep what they made of it.
enum Origin {
    /// An invite: a new line.
    Invite,
    /// Made by hand, perhaps in place of this token: a new line.
    Hand(Option<i64>),
    /// Out of the invite with this number.
    Joined(i64),
    /// In place of this token of the line, whose first was made at `born` and
    /// lasted for `life`.
    Renewed {
        of: i64,
        line: i64,
        born: i64,
        life: i64,
    },
}

struct New<'a> {
    account: i64,
    label: &'a str,
    limited: bool,
    now: i64,
    expires: i64,
    origin: Origin,
}

fn insert_token(tx: &Tx<'_>, token: &Token, n: &New<'_>) -> Result<i64> {
    let whole = n.expires - n.now;
    let (invite, after, line, born, life) = match n.origin {
        Origin::Invite => (true, None, 0, 0, 0),
        Origin::Hand(before) => (false, before, 0, 0, whole),
        Origin::Joined(invite) => (false, None, invite, 0, whole),
        Origin::Renewed {
            of,
            line,
            born,
            life,
        } => (false, Some(of), line, born, life),
    };
    let live = tx
        .one(
            "SELECT count(DISTINCT line) FROM tokens
             WHERE account = ?1 AND revoked IS NULL AND expires > ?2",
            (n.account, n.now),
            |r| r.get::<_, i64>(0),
        )?
        .unwrap_or(0);
    // One more of a line that has its place takes none.
    if line == 0 && live >= TOKENS_EACH {
        return Err(AccountError::Bad(format!(
            "this account has {live} working tokens: revoke some first"
        )));
    }
    tx.run(
        "INSERT INTO tokens (account, hash, label, limited, created, expires, invite, born, line, after, life)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        rusqlite::params![
            n.account,
            &token.hash()[..],
            n.label,
            n.limited,
            n.now,
            n.expires,
            invite,
            born,
            line,
            after,
            life
        ],
    )?;
    let id = tx.last_id();
    if line == 0 {
        tx.run("UPDATE tokens SET line = id WHERE id = ?1", [id])?;
    }
    tidy(tx, n.account)?;
    Ok(id)
}

/// Rows removed at once.
const TIDY: usize = 5000;

/// Removes what is over of `account`'s sign-ins and tells nobody anything any
/// more, so that it has a bounded number of rows whatever a client does.
///
/// - In a line that works stay its beginning, since an invite that is used
///   again gives the same answer, and each one that was used: whichever number
///   someone has at hand, it ends the line. One that nobody used goes.
/// - Of a line that is over stay the last one and the one used last, for the
///   list, for 30 days and as long as there are not 200 newer ones.
/// - Whatever says that a sign-in was replaced by hand stays while that one
///   works, or it could be renewed again.
///
/// Returns how many went.
pub fn tidy(tx: &Tx<'_>, account: i64) -> std::result::Result<usize, DbError> {
    struct One {
        id: i64,
        line: i64,
        works: bool,
        over: i64,
        used: Option<i64>,
        after: Option<i64>,
    }
    let now = now_ms();
    let all = tx.all(
        "SELECT id, line, revoked, expires, last_used, after FROM tokens WHERE account = ?1",
        [account],
        |r| {
            let (revoked, expires): (Option<i64>, i64) = (r.get(2)?, r.get(3)?);
            Ok(One {
                id: r.get(0)?,
                line: r.get(1)?,
                works: revoked.is_none() && expires > now,
                over: revoked.map_or(expires, |t| t.min(expires)),
                used: r.get(4)?,
                after: r.get(5)?,
            })
        },
    )?;
    let mut lines: HashMap<i64, Vec<&One>> = HashMap::new();
    for t in &all {
        lines.entry(t.line).or_default().push(t);
    }
    let works = |line: &i64| lines[line].iter().any(|t| t.works);
    let line_of: HashMap<i64, i64> = all.iter().map(|t| (t.id, t.line)).collect();
    // The two sides of a replacement by hand, while the replaced line works.
    let replaced: HashSet<i64> = all
        .iter()
        .filter_map(|t| Some((t, t.after?, line_of.get(&t.after?)?)))
        .filter(|(t, _, line)| t.line != **line && works(line))
        .flat_map(|(t, after, _)| [t.id, after])
        .collect();
    let mut stay = replaced;
    let mut over = Vec::new();
    for (line, its) in &lines {
        if works(line) {
            let needed = |t: &&&One| t.works || t.id == t.line || t.used.is_some();
            stay.extend(its.iter().filter(needed).map(|t| t.id));
        } else {
            over.push((its.iter().map(|t| t.over).max(), *line));
        }
    }
    over.sort_unstable_by(|a, b| b.cmp(a));
    let late = Some(now - ENDED_FOR);
    for (_, line) in over
        .iter()
        .take(ENDED_SHOWN)
        .filter(|(ended, _)| *ended > late)
    {
        let its = &lines[line];
        stay.extend(its.iter().map(|t| t.id).max());
        stay.extend(its.iter().max_by_key(|t| t.used).map(|t| t.id));
    }
    let go: Vec<i64> = all
        .iter()
        .map(|t| t.id)
        .filter(|id| !stay.contains(id))
        .take(TIDY)
        .collect();
    if go.is_empty() {
        return Ok(0);
    }
    let ids = serde_json::to_string(&go).map_err(|_| DbError::Crashed("tidying up"))?;
    let of = "IN (SELECT value FROM json_each(?1))";
    tx.run(
        &format!("UPDATE tokens SET revoked = expires WHERE revoked IS NULL AND id {of}"),
        [&ids],
    )?;
    tx.run(
        &format!("DELETE FROM token_limits WHERE token {of}"),
        [&ids],
    )?;
    tx.run(&format!("DELETE FROM tokens WHERE id {of}"), [&ids])
}

/// Accounts with a sign-in that is over, for [`tidy`] now and then: one that
/// nobody uses gets no new ones.
pub fn untidy(v: &View<'_>) -> std::result::Result<Vec<i64>, DbError> {
    v.all(
        "SELECT DISTINCT account FROM tokens WHERE min(coalesce(revoked, expires), expires) <= ?1",
        [now_ms()],
        |r| r.get(0),
    )
}

/// Ends the line of token `id`, of `person` and their agents if one is named.
/// Returns what still worked of it.
fn end_line(tx: &Tx<'_>, id: i64, person: Option<i64>) -> Result<Vec<i64>> {
    let of = "revoked IS NULL AND line = (SELECT line FROM tokens WHERE id = ?1)
         AND (?2 IS NULL OR account IN (SELECT id FROM accounts WHERE id = ?2 OR person = ?2))";
    let all = tx.all(
        &format!("SELECT id FROM tokens WHERE {of} ORDER BY id"),
        (id, person),
        |r| r.get(0),
    )?;
    tx.run(
        &format!("UPDATE tokens SET revoked = ?3 WHERE {of}"),
        (id, person, now_ms()),
    )?;
    if !all.is_empty() {
        crate::runs::cut(tx, id)?;
    }
    Ok(all)
}

fn numbers(ids: &[i64]) -> String {
    let all: Vec<String> = ids.iter().map(ToString::to_string).collect();
    format!("token {}", all.join(", "))
}

/// Ends a token for good, now, with all of its line: those it was renewed
/// from, those made of it, and the invite. Returns the numbers of those that
/// had not ended.
pub fn revoke(tx: &Tx<'_>, token: i64) -> Result<Vec<i64>> {
    let ended = end_line(tx, token, None)?;
    if ended.is_empty() {
        return Err(AccountError::Missing(format!("working token {token}")));
    }
    note(tx, "token.revoke", None, numbers(&ended))?;
    Ok(ended)
}

/// Replaces a working token by `new`, with the same account, label, limits
/// and length of life, which begins a line of its own. The old one goes on for
/// `overlap` at most, so that whatever uses it can be changed without a gap,
/// and so does whatever was renewed from it, by whomever.
pub fn rotate(tx: &Tx<'_>, old: i64, new: &Token, overlap: Duration) -> Result<i64> {
    let now = now_ms();
    let (account, label, limited, life) = tx
        .one(
            "SELECT account, label, limited, life FROM tokens
             WHERE id = ?1 AND revoked IS NULL AND expires > ?2 AND invite = 0",
            (old, now),
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )?
        .ok_or_else(|| AccountError::Missing(format!("working token {old}")))?;
    let made = New {
        account,
        label: &label,
        limited,
        now,
        expires: now + life,
        origin: Origin::Hand(Some(old)),
    };
    let id = insert_token(tx, new, &made)?;
    copy_limits(tx, old, id)?;
    tx.run(
        "UPDATE tokens SET expires = max(created + 1, min(expires, ?2))
         WHERE line = (SELECT line FROM tokens WHERE id = ?1)",
        (old, now.saturating_add(ms(overlap))),
    )?;
    note(tx, "token.rotate", None, format!("token {old} by {id}"))?;
    Ok(id)
}

fn copy_limits(tx: &Tx<'_>, from: i64, to: i64) -> Result<()> {
    tx.run(
        "INSERT INTO token_limits (token, repository, permission)
         SELECT ?2, repository, permission FROM token_limits WHERE token = ?1",
        (from, to),
    )?;
    Ok(())
}

fn noted(tx: &Tx<'_>, what: &'static str, who: &str, from: &str, more: String) -> Result<()> {
    let l = Line {
        what,
        who: who.into(),
        address: Some(from.into()),
        note: Some(more),
        ..Line::default()
    };
    record::add(tx, &l, Outcome::Done, None, 1)?;
    Ok(())
}

/// Exchanges the invite `code` for `new`, a token its holder chose, and ends
/// the invite. `None` if the code does not work, whatever the reason. The same
/// again, after an answer that got lost, gives the same answer.
pub fn join(
    tx: &Tx<'_>,
    code: &Token,
    new: &Token,
    label: Option<&str>,
    from: &str,
) -> Result<Option<Who>> {
    let now = now_ms();
    let found = tx.one(
        "SELECT t.id, t.account, a.kind, a.name, t.label, t.limited, t.revoked IS NOT NULL
         FROM tokens AS t JOIN accounts AS a ON a.id = t.account
         JOIN accounts AS p ON p.id = coalesce(a.person, a.id)
         WHERE t.hash = ?1 AND t.invite = 1 AND t.expires > ?2 AND a.active = 1 AND p.active = 1",
        (&code.hash()[..], now),
        |r| {
            let (id, account): (i64, i64) = (r.get(0)?, r.get(1)?);
            let (kind, name): (Kind, String) = (r.get(2)?, r.get(3)?);
            let (label, limited, used): (String, bool, bool) = (r.get(4)?, r.get(5)?, r.get(6)?);
            Ok((id, account, kind, name, label, limited, used))
        },
    )?;
    let Some((invite, account, kind, name, usual_label, limited, used)) = found else {
        return Ok(None);
    };
    if used {
        // By this very token, then: nobody else can know it.
        return in_line(tx, new, invite);
    }
    let label = label.unwrap_or(&usual_label);
    check_label(label)?;
    tx.run(
        "UPDATE tokens SET revoked = ?2 WHERE id = ?1",
        (invite, now),
    )?;
    let made = New {
        account,
        label,
        limited,
        now,
        expires: now + ms(usual(kind)),
        origin: Origin::Joined(invite),
    };
    let id = insert_token(tx, new, &made)?;
    copy_limits(tx, invite, id)?;
    noted(
        tx,
        "token.join",
        &name,
        from,
        format!("token {id} for invite {invite}"),
    )?;
    Ok(sign_in(tx, new)?)
}

/// Who `token` belongs to, if it works and is of the line `line`.
fn in_line(tx: &Tx<'_>, token: &Token, line: i64) -> Result<Option<Who>> {
    let Some(w) = sign_in(tx, token)? else {
        return Ok(None);
    };
    let its: Option<i64> = tx.one("SELECT line FROM tokens WHERE id = ?1", [w.token], |r| {
        r.get(0)
    })?;
    Ok((its == Some(line)).then_some(w))
}

/// Makes `new` in place of the token `w` signed in with, for a person only: an
/// agent's ends when it ends. It lasts as long as the first of its line did.
/// The old one goes on for a day after the new one was used; until then it may
/// ask again, for the same token or, if that one was lost, for another, which
/// then takes its place.
pub fn renew(tx: &Tx<'_>, w: &Who, new: &Token, from: &str) -> Result<Who> {
    let bad = |m: &str| Err(AccountError::Bad(m.into()));
    let now = now_ms();
    let Some(begins) = w.renews() else {
        return bad("an agent's token is not renewed: its person makes another");
    };
    let (label, limited, created, born, line, life) = tx
        .one(
            "SELECT label, limited, created, born, line, life FROM tokens WHERE id = ?1",
            [w.token],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, bool>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            },
        )?
        .ok_or_else(|| AccountError::Missing("such token".into()))?;
    if let Some(done) = in_line(tx, new, line)? {
        return Ok(done);
    }
    let known = "SELECT 1 FROM tokens WHERE hash = ?1";
    if tx.one(known, [&new.hash()[..]], |_| Ok(()))?.is_some() {
        return bad("this token was given out before: choose another");
    }
    let replaced = "SELECT 1 FROM tokens AS n JOIN tokens AS o ON o.id = n.after
         WHERE o.line = ?1 AND n.line <> ?1";
    if tx.one(replaced, [line], |_| Ok(()))?.is_some() {
        return bad("who runs the host has replaced this sign-in: ask them for the new one");
    }
    // Whose the later one is, only its owner knows. It stays; this one ends.
    let later = "SELECT 1 FROM tokens WHERE after = ?1 AND last_used IS NOT NULL";
    if tx.one(later, [w.token], |_| Ok(()))?.is_some() {
        return bad(
            "this sign-in was renewed already, and the new one is in use elsewhere. If that is not you, end it with `sc host revoke`; then ask for a new invite",
        );
    }
    if now < begins {
        return bad("a sign-in is renewed in the last half of its time, not before");
    }
    let born = if born == 0 { created } else { born };
    let expires = (now + life).min(born + RENEWED_FOR);
    if expires <= w.expires {
        return bad("this computer joined a year ago: ask for a new invite");
    }
    // Whoever asks for another one uses this one.
    used(tx, w.token)?;
    // What is left are one this renewed and nobody used, and one before it.
    // The first goes for good (`tidy`): the new one takes its place.
    tx.run(
        "UPDATE tokens SET revoked = ?3 WHERE line = ?1 AND id <> ?2 AND revoked IS NULL",
        (line, w.token, now),
    )?;
    let made = New {
        account: w.account,
        label: &label,
        limited,
        now,
        expires,
        origin: Origin::Renewed {
            of: w.token,
            line,
            born,
            life,
        },
    };
    let id = insert_token(tx, new, &made)?;
    noted(
        tx,
        "token.renew",
        &w.name,
        from,
        format!("token {} by {id}", w.token),
    )?;
    sign_in(tx, new)?.ok_or_else(|| AccountError::Missing("such token".into()))
}

/// The sign-ins of the person `w` and of their agents, for that person: one
/// for each line, those that work first and all of them, then those that
/// ended last. One pass over their rows.
pub fn own_tokens(v: &View<'_>, w: &Who) -> std::result::Result<Vec<sc::sync::TokenLine>, DbError> {
    let now = now_ms();
    let mut lines: HashMap<i64, (bool, sc::sync::TokenLine)> = HashMap::new();
    let mut this = None;
    v.all(
        "SELECT t.id, a.name, t.label, t.expires, t.revoked, t.invite, t.last_used, t.line
         FROM accounts AS a JOIN tokens AS t ON t.account = a.id
         WHERE a.id = ?1 OR a.person = ?1",
        [w.person],
        |r| {
            let (id, expires, line): (i64, i64, i64) = (r.get(0)?, r.get(3)?, r.get(7)?);
            let last_used: Option<i64> = r.get(6)?;
            if id == w.token {
                this = Some(line);
            }
            let revoked = r.get::<_, Option<i64>>(4)?.is_some();
            let works = !revoked && expires > now;
            // The newest one that works stands for its line, or the newest.
            let had = lines.get(&line);
            let used = had.and_then(|(_, t)| t.last_used).max(last_used);
            if let Some((better, t)) = had
                && (*better, t.id) > (works, id)
            {
                if let Some((_, t)) = lines.get_mut(&line) {
                    t.last_used = used;
                }
                return Ok(());
            }
            let state = match (revoked, r.get::<_, bool>(5)?) {
                (true, true) => "used",
                (true, false) => "revoked",
                _ if !works => "expired",
                (false, true) => "invite",
                (false, false) => "works",
            };
            let t = sc::sync::TokenLine {
                id,
                account: r.get(1)?,
                label: r.get(2)?,
                state: state.into(),
                expires,
                last_used: used,
                this: false,
            };
            lines.insert(line, (works, t));
            Ok(())
        },
    )?;
    if let Some((_, t)) = this.and_then(|l| lines.get_mut(&l)) {
        t.this = true;
    }
    let mut all: Vec<_> = lines.into_values().collect();
    all.sort_unstable_by_key(|(works, t)| std::cmp::Reverse((*works, t.id)));
    let (mut ended, mut room) = (0, LIST);
    let fits = |t: &sc::sync::TokenLine| {
        ended += usize::from(!matches!(&*t.state, "works" | "invite"));
        // A quote or backslash takes two bytes, the rest of a line under 200.
        let size = 200 + 2 * (t.account.len() + t.label.len());
        let ok = ended <= ENDED_SHOWN && size <= room;
        room = room.saturating_sub(size);
        ok
    };
    let all = all.into_iter().map(|(_, t)| t);
    Ok(all.take_while(fits).collect())
}

/// Ends token `id`, with all of its line, at the wish of the person `w` it
/// belongs to, or whose agent it belongs to. Whoever stole a token could end
/// the others with it; that is worth less than being able to end a stolen one
/// from anywhere.
pub fn revoke_own(tx: &Tx<'_>, w: &Who, id: i64, from: &str) -> Result<()> {
    let ended = end_line(tx, id, Some(w.person))?;
    if ended.is_empty() {
        return Err(AccountError::Missing(format!(
            "working token {id} of yours"
        )));
    }
    noted(tx, "token.revoke", &w.name, from, numbers(&ended))
}

/// Takes from `new`, a database just restored, every right that `now`, the
/// one it replaces, no longer gives: a restore must not bring back a revoked
/// token or a person who left. Without `now` nobody can tell what was taken
/// back since, so every token ends, every account is off and no permission is
/// left, unless `keep_all`. Returns how many tokens still work.
pub(crate) fn carry_over(
    new: &Connection,
    now: Option<&std::path::Path>,
    keep_all: bool,
) -> std::result::Result<u64, DbError> {
    // A row missing in `now` counts as taken back.
    if let Some(p) = now {
        new.execute("ATTACH DATABASE ?1 AS was", [p.to_string_lossy()])?;
        new.execute_batch(
            "BEGIN IMMEDIATE;
             UPDATE main.tokens SET expires = min(main.tokens.expires, o.expires)
                 FROM was.tokens AS o WHERE o.hash = main.tokens.hash;
             UPDATE main.tokens SET revoked = coalesce(
                 (SELECT o.revoked FROM was.tokens AS o WHERE o.hash = main.tokens.hash), created)
             WHERE revoked IS NULL AND NOT EXISTS
                 (SELECT 1 FROM was.tokens AS o WHERE o.hash = main.tokens.hash AND o.revoked IS NULL);
             UPDATE main.accounts SET active = 0 WHERE NOT EXISTS
                 (SELECT 1 FROM was.accounts AS o WHERE o.id = main.accounts.id AND o.name = main.accounts.name AND o.active = 1);
             UPDATE main.accounts SET host_admin = 0 WHERE NOT EXISTS
                 (SELECT 1 FROM was.accounts AS o WHERE o.id = main.accounts.id AND o.host_admin = 1);
             DELETE FROM main.grants WHERE NOT EXISTS
                 (SELECT 1 FROM was.grants AS o WHERE o.account = main.grants.account
                  AND o.repository = main.grants.repository AND o.permission = main.grants.permission);
             COMMIT;",
        )?;
        // One that was not used since an update does not have this table: then
        // nobody might start any.
        new.execute_batch(match new.table_exists(Some("was"), "run_starters")? {
            true => {
                "DELETE FROM main.run_starters WHERE NOT EXISTS
                 (SELECT 1 FROM was.run_starters AS o WHERE o.account = main.run_starters.account
                  AND o.repository = main.run_starters.repository AND o.most >= main.run_starters.most)"
            }
            false => "DELETE FROM run_starters",
        })?;
        new.execute_batch("DETACH DATABASE was")?;
    } else if !keep_all {
        new.execute(
            "UPDATE tokens SET revoked = ?1 WHERE revoked IS NULL",
            [now_ms()],
        )?;
        new.execute_batch(
            "UPDATE accounts SET active = 0; DELETE FROM grants; DELETE FROM run_starters;",
        )?;
    }
    // Their runners may have gone on, or are long done.
    new.execute(
        "UPDATE runs SET over = ?1, wish = NULL, why = 'the host was restored from a backup', pass = NULL WHERE over IS NULL",
        [now_ms()],
    )?;
    Ok(new.query_row(
        "SELECT count(*) FROM tokens WHERE revoked IS NULL AND expires > ?1",
        [now_ms()],
        |r| r.get(0),
    )?)
}

// ---- lists ----

/// A token without its secret.
#[derive(Debug, Clone, Serialize)]
pub struct TokenInfo {
    /// Its number.
    pub id: i64,
    /// Whose.
    pub account: String,
    /// What it is for.
    pub label: String,
    /// Made, in ms since 1970.
    pub created: i64,
    /// Works until.
    pub expires: i64,
    /// Ended by hand.
    pub revoked: Option<i64>,
    /// Last used, to within an hour.
    pub last_used: Option<i64>,
    /// Only good for [`join`].
    pub invite: bool,
    /// The number of the first of its line: ending one ends all with the same.
    pub line: i64,
}

/// Every token: first those that work, then the others, each newest first.
pub fn tokens(v: &View<'_>) -> std::result::Result<Vec<TokenInfo>, DbError> {
    v.all(
        "SELECT t.id, a.name, t.label, t.created, t.expires, t.revoked, t.last_used, t.invite, t.line
         FROM tokens AS t JOIN accounts AS a ON a.id = t.account
         ORDER BY t.revoked IS NULL AND t.expires > ?1 DESC, t.id DESC LIMIT 10000",
        [now_ms()],
        |r| {
            Ok(TokenInfo {
                id: r.get(0)?,
                account: r.get(1)?,
                label: r.get(2)?,
                created: r.get(3)?,
                expires: r.get(4)?,
                revoked: r.get(5)?,
                last_used: r.get(6)?,
                invite: r.get(7)?,
                line: r.get(8)?,
            })
        },
    )
}
