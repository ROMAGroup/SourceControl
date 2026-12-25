//! The record: who did what on this host, when, and how it ended. It only
//! grows, each line holds the hash of the one before it, and the number and
//! hash of the last one are kept beside it.
//!
//! An act is written down before it begins and again when it ends, so a crash
//! half way leaves "started" without an end; the next start adds "cut off".
//! Lines are our own fixed words plus names: never a token, a file name or
//! anything a stranger typed.

use crate::clock::now_ms;
use crate::db::{Db, Tx, View};
use crate::error::DbError;
use rusqlite::Row;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, DbError>;

macro_rules! words {
    ($(#[$m:meta])* $name:ident { $($(#[$d:meta])* $v:ident = $s:literal,)* }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
        pub enum $name { $($(#[$d])* #[serde(rename = $s)] $v,)* }
        impl $name {
            /// Its stored word. Never changes, whatever the code calls it.
            pub fn word(self) -> &'static str {
                match self { $($name::$v => $s,)* }
            }
            /// The value stored as `s`.
            pub fn from_word(s: &str) -> Option<$name> {
                match s { $($s => Some($name::$v),)* _ => None }
            }
        }
        impl rusqlite::ToSql for $name {
            fn to_sql(&self, a: rusqlite::types::Assign) -> rusqlite::Result<()> {
                self.word().to_sql(a)
            }
        }
        impl rusqlite::types::FromSql for $name {
            fn column_result(v: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<$name> {
                $name::from_word(v.as_str()?).ok_or(rusqlite::types::FromSqlError::InvalidType)
            }
        }
    };
}
pub(crate) use words;

words! {
    /// How an act stands.
    Outcome {
        /// Written before it began.
        Started = "started",
        /// Done.
        Done = "done",
        /// Not allowed.
        Refused = "refused",
        /// Allowed, and it did not work.
        Failed = "failed",
        /// The host stopped while it ran; nobody knows how far it got.
        CutOff = "cut off",
    }
}

/// One line to write.
#[derive(Debug, Clone, Default)]
pub struct Line {
    /// Which act, as our own fixed text (`token.make`).
    pub what: &'static str,
    /// Whose name it goes under.
    pub who: String,
    /// The token used.
    pub token: Option<i64>,
    /// Which repository.
    pub repository: Option<String>,
    /// From where.
    pub address: Option<String>,
    /// More, in our own words.
    pub note: Option<String>,
}

/// One line as stored.
#[derive(Debug, Clone, Serialize)]
pub struct Stored {
    /// Its number, without gaps from 1.
    pub seq: i64,
    /// When, in ms since 1970.
    pub at: i64,
    /// Which act.
    pub what: String,
    /// By whom.
    pub who: String,
    /// The token used.
    pub token: Option<i64>,
    /// Which repository.
    pub repository: Option<String>,
    /// From where.
    pub address: Option<String>,
    /// How it stands.
    pub result: Outcome,
    /// The line it ends.
    pub ends: Option<i64>,
    /// How many times, for things that come in floods.
    pub times: i64,
    /// More.
    pub note: Option<String>,
    #[serde(skip)]
    prev: Vec<u8>,
    #[serde(skip)]
    hash: Vec<u8>,
}

const COLUMNS: &str =
    "seq, at, what, who, token, repository, address, result, ends, times, note, prev, hash";

fn stored(r: &Row<'_>) -> rusqlite::Result<Stored> {
    Ok(Stored {
        seq: r.get(0)?,
        at: r.get(1)?,
        what: r.get(2)?,
        who: r.get(3)?,
        token: r.get(4)?,
        repository: r.get(5)?,
        address: r.get(6)?,
        result: r.get(7)?,
        ends: r.get(8)?,
        times: r.get(9)?,
        note: r.get(10)?,
        prev: r.get(11)?,
        hash: r.get(12)?,
    })
}

impl Stored {
    /// The hash this line must have. Every field goes in with its length, so
    /// no text can pose as the start of the next field.
    fn right_hash(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("sc-host record line v1");
        let mut put = |v: Option<&[u8]>| match v {
            None => {
                h.update(&[0]);
            }
            Some(b) => {
                h.update(&[1]);
                h.update(&(b.len() as u64).to_le_bytes());
                h.update(b);
            }
        };
        put(Some(&self.prev));
        put(Some(&self.seq.to_le_bytes()));
        put(Some(&self.at.to_le_bytes()));
        put(Some(self.what.as_bytes()));
        put(Some(self.who.as_bytes()));
        put(self.token.map(i64::to_le_bytes).as_ref().map(|b| &b[..]));
        put(self.repository.as_deref().map(str::as_bytes));
        put(self.address.as_deref().map(str::as_bytes));
        put(Some(self.result.word().as_bytes()));
        put(self.ends.map(i64::to_le_bytes).as_ref().map(|b| &b[..]));
        put(Some(&self.times.to_le_bytes()));
        put(self.note.as_deref().map(str::as_bytes));
        *h.finalize().as_bytes()
    }
}

/// Adds a line within the write that does the act, so both or neither stay.
pub fn add(tx: &Tx<'_>, l: &Line, result: Outcome, ends: Option<i64>, times: i64) -> Result<i64> {
    let last = tx.one(
        "SELECT seq, hash FROM record ORDER BY seq DESC LIMIT 1",
        [],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
    )?;
    let (seq, prev) = last.map_or((1, vec![0; 32]), |(s, h)| (s + 1, h));
    let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
    let mut s = Stored {
        seq,
        at: now_ms(),
        what: l.what.to_string(),
        who: cut(&l.who, 200),
        token: l.token,
        repository: l.repository.as_deref().map(|r| cut(r, 64)),
        address: l.address.as_deref().map(|a| cut(a, 64)),
        result,
        ends,
        times: times.max(1),
        note: l.note.as_deref().map(|n| cut(n, 200)),
        prev,
        hash: Vec::new(),
    };
    s.hash = s.right_hash().to_vec();
    tx.run(
        &format!("INSERT INTO record ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"),
        rusqlite::params![
            s.seq, s.at, s.what, s.who, s.token, s.repository, s.address, s.result, s.ends,
            s.times, s.note, s.prev, s.hash
        ],
    )?;
    Ok(seq)
}

/// Ends the act that line `began` started.
pub fn end(tx: &Tx<'_>, began: i64, result: Outcome, note: Option<String>) -> Result<i64> {
    let l = begun(tx, began)?;
    add_as(tx, &l.what.clone(), &again(l, note), result, Some(began))
}

fn begun(tx: &Tx<'_>, seq: i64) -> Result<Stored> {
    tx.one(
        &format!("SELECT {COLUMNS} FROM record WHERE seq = ?1 AND result = 'started'"),
        [seq],
        stored,
    )?
    .ok_or(DbError::Crashed("ending an act that never began"))
}

/// The same act by the same token, with another note.
fn again(l: Stored, note: Option<String>) -> Line {
    Line {
        what: "",
        who: l.who,
        token: l.token,
        repository: l.repository,
        address: l.address,
        note,
    }
}

/// [`add`] with a name read back from the record itself.
fn add_as(tx: &Tx<'_>, what: &str, l: &Line, result: Outcome, ends: Option<i64>) -> Result<i64> {
    let Some(what) = ACTS.iter().find(|a| **a == what) else {
        return Err(DbError::Damaged("the record names an unknown act".into()));
    };
    add(tx, &Line { what, ..l.clone() }, result, ends, 1)
}

/// Every act there is a word for.
pub const ACTS: &[&str] = &[
    "account.add",
    "account.off",
    "account.on",
    "repository.add",
    "grant.set",
    "token.make",
    "token.revoke",
    "token.rotate",
    "database.restore",
    "sign-in",
    "request",
    "host.start",
    "host.stop",
    "push",
    "pull",
    "branch.remove",
    "branch.restore",
];

/// [`end`] for work that may be put back after it was given up: if the act
/// was ended before, this end gets a line of its own.
pub fn end_again(tx: &Tx<'_>, began: i64, result: Outcome, note: Option<String>) -> Result<i64> {
    if !ended(tx, began)? {
        return end(tx, began, result, note);
    }
    let l = begun(tx, began)?;
    add_as(tx, &l.what.clone(), &again(l, note), result, None)
}

fn ended(v: &View<'_>, began: i64) -> Result<bool> {
    let sql = "SELECT 1 FROM record WHERE ends = ?1";
    Ok(v.one(sql, [began], |_| Ok(()))?.is_some())
}

/// Ends every act a crash cut off, except those in `going`, which jobs in the
/// queue go on with. Only for the one host, before it takes work.
pub fn end_cut_off(tx: &Tx<'_>, going: &[i64]) -> Result<usize> {
    let mut open: Vec<i64> = tx.all(
        "SELECT seq FROM record AS s WHERE result = 'started'
         AND NOT EXISTS (SELECT 1 FROM record WHERE ends = s.seq) ORDER BY seq",
        [],
        |r| r.get(0),
    )?;
    open.retain(|seq| !going.contains(seq));
    for seq in &open {
        end(tx, *seq, Outcome::CutOff, None)?;
    }
    Ok(open.len())
}

/// The newest `n` lines, newest first.
pub fn latest(v: &View<'_>, n: u32) -> Result<Vec<Stored>> {
    v.all(
        &format!("SELECT {COLUMNS} FROM record ORDER BY seq DESC LIMIT ?1"),
        [n],
        stored,
    )
}

/// What a check of the whole record found.
#[derive(Debug, Clone, Serialize)]
pub struct Checked {
    /// How many lines are right, from the first on.
    pub lines: i64,
    /// Hash of the last right line: note it somewhere else and give it to a
    /// later check, which then also sees a record that was rewritten whole.
    pub tip: String,
    /// What is wrong, if anything.
    pub problem: Option<String>,
}

/// Checks at most `many` lines after `from`; `each` gets every right hash.
fn check_part(
    v: &View<'_>,
    from: &mut (i64, Vec<u8>),
    many: u32,
    each: Each<'_>,
) -> Result<Option<String>> {
    let lines = v.all(
        &format!("SELECT {COLUMNS} FROM record WHERE seq > ?1 ORDER BY seq LIMIT ?2"),
        (from.0, many),
        stored,
    )?;
    if lines.is_empty() {
        let last = v.one("SELECT seq, hash FROM record_tip", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
        let whole = last.unwrap_or((0, vec![0; 32])) == *from;
        return Ok((!whole).then(|| {
            format!(
                "lines after {} were cut off: the last one written is not in it",
                from.0
            )
        }));
    }
    for l in lines {
        if l.seq != from.0 + 1 {
            return Ok(Some(format!("line {} is missing", from.0 + 1)));
        }
        if l.prev != from.1 || l.hash != l.right_hash() {
            return Ok(Some(format!("line {} was changed", l.seq)));
        }
        each(&l.hash);
        *from = (l.seq, l.hash);
    }
    Ok(None)
}

/// Checks the whole record. With `tip` from an earlier check, that line must
/// still be in it.
pub fn check(db: &Db, tip: Option<&str>) -> Result<Checked> {
    // Small parts: a look has a time limit, a record has none.
    check_by(tip, |at, each| {
        db.read("check record", |v| check_part(v, at, 2000, each))
    })
}

/// [`check`] within one look, for a record that is not long.
pub fn check_in(v: &View<'_>, tip: Option<&str>) -> Result<Checked> {
    check_by(tip, |at, each| check_part(v, at, 2000, each))
}

type Each<'a> = &'a mut dyn FnMut(&[u8]);

fn check_by(
    tip: Option<&str>,
    mut part: impl FnMut(&mut (i64, Vec<u8>), Each<'_>) -> Result<Option<String>>,
) -> Result<Checked> {
    let mut at = (0i64, vec![0u8; 32]);
    let mut seen = tip.is_none();
    loop {
        let before = at.0;
        let problem = part(&mut at, &mut |h| {
            seen |= tip.is_some_and(|t| t.eq_ignore_ascii_case(&sc::crypto::hex(h)));
        })?;
        if problem.is_some() || at.0 == before {
            let gone =
                || "the line you noted is not in it: lines were cut off or all rewritten".into();
            return Ok(Checked {
                lines: at.0,
                tip: sc::crypto::hex(&at.1),
                problem: problem.or_else(|| (!seen).then(gone)),
            });
        }
    }
}

/// Turns a flood of the same thing (failed sign-ins from one place) into its
/// first line and then one line a minute that says how often.
#[derive(Default)]
pub struct Floods(Mutex<HashMap<Flood, (Instant, i64)>>);

/// What it is and where it comes from.
type Flood = (&'static str, String);

/// Kinds of flood followed at once; past that they share one line.
const FLOODS: usize = 1024;
const FLOOD_EVERY: Duration = Duration::from_secs(60);

impl Floods {
    /// Counts one. `Some(n)`: write a line now that stands for `n`.
    pub fn count(&self, what: &'static str, from: &str, now: Instant) -> Option<i64> {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut key = (what, from.to_string());
        if m.len() >= FLOODS && !m.contains_key(&key) {
            // Quiet ones with nothing left to say make room.
            m.retain(|_, (last, n)| *n > 0 || now.duration_since(*last) < FLOOD_EVERY);
            if m.len() >= FLOODS {
                key = (what, "many places".into());
            }
        }
        match m.get_mut(&key) {
            Some((last, n)) if now.duration_since(*last) < FLOOD_EVERY => {
                *n += 1;
                None
            }
            Some((last, n)) => {
                let all = *n + 1;
                (*last, *n) = (now, 0);
                Some(all)
            }
            None => {
                m.insert(key, (now, 0));
                Some(1)
            }
        }
    }

    /// What was counted and not yet written, for a last or regular look.
    pub fn rest(&self, now: Instant, all: bool) -> Vec<(&'static str, String, i64)> {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::new();
        m.retain(|(what, from), (last, n)| {
            let due = all || now.duration_since(*last) >= FLOOD_EVERY;
            if due && *n > 0 {
                out.push((*what, from.clone(), *n));
                (*last, *n) = (now, 0);
                return true;
            }
            !due
        });
        out
    }
}
