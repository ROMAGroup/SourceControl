//! Agent runs that people start from another computer (docs/runs.md, T460 on).
//!
//! The host starts no program for one, ever: it holds every sign-in and the
//! key of its certificate authority. A runner does, another program with an
//! account that can do nothing else. Here is who may start a run, what its
//! pass is good for ([`works`]), when it ends, and the messages
//! between the harness and the runner, which are kept in memory alone.

use crate::accounts::{
    self, AccountError, Kind, Permission, RunOf, Token, Who, account_id, note, repository_id,
};
use crate::clock::now_ms;
use crate::db::{Db, Tx, View};
use crate::error::DbError;
use crate::places;
use crate::record::{self, Line, Outcome};
use crate::server::{Bye, Conn, Host};
use crate::transfer::Trouble;
use rusqlite::Row;
use sc::packet::Kind as Packet;
use sc::repo::RepoError;
use sc::sync::{
    Ask, Fault, FaultKind, NOTED, RunEnd, RunGone, RunIs, RunNext, RunNotes, RunOrder, RunOrders,
    RunSaid, RunWish, SAID,
};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};
use tokio::sync::watch;

type Result<T> = std::result::Result<T, AccountError>;

/// Runs of the whole host that wait for a runner, and that a runner has.
const WAITING: i64 = 20;
const RUNNING: i64 = 32;
/// Longest a run lasts, whatever its runner allows, in minutes.
const LONGEST: u32 = 24 * 60;
/// How long a run lasts if nobody says.
const USUAL: u32 = 240;
/// A task may be as long as this, in bytes.
const TASK: usize = 64 << 10;
/// What a runner says of a run may be as long as this.
const WORDS: usize = 64 << 10;
/// A runner asks again within [`Waits::answer`]. One that did not for so long
/// is gone, and another start of it takes its place.
const ALONE: Duration = Duration::from_secs(40);

/// How long the transcript of a run that is over is kept, and of how many of
/// each account's runs: as many as [`list`] shows.
const NOTES_FOR: Duration = Duration::from_secs(30 * 24 * 3600);
const NOTES_OF: i64 = 50;
/// And one of a run has so many pieces, one for each time that a tool was used.
/// Its runner sends all of it anew in a few when there is no room.
const PIECES: i64 = 5000;

/// After which time without a word something is given up.
#[derive(Debug, Clone)]
pub struct Waits {
    /// A question that has no answer yet is answered with that: no connection
    /// is silent for longer.
    pub answer: Duration,
    /// Nobody took the run.
    pub untaken: Duration,
    /// The runner said nothing.
    pub runner: Duration,
    /// The harness said nothing.
    pub harness: Duration,
    /// It was told to end.
    pub ending: Duration,
}

impl Default for Waits {
    fn default() -> Waits {
        Waits {
            answer: Duration::from_secs(20),
            untaken: Duration::from_secs(3600),
            runner: Duration::from_secs(120),
            harness: Duration::from_secs(30 * 60),
            ending: Duration::from_secs(600),
        }
    }
}

// ---- who may ----

/// Adds a runner: an account that can take runs and do nothing else. With
/// `only`, runs of these repositories alone.
pub fn add_runner(tx: &Tx<'_>, name: &str, only: &[String]) -> Result<i64> {
    let id = accounts::add_account(tx, name, None, false, 0)?;
    tx.run("INSERT INTO runners (account) VALUES (?1)", [id])?;
    for r in only {
        tx.run(
            "INSERT OR IGNORE INTO runner_places (account, repository) VALUES (?1, ?2)",
            (id, repository_id(tx, r)?),
        )?;
    }
    let more = match only {
        [] => String::new(),
        all => format!(", only {}", all.join(", ")),
    };
    note(tx, "runner.add", None, format!("{name}{more}"))?;
    Ok(id)
}

/// That the runner `?1` works for the repository of `r` in `runs`.
const ITS_PLACE: &str = "
    (NOT EXISTS (SELECT 1 FROM runner_places WHERE account = ?1)
     OR EXISTS (SELECT 1 FROM runner_places AS o WHERE o.account = ?1 AND o.repository = r.repository))";

fn is_runner(v: &View<'_>, account: i64) -> std::result::Result<bool, DbError> {
    let found = v.one(
        "SELECT 1 FROM runners WHERE account = ?1",
        [account],
        |_| Ok(()),
    )?;
    Ok(found.is_some())
}

/// Lets `name` start runs in `repository`, `most` at once; 0 takes it away.
pub fn set_starter(tx: &Tx<'_>, name: &str, repository: &str, most: u32) -> Result<()> {
    let ((a, _), r) = (account_id(tx, name)?, repository_id(tx, repository)?);
    if is_runner(tx, a)? {
        let why = format!("{name} is a runner: it takes runs and starts none");
        return Err(AccountError::Bad(why));
    }
    if most > 100 {
        return Err(AccountError::Bad("100 runs at once at most".into()));
    }
    match most {
        0 => tx.run(
            "DELETE FROM run_starters WHERE account = ?1 AND repository = ?2",
            (a, r),
        )?,
        n => tx.run(
            "INSERT INTO run_starters (account, repository, most) VALUES (?1, ?2, ?3)
             ON CONFLICT (account, repository) DO UPDATE SET most = excluded.most",
            (a, r, n),
        )?,
    };
    note(
        tx,
        "runs.allow",
        Some(repository),
        format!("{name}: {most}"),
    )
}

/// Nobody may start runs any more, and those that go on end now.
pub fn off(tx: &Tx<'_>) -> Result<()> {
    tx.run("DELETE FROM run_starters", ())?;
    note(tx, "runs.off", None, "nobody may start runs".into())
}

/// What must hold for a run to go on, of `r` in `runs`: that the person could
/// start and push it now, and that nobody ended the sign-in it was started
/// with, or its runner's or the runner. (One that only ran out, or was
/// renewed, does no harm.)
const GOES_ON: &str = "
    r.cut IS NULL
    AND (r.runner IS NULL OR EXISTS (SELECT 1 FROM accounts WHERE id = r.runner AND active = 1))
    AND EXISTS (SELECT 1 FROM accounts AS a JOIN accounts AS p ON p.id = coalesce(a.person, a.id)
            JOIN grants AS g ON g.account = a.id AND g.repository = r.repository
            JOIN grants AS q ON q.account = p.id AND q.repository = r.repository
            JOIN run_starters AS s ON s.account = a.id AND s.repository = r.repository
            WHERE a.id = r.account AND a.active = 1 AND p.active = 1
              AND g.permission <> 'repositories.read' AND q.permission <> 'repositories.read')";

/// The sign-in that token `id` is of was ended by somebody: so are the runs
/// that were started with it, or taken with it.
pub(crate) fn cut(tx: &Tx<'_>, id: i64) -> std::result::Result<(), DbError> {
    tx.run(
        "UPDATE runs SET cut = ?2 WHERE over IS NULL AND cut IS NULL
         AND (SELECT line FROM tokens WHERE id = ?1) IN (line, runner_line)",
        (id, now_ms()),
    )?;
    Ok(())
}

const WORKS: &str =
    "SELECT a.id, p.id, p.name, r.agent, r.model, r.branch, r.repository, r.token, r.until, r.id
     FROM runs AS r JOIN accounts AS a ON a.id = r.account
     JOIN accounts AS p ON p.id = coalesce(a.person, a.id)
     WHERE r.over IS NULL AND r.pass IS NOT NULL";

fn worker(r: &Row<'_>) -> rusqlite::Result<Who> {
    Ok(Who {
        account: r.get(0)?,
        // Whoever started it: what a run does, an agent did.
        kind: Kind::Agent,
        person: r.get(1)?,
        person_name: r.get(2)?,
        name: r.get(3)?,
        model: r.get(4)?,
        token: r.get(7)?,
        host_admin: false,
        limited: false,
        // Nothing of the token is changed by what its run does.
        last_used: Some(now_ms()),
        expires: r.get(8)?,
        life: 0,
        runner: false,
        run: Some(RunOf {
            id: r.get(9)?,
            branch: r.get(5)?,
            repository: r.get(6)?,
        }),
    })
}

/// Whom `run` works for, with what its pass is good for: `None` unless a
/// runner has it and it goes on.
pub(crate) fn works(v: &View<'_>, run: i64) -> std::result::Result<Option<Who>, DbError> {
    v.one(
        &format!("{WORKS} AND r.id = ?1 AND {GOES_ON}"),
        [run],
        worker,
    )
}

/// The same for whoever says `pass`.
pub(crate) fn by_pass(v: &View<'_>, pass: &Token) -> std::result::Result<Option<Who>, DbError> {
    let sql = format!("{WORKS} AND r.pass = ?1 AND {GOES_ON}");
    v.one(&sql, [&pass.hash()[..]], worker)
}

/// Moves the branch of `run` with `f`, while nobody can take away the right to
/// it: that needs the database's one writer, and this has it meanwhile. False:
/// the run may not go on, and nothing was moved.
pub(crate) fn while_it_may(
    db: &Db,
    run: i64,
    f: &mut dyn FnMut(),
) -> std::result::Result<bool, DbError> {
    let (say, may) = mpsc::sync_channel(1);
    let (moved, done) = mpsc::sync_channel::<()>(1);
    std::thread::scope(|s| {
        let write = s.spawn(move || {
            db.write("move a run's branch", Duration::from_secs(20), move |tx| {
                let goes_on = works(tx, run)?.is_some();
                let _ = say.send(goes_on);
                if goes_on {
                    // One file is written meanwhile. A disk that takes longer
                    // must not keep everybody else waiting.
                    let _ = done.recv_timeout(Duration::from_secs(5));
                }
                Ok::<_, DbError>(())
            })
        });
        let goes_on = may.recv();
        if goes_on == Ok(true) {
            f();
        }
        drop(moved);
        let wrote = write
            .join()
            .unwrap_or(Err(DbError::Crashed("moving a branch")));
        match goes_on {
            Ok(goes_on) => Ok(goes_on),
            // It never had its turn.
            Err(_) => wrote.and(Err(DbError::Crashed("moving a branch"))),
        }
    })
}

// ---- one run ----

/// Whether `w` may see and speak to the runs of the account it started them
/// with: the person who is signed in as such, for all of theirs, or the agent
/// that started it.
fn whose(w: &Who) -> (i64, i64) {
    match w.for_themselves() {
        true => (w.person, w.person),
        false => (w.account, -1),
    }
}

const IS: &str = "SELECT r.id, p.name, r.branch, r.asked, r.until, r.facts, r.why, r.end,
        r.over IS NOT NULL, r.closing IS NOT NULL, r.taken IS NOT NULL,
        (SELECT name FROM accounts WHERE id = r.runner), r.wish, r.more
     FROM runs AS r JOIN repositories AS p ON p.id = r.repository
     JOIN accounts AS a ON a.id = r.account";

fn is(r: &Row<'_>) -> rusqlite::Result<RunIs> {
    let facts: Option<String> = r.get(5)?;
    let wish: Option<String> = r.get(12)?;
    let wish = wish.and_then(|w| serde_json::from_str::<RunWish>(&w).ok());
    let state = match (r.get(8)?, r.get(9)?, r.get(10)?, facts.is_some()) {
        (true, ..) => "over",
        (_, true, ..) => "ending",
        (_, _, false, _) => "waiting",
        (.., false) => "starting",
        _ => "working",
    };
    let (end, more): (Option<String>, Option<String>) = (r.get(7)?, r.get(13)?);
    Ok(RunIs {
        run: r.get(0)?,
        repository: r.get(1)?,
        branch: r.get(2)?,
        state: state.into(),
        runner: r.get(11)?,
        asked: r.get(3)?,
        until: r.get(4)?,
        confined: wish.as_ref().is_some_and(|w| w.confined),
        web: wish.as_ref().and_then(|w| w.web.clone()),
        github: wish.and_then(|w| w.github),
        facts,
        more: more
            .and_then(|m| serde_json::from_str(&m).ok())
            .unwrap_or_default(),
        said: None,
        why: r.get(6)?,
        end: end.and_then(|e| serde_json::from_str(&e).ok()),
    })
}

/// Whether `w` may read the repository `r` is of, now: also what was done
/// there earlier is theirs to see only as long as that.
fn may_see(v: &View<'_>, w: &Who, r: &RunIs) -> std::result::Result<bool, DbError> {
    let said = accounts::allow(v, w.signed_in(), &r.repository, Permission::Read)?;
    Ok(matches!(said, accounts::Verdict::Yes(..)))
}

/// Run `id`, if it is one of `w`'s and they may see it.
pub fn look(v: &View<'_>, w: &Who, id: i64) -> std::result::Result<Option<RunIs>, DbError> {
    let (own, person) = whose(w);
    let found = v.one(
        &format!("{IS} WHERE r.id = ?1 AND (r.account = ?2 OR a.person = ?3)"),
        (id, own, person),
        is,
    )?;
    Ok(match found {
        Some(r) if may_see(v, w, &r)? => Some(r),
        _ => None,
    })
}

/// The newest runs of `w`.
pub fn list(v: &View<'_>, w: &Who) -> std::result::Result<Vec<RunIs>, DbError> {
    let (own, person) = whose(w);
    let found = v.all(
        &format!("{IS} WHERE r.account = ?1 OR a.person = ?2 ORDER BY r.id DESC LIMIT 50"),
        (own, person),
        is,
    )?;
    let mut all = Vec::new();
    for mut r in found {
        if may_see(v, w, &r)? {
            r.facts = None;
            all.push(r);
        }
    }
    Ok(all)
}

/// Every run that is not over, for whoever runs the host: whose, and how it is.
pub fn open(v: &View<'_>) -> std::result::Result<Vec<(String, RunIs)>, DbError> {
    v.all(
        "SELECT r.id, p.name, r.branch, r.asked, r.until, r.facts, r.why, r.end,
                0, r.closing IS NOT NULL, r.taken IS NOT NULL,
                (SELECT name FROM accounts WHERE id = r.runner), r.wish, r.more, a.name
         FROM runs AS r JOIN repositories AS p ON p.id = r.repository
         JOIN accounts AS a ON a.id = r.account WHERE r.over IS NULL ORDER BY r.id",
        (),
        |r| Ok((r.get(14)?, is(r)?)),
    )
}

fn line(what: &'static str, who: String, w: Option<&Who>, repository: &str, more: String) -> Line {
    Line {
        what,
        who,
        token: w.map(|w| w.token),
        repository: Some(repository.into()),
        note: Some(more),
        ..Line::default()
    }
}

/// What is asked for, if it can be. An agent's commits go under the name it
/// signed in with.
fn check(w: &Who, mut wish: RunWish) -> Result<RunWish> {
    if w.kind == Kind::Agent {
        (wish.agent, wish.model) = (w.name.clone(), w.model.clone());
    }
    let bad = |why: &str| Err(AccountError::Bad(why.into()));
    if wish.task.trim().is_empty() || wish.task.len() > TASK {
        return bad("say what the agent should do, in 64 KB at most");
    }
    if sc::agent::remote(&wish.agent).is_err() || !sc::ring::is_name(&wish.agent) {
        return bad("an agent's name is small letters, digits and -, 40 at most");
    }
    if wish.model.as_ref().is_some_and(|m| !sc::ring::is_name(m)) {
        return bad("that is no name of a model");
    }
    if wish.hosts.len() > 100 {
        return bad("100 hosts at most");
    }
    Ok(wish)
}

/// Starts a run for `w`, who may push there: a line for a runner to take.
/// `origin`: the branch it starts from.
fn start(
    tx: &Tx<'_>,
    w: &Who,
    place: &accounts::Place,
    attempt: &str,
    wish: &RunWish,
    origin: &str,
    from: &str,
) -> Result<i64> {
    if !(1..=64).contains(&attempt.len()) {
        return Err(AccountError::Bad(
            "an attempt's name has 64 letters at most".into(),
        ));
    }
    if let Some(id) = tx.one(
        "SELECT id FROM runs WHERE account = ?1 AND attempt = ?2",
        (w.account, attempt),
        |r| r.get(0),
    )? {
        return Ok(id);
    }
    let no = |why: String| Err(AccountError::Bad(why));
    let most: Option<i64> = tx.one(
        "SELECT most FROM run_starters WHERE account = ?1 AND repository = ?2",
        (w.account, place.id),
        |r| r.get(0),
    )?;
    // Also for a token that was limited on purpose.
    let Some(most) = most.filter(|_| w.whole()) else {
        return no(format!(
            "you may not start runs in {}: whoever runs the host allows it, on its machine, with `sc-host runs allow {} {}`",
            place.name, w.name, place.name
        ));
    };
    let count =
        |sql: &str, id: i64| -> Result<i64> { Ok(tx.one(sql, [id], |r| r.get(0))?.unwrap_or(0)) };
    let own = count(
        "SELECT count(*) FROM runs WHERE over IS NULL AND account = ?1",
        w.account,
    )?;
    if own >= most {
        return no(format!(
            "you have {own} runs already, and may have {most} at once"
        ));
    }
    let waiting = count(
        "SELECT count(*) FROM runs WHERE over IS NULL AND taken IS NULL AND id > ?1",
        0,
    )?;
    if waiting >= WAITING {
        return no(format!(
            "{waiting} runs wait for a runner already: try again later"
        ));
    }
    let runners = count(
        "SELECT count(*) FROM runners AS n JOIN accounts AS a ON a.id = n.account WHERE a.active = 1
         AND (NOT EXISTS (SELECT 1 FROM runner_places WHERE account = n.account)
              OR EXISTS (SELECT 1 FROM runner_places WHERE account = n.account AND repository = ?1))",
        place.id,
    )?;
    if runners == 0 {
        return no(format!(
            "this host has no runner that works for {} (docs/runs.md)",
            place.name
        ));
    }
    let minutes = wish.minutes.unwrap_or(USUAL).clamp(1, LONGEST);
    let text = serde_json::to_string(wish).map_err(|_| DbError::Crashed("a run"))?;
    tx.run(
        "INSERT INTO runs (repository, account, token, attempt, agent, model, branch, origin, minutes, wish, asked, line)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, (SELECT line FROM tokens WHERE id = ?3))",
        rusqlite::params![
            place.id,
            w.account,
            w.token,
            attempt,
            wish.agent,
            wish.model,
            // Its number is known below.
            "",
            origin,
            minutes,
            text,
            now_ms()
        ],
    )?;
    let id = tx.last_id();
    tx.run(
        "UPDATE runs SET branch = ?2 WHERE id = ?1",
        (id, format!("agent/{}-r{id}", wish.agent)),
    )?;
    let l = Line {
        address: Some(from.into()),
        ..line(
            "run.start",
            w.by().display(),
            Some(w),
            &place.name,
            format!("run {id}"),
        )
    };
    record::add(tx, &l, Outcome::Done, None, 1)?;
    // Each account has room for so many: nobody pushes out another's.
    tx.run(
        "DELETE FROM run_notes WHERE run IN
         (SELECT id FROM runs WHERE account = ?1 AND over IS NOT NULL ORDER BY id DESC LIMIT -1 OFFSET ?2)",
        (w.account, NOTES_OF - 1),
    )?;
    Ok(id)
}

/// Asks a run of `w` to end; with `now`, or if no runner has it yet, it is over.
fn stop(tx: &Tx<'_>, w: &Who, id: i64, now: bool) -> Result<Option<RunIs>> {
    let Some(r) = look(tx, w, id)? else {
        return Ok(None);
    };
    let why = format!("stopped by {}", w.name);
    match r.state.as_str() {
        "over" => {}
        "waiting" => over(tx, id, &why, Outcome::Done, None)?,
        _ if now => {
            tx.run(
                "UPDATE runs SET discard = 1 WHERE id = ?1 AND over IS NULL",
                [id],
            )?;
            over(tx, id, &why, Outcome::Done, None)?;
        }
        _ => close(tx, id, &why)?,
    }
    Ok(look(tx, w, id)?)
}

/// Its runner is to end run `id` and bring its work home.
fn close(tx: &Tx<'_>, id: i64, why: &str) -> std::result::Result<(), DbError> {
    tx.run(
        "UPDATE runs SET closing = ?2, why = ?3 WHERE id = ?1 AND closing IS NULL AND over IS NULL",
        (id, now_ms(), why),
    )?;
    Ok(())
}

/// Run `id` is over: from here on nothing of it is taken.
fn over(
    tx: &Tx<'_>,
    id: i64,
    why: &str,
    how: Outcome,
    end: Option<&RunEnd>,
) -> std::result::Result<(), DbError> {
    let who = tx.one(
        "SELECT p.name, a.name, coalesce((SELECT name FROM accounts WHERE id = r.runner), '')
         FROM runs AS r JOIN repositories AS p ON p.id = r.repository
         JOIN accounts AS a ON a.id = r.account WHERE r.id = ?1 AND r.over IS NULL",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let Some((repository, name, runner)): Option<(String, String, String)> = who else {
        return Ok(());
    };
    let end = end.map(|e| serde_json::to_string(e).unwrap_or_default());
    tx.run(
        "UPDATE runs SET over = ?2, wish = NULL, facts = NULL, pass = NULL, why = coalesce(why, ?3), end = ?4 WHERE id = ?1",
        rusqlite::params![id, now_ms(), why, end],
    )?;
    let on = match runner.is_empty() {
        true => String::new(),
        false => format!(" on {runner}"),
    };
    let why: String = why.chars().take(80).collect();
    let l = line(
        "run.end",
        name,
        None,
        &repository,
        format!("run {id}{on}: {why}"),
    );
    record::add(tx, &l, how, None, 1)?;
    Ok(())
}

/// What the host knows of a run that may have to end.
struct Open {
    id: i64,
    goes_on: bool,
    asked: i64,
    taken: Option<i64>,
    until: Option<i64>,
    closing: Option<i64>,
    runner: Option<i64>,
}

fn all_open(v: &View<'_>) -> std::result::Result<Vec<Open>, DbError> {
    v.all(
        &format!(
            "SELECT r.id, {GOES_ON}, r.asked, r.taken, r.until, r.closing, r.runner
             FROM runs AS r WHERE r.over IS NULL ORDER BY r.id"
        ),
        (),
        |r| {
            Ok(Open {
                id: r.get(0)?,
                goes_on: r.get(1)?,
                asked: r.get(2)?,
                taken: r.get(3)?,
                until: r.get(4)?,
                closing: r.get(5)?,
                runner: r.get(6)?,
            })
        },
    )
}

/// The oldest run that waits, for the runner `w`: `None` if there is none.
fn take(tx: &Tx<'_>, w: &Who, minutes: u32) -> Result<Option<RunOrder>> {
    let running = tx.one(
        "SELECT count(*) FROM runs WHERE over IS NULL AND taken IS NOT NULL",
        (),
        |r| r.get::<_, i64>(0),
    )?;
    if running.unwrap_or(0) >= RUNNING {
        return Ok(None);
    }
    let next = tx.one(
        &format!(
            "SELECT r.id, r.minutes FROM runs AS r
             WHERE r.over IS NULL AND r.taken IS NULL AND {ITS_PLACE} AND {GOES_ON}
             ORDER BY r.id LIMIT 1"
        ),
        [w.account],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
    )?;
    let Some((id, asked)) = next else {
        return Ok(None);
    };
    let last = now_ms() + asked.min(i64::from(minutes.max(1))) * 60_000;
    tx.run(
        "UPDATE runs SET runner = ?2, taken = ?3, until = ?4,
         runner_line = (SELECT line FROM tokens WHERE id = ?5) WHERE id = ?1",
        (id, w.account, now_ms(), last, w.token),
    )?;
    let o = order(tx, id)?;
    if let Some(o) = &o {
        let l = line(
            "run.take",
            w.name.clone(),
            Some(w),
            &o.repository,
            format!("run {id}"),
        );
        record::add(tx, &l, Outcome::Done, None, 1)?;
    }
    Ok(o)
}

/// What its runner is to do for run `id`, with a new pass: one that was handed
/// out before, in an answer that got lost, is over.
fn order(tx: &Tx<'_>, id: i64) -> Result<Option<RunOrder>> {
    let pass = Token::random()?;
    tx.run(
        "UPDATE runs SET pass = ?2 WHERE id = ?1 AND over IS NULL",
        (id, &pass.hash()[..]),
    )?;
    let found = tx.one(
        "SELECT p.name, h.name, r.origin, r.branch, r.until, r.wish
         FROM runs AS r JOIN repositories AS p ON p.id = r.repository
         JOIN accounts AS a ON a.id = r.account
         JOIN accounts AS h ON h.id = coalesce(a.person, a.id)
         WHERE r.id = ?1 AND r.over IS NULL",
        [id],
        |r| {
            let (left, wish): (i64, String) = (r.get(4)?, r.get(5)?);
            let o = RunOrder {
                run: id,
                pass: pass.reveal().to_string(),
                repository: r.get(0)?,
                person: r.get(1)?,
                from: r.get(2)?,
                branch: r.get(3)?,
                left: left - now_ms(),
                wish: RunWish {
                    task: String::new(),
                    agent: String::new(),
                    model: None,
                    from: None,
                    confined: false,
                    web: None,
                    github: None,
                    hosts: vec![],
                    minutes: None,
                },
            };
            Ok((o, wish))
        },
    )?;
    Ok(found.and_then(|(o, wish)| {
        let wish = serde_json::from_str(&wish).ok()?;
        Some(RunOrder { wish, ..o })
    }))
}

// ---- its transcript ----

/// From byte `at` on, the transcript of `run` is `text`, by the word of its
/// runner. False: that is not where it can go on.
fn noted(
    tx: &Tx<'_>,
    runner: i64,
    run: i64,
    at: u64,
    text: &str,
) -> std::result::Result<Option<bool>, DbError> {
    let its = tx.one(
        "SELECT 1 FROM runs WHERE id = ?1 AND runner = ?2 AND over IS NULL",
        (run, runner),
        |_| Ok(()),
    )?;
    if its.is_none() {
        return Ok(None);
    }
    let from = i64::try_from(at).unwrap_or(i64::MAX);
    let fits = from.saturating_add(text.len() as i64) <= NOTED as i64;
    // Where a piece ended, or not at all: asked again, it is the same.
    let before = tx.one(
        "SELECT at + bytes FROM run_notes WHERE run = ?1 AND at < ?2 ORDER BY at DESC LIMIT 1",
        (run, from),
        |r| r.get::<_, i64>(0),
    )?;
    let ends = before.unwrap_or(0) == from;
    let room = from == 0
        || tx
            .one(
                "SELECT 1 FROM run_notes WHERE run = ?1 AND at < ?2 LIMIT 1 OFFSET ?3",
                (run, from, PIECES - 1),
                |_| Ok(()),
            )?
            .is_none();
    if !fits || !ends || !room {
        return Ok(Some(false));
    }
    tx.run(
        "DELETE FROM run_notes WHERE run = ?1 AND at >= ?2",
        (run, from),
    )?;
    if !text.is_empty() {
        tx.run(
            "INSERT INTO run_notes (run, at, text, bytes) VALUES (?1, ?2, ?3, ?4)",
            (run, from, text, text.len() as i64),
        )?;
    }
    Ok(Some(true))
}

/// The transcript of `run` from byte `from` on, as much as one answer holds.
/// `None`: it was rewritten, and no piece begins there any more.
fn notes(v: &View<'_>, run: i64, from: u64) -> std::result::Result<Option<RunNotes>, DbError> {
    let from = i64::try_from(from).unwrap_or(i64::MAX);
    let total: i64 = v
        .one(
            "SELECT at + bytes FROM run_notes WHERE run = ?1 ORDER BY at DESC LIMIT 1",
            [run],
            |r| r.get(0),
        )?
        .unwrap_or(0);
    let all: Vec<(i64, String)> = v.all(
        "SELECT at, text FROM run_notes WHERE run = ?1 AND at >= ?2 ORDER BY at LIMIT 1000",
        (run, from),
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if all.first().map_or(total, |p| p.0) != from {
        return Ok(None);
    }
    let mut text = String::new();
    for (_, t) in all {
        if text.len() + t.len() > SAID {
            break;
        }
        text += &t;
    }
    Ok(Some(RunNotes {
        text,
        total: total as u64,
    }))
}

/// Transcripts of runs that are over for long go, some at a time.
pub(crate) fn forget_notes(tx: &Tx<'_>) -> std::result::Result<(), DbError> {
    let long = i64::try_from(NOTES_FOR.as_millis()).unwrap_or(i64::MAX);
    tx.run(
        "DELETE FROM run_notes WHERE run IN (SELECT DISTINCT n.run FROM run_notes AS n
         JOIN runs AS r ON r.id = n.run WHERE r.over < ?1 LIMIT 50)",
        [now_ms() - long],
    )?;
    Ok(())
}

// ---- the messages ----

/// What a harness and a runner said last to each other about one run.
struct Talk {
    /// The number of the last message of the harness.
    asked: u64,
    /// Names its text, so that two harnesses do not take each other's answers.
    of: Option<blake3::Hash>,
    /// It has no answer yet.
    question: Option<String>,
    answer: Option<String>,
}

/// One start of a runner: while it is there, another with the same sign-in is
/// somebody who has a copy of it.
struct Here {
    /// What it calls itself.
    name: String,
    heard: Instant,
    /// Another one asked meanwhile, and that is on record.
    twice: bool,
}

/// The runs under way, in this program's memory.
pub(crate) struct Runs {
    talks: Mutex<HashMap<i64, Talk>>,
    /// When a runner, by its account, or the harness of a run spoke last.
    runners: Mutex<HashMap<i64, Instant>>,
    harnesses: Mutex<HashMap<i64, Instant>>,
    /// Something of the above or a run changed.
    changed: watch::Sender<u64>,
    here: Mutex<HashMap<i64, Here>>,
    began: Instant,
}

impl Default for Runs {
    fn default() -> Runs {
        Runs {
            talks: Mutex::default(),
            runners: Mutex::default(),
            harnesses: Mutex::default(),
            changed: watch::channel(0).0,
            here: Mutex::default(),
            began: Instant::now(),
        }
    }
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Runs {
    fn tell(&self) {
        self.changed.send_modify(|n| *n += 1);
    }

    /// Whether the runner `who` that calls itself `name` is the one that is at
    /// work; otherwise whether it is the first time that this is noticed.
    fn is_the_one(
        &self,
        who: i64,
        name: &str,
        after: Option<&str>,
    ) -> std::result::Result<(), bool> {
        let mut all = locked(&self.here);
        if let Some(h) = all.get_mut(&who)
            && h.name != name
            && after != Some(&h.name)
            && h.heard.elapsed() < ALONE
        {
            return Err(!std::mem::replace(&mut h.twice, true));
        }
        let h = all.entry(who).or_insert_with(|| Here {
            name: name.into(),
            heard: Instant::now(),
            twice: false,
        });
        if h.name != name {
            (h.name, h.twice) = (name.into(), false);
        }
        h.heard = Instant::now();
        Ok(())
    }

    /// How long `who` said nothing; nobody could before the host started.
    fn quiet(&self, of: &Mutex<HashMap<i64, Instant>>, who: i64) -> Duration {
        locked(of).get(&who).unwrap_or(&self.began).elapsed()
    }

    fn heard(&self, of: &Mutex<HashMap<i64, Instant>>, who: i64) {
        locked(of).insert(who, Instant::now());
    }

    /// Message `n` of a harness: its answer if it is there, or why it cannot
    /// be the next one.
    fn ask(&self, run: i64, n: u64, text: &str) -> std::result::Result<Option<String>, String> {
        let mut all = locked(&self.talks);
        // Its runner did not speak since the host started: it will.
        let Some(t) = all.get_mut(&run) else {
            return Ok(None);
        };
        let of = Some(blake3::hash(text.as_bytes()));
        if n == t.asked && (t.question.is_some() || t.answer.is_some()) {
            return match t.of == of {
                true => Ok(t.answer.clone()),
                false => Err("another harness works in this run".into()),
            };
        }
        if t.question.is_some() || n != t.asked && n != t.asked + 1 {
            return Err(format!(
                "another harness works in this run: its last message was {}",
                t.asked
            ));
        }
        (t.asked, t.of) = (n, of);
        (t.question, t.answer) = (Some(text.into()), None);
        drop(all);
        self.tell();
        Ok(None)
    }

    /// The runner answered message `done` with `text`; what is next?
    fn work(&self, run: i64, done: u64, text: &str) -> Option<(u64, String)> {
        let mut all = locked(&self.talks);
        // A harness may wait for its runner to be back.
        let mut new = !all.contains_key(&run);
        let t = all.entry(run).or_insert(Talk {
            asked: done,
            of: None,
            question: None,
            answer: None,
        });
        if t.question.is_some() && t.asked == done {
            (t.question, t.answer) = (None, Some(text.into()));
            new = true;
        }
        let next = t.question.clone().map(|q| (t.asked, q));
        drop(all);
        if new {
            self.tell();
        }
        next
    }

    fn said(&self, run: i64) -> Option<u64> {
        locked(&self.talks).get(&run).map(|t| t.asked)
    }

    fn forget(&self, run: i64) {
        locked(&self.talks).remove(&run);
        locked(&self.harnesses).remove(&run);
        self.tell();
    }
}

impl Host {
    /// Ends what may not go on: looked at every second.
    pub(crate) fn end_runs(&self) -> std::result::Result<(), DbError> {
        let open = self.db.read("open runs", all_open)?;
        if open.is_empty() {
            return Ok(());
        }
        let (now, w) = (now_ms(), &self.set.runs);
        let past = |since: i64, d: Duration| {
            now - since > i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
        };
        let mut ends: Vec<(i64, &'static str, bool)> = Vec::new();
        for r in open {
            let runner = r.runner.map(|a| self.runs.quiet(&self.runs.runners, a));
            let why = if !r.goes_on {
                ("the right to it was taken away", true)
            } else if r.taken.is_none() && past(r.asked, w.untaken) {
                ("no runner took it", true)
            } else if runner.is_some_and(|q| q > w.runner) {
                ("its runner went silent", true)
            } else if r.closing.is_some_and(|c| past(c, w.ending)) {
                ("it did not end in time", true)
            } else if r.closing.is_some() {
                continue;
            } else if r.until.is_some_and(|u| now > u) {
                ("its time was up", false)
            } else if r.taken.is_some_and(|t| past(t, w.harness))
                && self.runs.quiet(&self.runs.harnesses, r.id) > w.harness
            {
                ("its harness said nothing for too long", false)
            } else {
                continue;
            };
            ends.push((r.id, why.0, why.1));
        }
        for (id, why, now) in ends {
            self.db
                .write("end run", Duration::from_secs(10), move |tx| match now {
                    true => over(tx, id, why, Outcome::Failed, None),
                    false => close(tx, id, why),
                })?;
            if now {
                self.runs.forget(id);
            }
            self.runs.tell();
        }
        Ok(())
    }
}

type Asked<T> = std::result::Result<T, Bye>;

impl Conn {
    pub(crate) async fn runs(&mut self, s: u32, ask: Ask) -> Asked<()> {
        match ask {
            Ask::RunStart {
                repository,
                attempt,
                wish,
            } => {
                let (w, p) = self.may(s, &repository, Permission::Push).await?;
                self.heavy(s, &w, &p)?;
                let from = self.from();
                let (who, address) = (w.clone(), from.clone());
                let place = p.name.clone();
                let begun = self
                    .work(s, move |h| {
                        let wish = check(&w, wish).map_err(said)?;
                        let r = places::open(&h.dir, p.id)?;
                        let origin = match &wish.from {
                            Some(b) => b.clone(),
                            None => r.current_branch()?,
                        };
                        if !r.branches()?.contains_key(&origin) {
                            let why = format!("{} has no branch {origin:?}", p.name);
                            return Err(RepoError::Usage(why).into());
                        }
                        h.db.write("start run", Duration::from_secs(10), move |tx| {
                            // Asked again where nothing can come between.
                            match accounts::allow(tx, w.signed_in(), &p.name, Permission::Push)? {
                                accounts::Verdict::Yes(w, p) => {
                                    start(tx, &w, &p, &attempt, &wish, &origin, &from)
                                }
                                _ => Err(AccountError::Bad("you may not push here".into())),
                            }
                        })
                        .map_err(said)
                    })
                    .await;
                let id = match begun {
                    Ok(id) => id,
                    Err(Bye::No(s, f)) if f.kind == FaultKind::Refused => {
                        let mut l = line("run.start", who.by().display(), Some(&who), &place, {
                            f.message.chars().take(80).collect()
                        });
                        l.address = Some(address);
                        self.work(s, move |h| {
                            Ok(h.db.write("no run", Duration::from_secs(10), move |tx| {
                                record::add(tx, &l, Outcome::Refused, None, 1).map(drop)
                            })?)
                        })
                        .await?;
                        return Err(Bye::No(s, f));
                    }
                    Err(e) => return Err(e),
                };
                self.h.runs.tell();
                self.run_is(s, id).await
            }
            Ask::RunLook { run } => self.run_is(s, run).await,
            Ask::Runs {} => {
                let w = self.whole(s).await?;
                let all = self.work(s, move |h| Ok(h.db.read("runs", |v| list(v, &w))?));
                let all = all.await?;
                self.say(Packet::Answer, s, &all).await
            }
            Ask::RunStop { run, discard } => {
                let w = self.whole(s).await?;
                let r = self
                    .work(s, move |h| {
                        let done = h.db.write("stop run", Duration::from_secs(10), move |tx| {
                            stop(tx, &w, run, discard)
                        });
                        done.map_err(said)
                    })
                    .await?;
                let r = r.ok_or_else(|| none(s))?;
                if r.state == "over" {
                    self.h.runs.forget(run);
                }
                self.h.runs.tell();
                self.say(Packet::Answer, s, &r).await
            }
            Ask::RunAsk { run, n, text } => {
                if text.len() > SAID || text.contains(['\n', '\r']) {
                    return Self::refuse(s, "a message is one line of 400 KB at most");
                }
                let answer = self.run_ask(s, run, n, &text).await?;
                self.say(Packet::Answer, s, &RunSaid { text: answer }).await
            }
            Ask::RunRead { run, from } => {
                let w = self.whole(s).await?;
                let read = self.work(s, move |h| {
                    Ok(h.db.read("transcript", |v| match look(v, &w, run)? {
                        None => Ok::<_, DbError>(None),
                        Some(_) => Ok(Some(notes(v, run, from)?)),
                    })?)
                });
                let Some(n) = read.await?.ok_or_else(|| none(s))? else {
                    let why = "it was rewritten meanwhile: read it from the beginning";
                    return Err(Bye::No(s, Fault::new(FaultKind::Refused, why)));
                };
                self.say(Packet::Answer, s, &n).await
            }
            Ask::RunNoted {
                here,
                run,
                at,
                text,
            } => {
                let w = self.runner(s, &here, None).await?;
                if text.len() > SAID {
                    return Self::refuse(s, "a piece of a transcript is 400 KB at most");
                }
                let done = self
                    .work(s, move |h| {
                        Ok(h.db
                            .write("transcript", Duration::from_secs(10), move |tx| {
                                noted(tx, w.account, run, at, &text)
                            })?)
                    })
                    .await?;
                if !done.ok_or_else(|| none(s))? {
                    return Self::refuse(s, "a transcript goes on where it ends, to 1 MB at most");
                }
                self.say(Packet::Answer, s, &json!({ "ok": true })).await
            }
            Ask::RunTake {
                here,
                after,
                room,
                minutes,
                have,
            } => {
                let o = self
                    .run_take(s, (&here, after.as_deref()), room, minutes, have)
                    .await?;
                self.say(Packet::Answer, s, &o).await
            }
            Ask::RunBegan {
                here,
                run,
                facts,
                more,
            } => {
                let w = self.runner(s, &here, None).await?;
                if facts.len() > 2 * TASK {
                    return Self::refuse(s, "this is too long");
                }
                if more.len() > 10 || !more.iter().all(|m| sc::ring::is_name(m)) {
                    return Self::refuse(s, "these are no names of tools");
                }
                let more = json!(more).to_string();
                self.work(s, move |h| {
                    Ok(h.db.write("run began", Duration::from_secs(10), move |tx| {
                        tx.run(
                            "UPDATE runs SET facts = ?3, more = ?4 WHERE id = ?1 AND runner = ?2 AND over IS NULL",
                            (run, w.account, facts, more),
                        )
                    })?)
                })
                .await?;
                self.h.runs.heard(&self.h.runs.harnesses, run);
                self.h.runs.tell();
                self.say(Packet::Answer, s, &json!({ "ok": true })).await
            }
            Ask::RunWork {
                here,
                run,
                done,
                text,
            } => {
                let next = self.run_work(s, &here, run, done, &text).await?;
                self.say(Packet::Answer, s, &RunNext { next }).await
            }
            Ask::RunOver { here, run, mut end } => {
                let w = self.runner(s, &here, None).await?;
                let commit = end.commit.as_ref().is_none_or(|c| {
                    c.len() == 64 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                });
                if end.words.len() > WORDS || end.outcome.len() > 40 || !commit {
                    return Self::refuse(s, "this is no end of a run");
                }
                self.work(s, move |h| {
                    let own = h.db.read("run", |v| {
                        v.one(
                            "SELECT repository, branch FROM runs WHERE id = ?1 AND runner = ?2",
                            (run, w.account),
                            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                        )
                    })?;
                    let Some((repository, branch)) = own else {
                        return Ok(());
                    };
                    // Its person is told that their work is there: only if it is.
                    if end.commit.is_some() {
                        let there = places::open(&h.dir, repository)?.branches()?;
                        end.commit = end.commit.filter(|c| there.get(&branch) == Some(c));
                    }
                    Ok(h.db.write("run over", Duration::from_secs(10), move |tx| {
                        over(tx, run, "it ended", Outcome::Done, Some(&end))
                    })?)
                })
                .await?;
                self.h.runs.forget(run);
                self.say(Packet::Answer, s, &json!({ "ok": true })).await
            }
            _ => Self::refuse(s, "this is about no run"),
        }
    }

    fn refuse<T>(s: u32, why: &str) -> Asked<T> {
        Err(Bye::No(s, Fault::new(FaultKind::BadRequest, why)))
    }

    /// Whoever asks about their runs: not with a token that was limited on
    /// purpose, since a run may be in another repository.
    async fn whole(&self, s: u32) -> Asked<Who> {
        self.still(s, |w| w.whole() && !w.runner).await
    }

    /// Whoever asks, if that is a runner, and the one that is at work under its
    /// name: a copy of its sign-in can do nothing beside it. And it was heard.
    async fn runner(&self, s: u32, here: &str, after: Option<&str>) -> Asked<Who> {
        if here.len() > 64 {
            return Self::refuse(s, "this is no name of a start");
        }
        // Before it counts as heard: one that is not the runner must not keep
        // the runs of one that is gone.
        let w = self.still(s, |w| w.runner && w.whole()).await?;
        if let Err(first) = self.h.runs.is_the_one(w.account, here, after) {
            return Err(self.another(s, &w, first).await);
        }
        self.h.runs.heard(&self.h.runs.runners, w.account);
        Ok(w)
    }

    /// The answer to a second runner with the sign-in of one that is at work.
    async fn another(&self, s: u32, w: &Who, first: bool) -> Bye {
        if first {
            let l = Line {
                what: "runner.twice",
                who: w.name.clone(),
                token: Some(w.token),
                address: Some(self.from()),
                note: Some("another one with this sign-in; it was refused".into()),
                ..Line::default()
            };
            (self.h.log)(&format!(
                "the runner {} is at work, and another one with its sign-in spoke to this host. If you did not start both, somebody has a copy: `sc-host account off {}`",
                w.name, w.name
            ));
            let note = move |h: &Host| {
                h.db.write("runner twice", Duration::from_secs(10), move |tx| {
                    record::add(tx, &l, Outcome::Refused, None, 1).map(drop)
                })
            };
            if let Err(e) = self.h.blocking(note).await {
                return self.failed(s, &e);
            }
        }
        let why = "a runner with this sign-in is at work already, elsewhere or here. If that one was stopped, wait a minute";
        Bye::No(
            s,
            Fault {
                retry_ms: Some(10_000),
                ..Fault::new(FaultKind::Busy, why)
            },
        )
    }

    async fn run_is(&mut self, s: u32, id: i64) -> Asked<()> {
        let w = self.whole(s).await?;
        let r = self.work(s, move |h| Ok(h.db.read("run", |v| look(v, &w, id))?));
        let mut r = r.await?.ok_or_else(|| none(s))?;
        if r.state != "over" {
            self.h.runs.heard(&self.h.runs.harnesses, id);
            r.said = self.h.runs.said(id);
        }
        self.say(Packet::Answer, s, &r).await
    }

    /// Waits for a change, until `end` at most. False: it is time to answer.
    async fn change(&self, seen: &mut watch::Receiver<u64>, end: tokio::time::Instant) -> bool {
        let mut stopping = self.h.stopping.clone();
        tokio::select! {
            r = seen.changed() => r.is_ok(),
            () = tokio::time::sleep_until(end) => false,
            _ = stopping.wait_for(|s| *s) => false,
        }
    }

    async fn run_ask(&self, s: u32, run: i64, n: u64, text: &str) -> Asked<Option<String>> {
        let end = tokio::time::Instant::now() + self.h.set.runs.answer;
        let mut seen = self.h.runs.changed.subscribe();
        let w = self.whole(s).await?;
        loop {
            seen.mark_unchanged();
            let who = w.clone();
            let r = self.work(s, move |h| Ok(h.db.read("run", |v| look(v, &who, run))?));
            let r = r.await?.ok_or_else(|| none(s))?;
            if r.state == "over" {
                let why = r.why.unwrap_or_default();
                let f = Fault::new(FaultKind::Refused, format!("run {run} is over: {why}"));
                return Err(Bye::No(s, f));
            }
            self.h.runs.heard(&self.h.runs.harnesses, run);
            match self.h.runs.ask(run, n, text) {
                Ok(Some(a)) => return Ok(Some(a)),
                Ok(None) => {}
                Err(why) => return Err(Bye::No(s, Fault::new(FaultKind::Refused, why))),
            }
            if !self.change(&mut seen, end).await {
                return Ok(None);
            }
        }
    }

    async fn run_work(
        &self,
        s: u32,
        here: &str,
        run: i64,
        done: u64,
        text: &str,
    ) -> Asked<Option<(u64, String)>> {
        let end = tokio::time::Instant::now() + self.h.set.runs.answer;
        let mut seen = self.h.runs.changed.subscribe();
        if text.len() > SAID || text.contains(['\n', '\r']) {
            return Self::refuse(s, "an answer is one line of 400 KB at most");
        }
        loop {
            seen.mark_unchanged();
            let w = self.runner(s, here, None).await?;
            let own = self.work(s, move |h| {
                Ok(h.db.read("run", |v| {
                    v.one(
                        "SELECT closing IS NOT NULL FROM runs WHERE id = ?1 AND runner = ?2 AND over IS NULL",
                        (run, w.account),
                        |r| r.get::<_, bool>(0),
                    )
                })?)
            });
            let ends = own.await?.ok_or_else(|| none(s))?;
            let next = self.h.runs.work(run, done, text);
            // Its runner is to end it, and then waits for no message.
            if next.is_some() || ends {
                return Ok(next);
            }
            if !self.change(&mut seen, end).await {
                return Ok(None);
            }
        }
    }

    async fn run_take(
        &self,
        s: u32,
        here: (&str, Option<&str>),
        room: u32,
        minutes: u32,
        have: Vec<i64>,
    ) -> Asked<RunOrders> {
        if have.len() > 100 {
            return Self::refuse(s, "no runner has so many runs");
        }
        let end = tokio::time::Instant::now() + self.h.set.runs.answer;
        let mut seen = self.h.runs.changed.subscribe();
        loop {
            seen.mark_unchanged();
            let w = self.runner(s, here.0, here.1).await?;
            let have = have.clone();
            let o = self
                .work(s, move |h| {
                    let (o, lost) =
                        h.db.write("take run", Duration::from_secs(10), move |tx| {
                            orders(tx, &w, room, minutes, &have)
                        })
                        .map_err(said)?;
                    for id in lost {
                        h.runs.forget(id);
                    }
                    Ok(o)
                })
                .await?;
            if o.take.is_some() || !o.end.is_empty() || !o.over.is_empty() {
                return Ok(o);
            }
            if !self.change(&mut seen, end).await {
                return Ok(o);
            }
        }
    }
}

/// What the runner `w` is to do, when it has the runs `have`; and those that
/// are over because it has lost them.
fn orders(
    tx: &Tx<'_>,
    w: &Who,
    room: u32,
    minutes: u32,
    have: &[i64],
) -> Result<(RunOrders, Vec<i64>)> {
    let its: Vec<(i64, bool, Option<String>)> = tx.all(
        "SELECT id, facts IS NOT NULL, CASE WHEN closing IS NULL THEN NULL ELSE why END
         FROM runs WHERE runner = ?1 AND over IS NULL ORDER BY id",
        [w.account],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let mut o = RunOrders {
        take: None,
        end: Vec::new(),
        over: Vec::new(),
    };
    for h in have.iter().filter(|h| its.iter().all(|r| r.0 != **h)) {
        let sql = "SELECT discard FROM runs WHERE id = ?1 AND runner = ?2";
        let discard = tx.one(sql, (h, w.account), |r| r.get(0))?;
        o.over.push(RunGone {
            run: *h,
            discard: discard.unwrap_or(false),
        });
    }
    let mut lost = Vec::new();
    for (id, began, why) in its {
        match (have.contains(&id), began, why) {
            (true, _, Some(why)) => o.end.push((id, why)),
            (true, _, None) => {}
            // The answer that gave it to the runner got lost.
            (false, false, None) if o.take.is_none() => o.take = order(tx, id)?,
            (false, false, None) => {}
            (false, ..) => {
                over(tx, id, "its runner was started anew", Outcome::Failed, None)?;
                lost.push(id);
            }
        }
    }
    if o.take.is_none() && room > 0 {
        o.take = take(tx, w, minutes)?;
    }
    Ok((o, lost))
}

fn none(s: u32) -> Bye {
    Bye::No(
        s,
        Fault::new(
            FaultKind::Unknown,
            "there is no such run, or it is not yours",
        ),
    )
}

fn said(e: AccountError) -> Trouble {
    match e {
        AccountError::Db(e) => Trouble::Db(e),
        e => Trouble::Repo(RepoError::Usage(e.to_string())),
    }
}
