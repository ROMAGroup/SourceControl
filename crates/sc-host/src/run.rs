//! `sc-host run` and `sc-host ask`.

use crate::{Answer, good};
use clap::ValueEnum;
use sc::host::{Address, Client, Way};
use sc::sync::{Ask, Ready, Repositories};
use sc_host::accounts::AccountError;
use sc_host::backup::Keep;
use sc_host::db::{self, Db};
use sc_host::dir::{DataDir, Use};
use sc_host::jobs::Limits;
use sc_host::server::{Server, Settings, asked_to_stop};
use sc_host::{DbError, clock, record, setup, uploads, whole};
use serde_json::json;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Worker threads for jobs. They wait for the disk most of the time.
const WORKERS: usize = 4;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn need(name: &str) -> Result<String, AccountError> {
    var(name)
        .ok_or_else(|| AccountError::Bad(format!("{name} is not set (docs/host.md, \"Settings\")")))
}

fn number(name: &str, usual: u64) -> Result<u64, AccountError> {
    match var(name) {
        None => Ok(usual),
        Some(v) => v
            .parse()
            .map_err(|_| AccountError::Bad(format!("{name} must be a whole number"))),
    }
}

/// How many files `sc-host` may have open at once, if the system says so.
fn open_files() -> Option<usize> {
    let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
    let line = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))?;
    line.split_whitespace().next()?.parse().ok()
}

fn say(line: &str) {
    eprintln!("{} {line}", clock::stamp(clock::now_ms()));
}

fn listen() -> Result<SocketAddr, AccountError> {
    var("SC_HOST_LISTEN")
        .unwrap_or(format!("127.0.0.1:{}", sc::host::PORT))
        .parse()
        .map_err(|_| {
            AccountError::Bad(
                "SC_HOST_LISTEN must be an address and port, like 127.0.0.1:7420".into(),
            )
        })
}

/// Makes this machine a host.
pub fn set_up(data: &Path, name: String, at: Vec<String>) -> Result<Answer, AccountError> {
    let dir = DataDir::for_command(data)?;
    let about = setup::About { name, at };
    setup::set_up(&dir, &about, clock::now_ms())?;
    drop(dir);
    let next = if listen()?.ip().is_loopback() {
        "\nAs it is, it listens for this machine alone. For others: SC_HOST_LISTEN=0.0.0.0:7420, or the one address of this machine that they may use."
    } else {
        ""
    };
    Ok(good(
        format!(
            "this host is {}, reached at {}. Next: `sc-host run`, `sc-host account add`, `sc-host invite` (docs/host-setup.md).{next}",
            about.name,
            about.at.join(", ")
        ),
        json!(about),
    ))
}

/// Makes a new certificate now and then, for as long as the host runs. The
/// server sees the file change.
async fn keep_certificate(dir: Arc<DataDir>) {
    let mut made = clock::now_ms();
    loop {
        // Often, and by the clock on the wall: a machine that slept for
        // months counts from the moment it is awake.
        tokio::time::sleep(Duration::from_secs(3600)).await;
        let now = clock::now_ms();
        if (made..made + setup::RENEW_EVERY).contains(&now) {
            continue;
        }
        let d = dir.clone();
        match tokio::task::spawn_blocking(move || setup::renew(&d, now)).await {
            Ok(Ok(_)) => made = now,
            Ok(Err(e)) => say(&format!("no new certificate: {e}")),
            Err(_) => {}
        }
    }
}

fn backup_to() -> Option<PathBuf> {
    var("SC_HOST_BACKUP_TO").map(PathBuf::from)
}

/// Copies everything to another disk.
pub fn back_up(data: &Path, to: Option<PathBuf>, anew: bool) -> Result<Answer, AccountError> {
    let to = to.or_else(backup_to).ok_or_else(|| {
        AccountError::Bad("say where: --to DIR on another disk, or SC_HOST_BACKUP_TO".into())
    })?;
    if !data.exists() {
        return Err(AccountError::Bad(format!(
            "there is no data directory at {}",
            data.display()
        )));
    }
    let d = DataDir::open(data, Use::Beside)?;
    let m = whole::backup(&d, &to, Keep::default(), anew)?;
    let is_good = m.problems.is_empty();
    let mut text = told(&m);
    if m.same_disk {
        text += "\nThis is the disk that has the data: if it breaks, both are gone. Name a directory on another one.";
    }
    if !is_good {
        text += &format!(
            "\nNOT everything was copied:{}",
            crate::problems(&m.problems)
        );
    }
    Ok(Answer {
        text,
        json: json!(m),
        good: is_good,
    })
}

fn told(m: &whole::Made) -> String {
    format!(
        "backed up: the database and {}, {} objects new, {} written",
        crate::repositories(m.repositories),
        m.new_objects,
        crate::mb(m.bytes)
    )
}

/// Backs up everything now and then while the host runs. A thread of its own:
/// one that waits for a slow disk holds up nobody, and it ends with the
/// program. What that leaves behind, the next backup removes.
fn keep_backups(dir: Arc<DataDir>, to: PathBuf, every: Duration) {
    let every = i64::try_from(every.as_millis()).unwrap_or(i64::MAX);
    std::thread::spawn(move || {
        let mut failed = false;
        loop {
            let last = whole::own(&dir).ok().flatten().and_then(|o| o.at);
            let now = clock::now_ms();
            // A clock that was wrong and ahead must not end the backups.
            let due = last.is_none_or(|at| !(at..at.saturating_add(every)).contains(&now));
            if due {
                let made = whole::backup(&dir, &to, Keep::default(), false);
                failed = match &made {
                    Ok(m) => !m.problems.is_empty(),
                    Err(_) => true,
                };
                match made {
                    Ok(m) => {
                        say(&told(&m));
                        for p in m.problems.iter().take(20) {
                            say(&format!("NOT in the backup: {p}"));
                        }
                    }
                    Err(e) => say(&format!("NO backup was made: {e}")),
                }
            }
            // After a failure not at once again: it would fill the log.
            std::thread::sleep(Duration::from_secs(if failed { 3600 } else { 60 }));
        }
    });
}

/// Runs the host until it is asked to stop.
pub fn run(data: &Path) -> Result<Answer, AccountError> {
    let bad = |e: String| AccountError::Bad(e);
    let at = listen()?;
    let given = match var("SC_HOST_CERT") {
        Some(c) => Some((c.into(), need("SC_HOST_KEY")?.into())),
        None => None,
    };
    // Before the database: nothing is written for a host that cannot start.
    let dir = DataDir::open(data, Use::Host)?;
    let own = given.is_none();
    let (cert, key): (PathBuf, PathBuf) = match given {
        Some(g) => g,
        None if setup::about(&dir)?.is_some() => {
            let f = setup::renew(&dir, clock::now_ms())?;
            (f.cert, f.key)
        }
        None => {
            return Err(bad(
                "this host has no certificate: run `sc-host setup`, or name one with SC_HOST_CERT and SC_HOST_KEY (docs/host.md)".into(),
            ));
        }
    };
    let mut set = Settings::new(cert, key);
    set.client_ca = var("SC_HOST_CLIENT_CA").map(PathBuf::from);
    set.floor = number("SC_HOST_FREE_GB", 2)?.saturating_mul(1_000_000_000);
    set.drain = Duration::from_secs(number("SC_HOST_STOP_SECONDS", 30)?);
    let every = number("SC_HOST_BACKUP_HOURS", 6)?;
    if every == 0 {
        return Err(bad("SC_HOST_BACKUP_HOURS must be 1 or more".into()));
    }
    // Out of file handles, the host could not even look after its disk.
    let files = 2 * set.places.all + 1000;
    if let Some(n) = open_files().filter(|n| *n < files) {
        say(&format!(
            "only {n} files may be open at once, and {} connections need {files}: raise it (`ulimit -n 4096`)",
            set.places.all
        ));
    }
    let db = Arc::new(Db::open(&dir, db::Settings::default())?);
    let cut = db.write("cut off", Duration::from_secs(30), |tx| {
        record::end_cut_off(tx, &uploads::going(tx)?)
    })?;
    if cut > 0 {
        say(&format!(
            "{cut} acts were cut off when the host stopped last"
        ));
    }
    let dir = Arc::new(dir);
    let limits = Limits::default();
    let workers = uploads::workers(dir.clone(), db.clone(), limits.clone(), WORKERS)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(DbError::from)?;
    match backup_to() {
        Some(to) => keep_backups(
            dir.clone(),
            to,
            Duration::from_secs(every.saturating_mul(3600)),
        ),
        None => say(
            "nothing copies this host to another disk: set SC_HOST_BACKUP_TO (docs/host.md, \"Backup of everything\")",
        ),
    }
    rt.block_on(async {
        if own {
            tokio::spawn(keep_certificate(dir.clone()));
        }
        let s = Server::bind(dir, db, (workers, limits), at, set, Box::new(say))
            .await
            .map_err(|e| bad(e.to_string()))?;
        let at = s.address().map_err(DbError::from)?;
        say(&format!("listening on {at}"));
        Ok::<_, AccountError>(s.run(asked_to_stop()).await?)
    })?;
    Ok(good("stopped".into(), json!({ "ok": true })))
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Question {
    /// Is it there?
    Health,
    /// Can it work now?
    Ready,
    /// Its own numbers (for a host admin)
    Numbers,
    /// What this token can see
    Repositories,
}

/// Asks the host that was set up on this machine.
pub fn ask_here(what: Question, data: &Path) -> Result<Answer, AccountError> {
    let ca = {
        let dir = DataDir::for_command(data)?;
        setup::ca(&dir)?
    };
    let mut at = listen()?;
    if at.ip().is_unspecified() {
        at.set_ip(match at {
            SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
        });
    }
    let way = sc::hosts::Known {
        at: vec![at.to_string()],
        tls_name: setup::TLS_NAME.into(),
        ca,
        token: String::new(),
        next: None,
        client: None,
    }
    .way()
    .map_err(|e| AccountError::Bad(e.to_string()))?;
    question(what, &way)
}

/// Asks a running host. The token comes from `SC_TOKEN`, never an argument:
/// other users of a machine can read those.
pub fn ask(what: Question, host: &str, ca: PathBuf) -> Result<Answer, AccountError> {
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) if !n.contains(':') || n.starts_with('[') => {
            let port = p
                .parse()
                .map_err(|_| AccountError::Bad(format!("{p:?} is not a port")))?;
            (n.trim_matches(['[', ']']), port)
        }
        _ => (host, sc::host::PORT),
    };
    let at = Address {
        name: name.into(),
        port,
        ca,
    };
    let way = at.way(None).map_err(no_answer)?;
    question(what, &way)
}

fn no_answer(e: sc::host::HostError) -> AccountError {
    AccountError::Missing(format!("answer: {e}"))
}

fn question(what: Question, way: &Way) -> Result<Answer, AccountError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(DbError::from)?;
    let bad = no_answer;
    rt.block_on(async {
        let mut c = Client::through(way, var("SC_TOKEN")).await.map_err(bad)?;
        Ok(match what {
            Question::Health => {
                let v: serde_json::Value = c.ask(&Ask::Health {}).await.map_err(bad)?;
                good("it answers".into(), v)
            }
            Question::Ready => {
                let r: Ready = c.ask(&Ask::Ready {}).await.map_err(bad)?;
                Answer {
                    text: if r.ready {
                        "ready".into()
                    } else {
                        format!("NOT ready: {}", r.not.join(", "))
                    },
                    good: r.ready,
                    json: json!(r),
                }
            }
            Question::Numbers => {
                let v: serde_json::Value = c.ask(&Ask::Numbers {}).await.map_err(bad)?;
                good(serde_json::to_string_pretty(&v).unwrap_or_default(), v)
            }
            Question::Repositories => {
                let r: Repositories = c.ask(&Ask::Repositories {}).await.map_err(bad)?;
                let l: Vec<String> = r
                    .repositories
                    .iter()
                    .map(|(n, p)| format!("{n}  {p}"))
                    .collect();
                good(l.join("\n"), json!(r))
            }
        })
    })
}
