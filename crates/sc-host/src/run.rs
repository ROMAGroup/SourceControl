//! `sc-host run` and `sc-host ask`.

use crate::{Answer, good};
use clap::ValueEnum;
use sc::host::{Address, Client};
use sc::sync::{Ask, Ready, Repositories};
use sc_host::accounts::AccountError;
use sc_host::db::{self, Db};
use sc_host::dir::{DataDir, Use};
use sc_host::jobs::Limits;
use sc_host::server::{Server, Settings, asked_to_stop};
use sc_host::{DbError, clock, record, uploads};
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

/// Runs the host until it is asked to stop.
pub fn run(data: &Path) -> Result<Answer, AccountError> {
    let bad = |e: String| AccountError::Bad(e);
    let at: SocketAddr = var("SC_HOST_LISTEN")
        .unwrap_or(format!("127.0.0.1:{}", sc::host::PORT))
        .parse()
        .map_err(|_| {
            bad("SC_HOST_LISTEN must be an address and port, like 127.0.0.1:7420".into())
        })?;
    let mut set = Settings::new(need("SC_HOST_CERT")?.into(), need("SC_HOST_KEY")?.into());
    set.client_ca = var("SC_HOST_CLIENT_CA").map(PathBuf::from);
    set.floor = number("SC_HOST_FREE_GB", 2)?.saturating_mul(1_000_000_000);
    set.drain = Duration::from_secs(number("SC_HOST_STOP_SECONDS", 30)?);
    // Out of file handles, the host could not even look after its disk.
    let files = 2 * set.places.all + 1000;
    if let Some(n) = open_files().filter(|n| *n < files) {
        say(&format!(
            "only {n} files may be open at once, and {} connections need {files}: raise it (`ulimit -n 4096`)",
            set.places.all
        ));
    }
    let dir = DataDir::open(data, Use::Host)?;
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
    rt.block_on(async {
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

/// Asks a running host. The token comes from `SC_TOKEN`, never an argument:
/// other users of a machine can read those.
pub fn ask(what: Question, host: &str, ca: PathBuf) -> Result<Answer, AccountError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(DbError::from)?;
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
    rt.block_on(async {
        let bad = |e: sc::host::HostError| AccountError::Missing(format!("answer: {e}"));
        let mut c = Client::connect(&at, var("SC_TOKEN")).await.map_err(bad)?;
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
