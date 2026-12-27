//! The network side: `sc/1` frames over TLS 1.3 ([`sc::transport`]), nothing
//! else. Every connection has a place, a time limit at every step and a share
//! of a fixed amount of memory; every request passes [`Conn::may`].

use crate::accounts::{self, AccountError, Permission, SignedIn, Token, Verdict, Who};
use crate::clock;
use crate::db::Db;
use crate::dir::{DataDir, free_space};
use crate::error::DbError;
use crate::gate::{Gate, Pass, Places};
use crate::jobs::{self, Limits, Workers};
use crate::limits::{Cost, Key, Limiter, Rates, place_name, places};
use crate::record::{self, Floods, Line, Outcome};
use crate::uploads::{self, Announced};
use sc::packet::{Frame, Header, Kind};
use sc::sync::{
    self, Ask, Fault, FaultKind, Hello, PROTOCOL, Ready, Repositories, Signed, Welcome,
};
use sc::transport::{self, Framed, TransportError};
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::timeout;

/// How the host listens and what it allows. Times and sizes have defaults;
/// addresses and files come from the environment (docs/host.md).
#[derive(Debug, Clone)]
pub struct Settings {
    /// Certificate chain, PEM.
    pub cert: PathBuf,
    /// Its private key, PEM, readable by the host's user only.
    pub key: PathBuf,
    /// With this, clients also need a certificate signed by this CA.
    pub client_ca: Option<PathBuf>,
    /// Connections.
    pub places: Places,
    /// How much each may ask for.
    pub rates: Rates,
    /// Memory for the messages of all connections together, in bytes.
    pub memory: usize,
    /// Time for the TLS handshake, and then for the first message. Who has not
    /// signed in is let go after six times that, whatever they ask for.
    pub greet: Duration,
    /// Time a signed-in client may be silent between requests.
    pub idle: Duration,
    /// Time for one message to come in or go out.
    pub message: Duration,
    /// Time for a request with all its messages.
    pub request: Duration,
    /// Free disk space below which the host is not ready and takes no uploads.
    pub floor: u64,
    /// Time running requests and jobs get when the host stops.
    pub drain: Duration,
    /// How often the certificate files are looked at for a change.
    pub reload: Duration,
    /// When an agent run is given up.
    pub runs: crate::runs::Waits,
}

impl Settings {
    /// The usual ones for a certificate and its key.
    pub fn new(cert: PathBuf, key: PathBuf) -> Settings {
        Settings {
            cert,
            key,
            client_ca: None,
            places: Places::default(),
            rates: Rates::default(),
            memory: 256 << 20,
            greet: Duration::from_secs(10),
            idle: Duration::from_secs(120),
            message: Duration::from_secs(60),
            request: Duration::from_secs(3600),
            floor: 2 << 30,
            drain: Duration::from_secs(30),
            reload: Duration::from_secs(30),
            runs: crate::runs::Waits::default(),
        }
    }
}

/// Where the host's own lines go. They hold our words, names and numbers,
/// never a token or a stranger's text.
pub type Log = dyn Fn(&str) + Send + Sync;

/// Addresses the limiter remembers.
const ADDRESSES: usize = 100_000;
/// Largest message before a sign-in, and largest request after it.
const GREETING: usize = 4 << 10;
/// (A message to an agent run's tools, `sync::SAID`, with a backslash before
/// each letter of it.)
const REQUEST: usize = 900 << 10;
const NO_INVITE: &str =
    "this invite does not work: it was used, is too old or was taken back. Ask for a new one";
/// Blocking work (database, disk) at once.
const HANDS: usize = 64;
/// Requests at once that may take memory for all of a repository: a clone of
/// 20,000 commits takes 200 MB while it is worked out, and so does a landing
/// where a commit has 500,000 files.
const LARGE: usize = 2;
/// Of these, how many work for one person with all their agents.
const HANDS_EACH: usize = 16;
/// How often the host looks whether those who are signed in still may be.
const LOOK: Duration = Duration::from_secs(1);
/// A request under way when its token ended may still end well for so long:
/// it may be the one that ended it.
const LAST_WORD: Duration = Duration::from_secs(1);
/// What a new sign-in in place of one costs, in pushes, besides asking for it:
/// nobody needs it twice in a month, and each is written down for good.
const RENEWED: f64 = 19.0;
/// A backlog older than this means the workers do not get on.
const STUCK: i64 = 15 * 60_000;

pub(crate) struct Host {
    pub(crate) dir: Arc<DataDir>,
    pub(crate) db: Arc<Db>,
    pub(crate) workers: Workers,
    pub(crate) jobs: Limits,
    pub(crate) set: Settings,
    pub(crate) log: Box<Log>,
    gate: Arc<Gate>,
    pub(crate) limiter: Limiter,
    floods: Floods,
    pub(crate) memory: Arc<Semaphore>,
    /// Turns for what may read all of a large repository.
    large: Arc<Semaphore>,
    hands: Arc<Semaphore>,
    seats: Arc<Seats>,
    tls: RwLock<Arc<rustls::ServerConfig>>,
    ready: Mutex<Option<(Instant, Ready)>>,
    pub(crate) stopping: watch::Receiver<bool>,
    pub(crate) landers: crate::landing::Landers,
    pub(crate) runs: crate::runs::Runs,
    began: Instant,
    seen: Seen,
}

#[derive(Default)]
struct Seen {
    connections: AtomicU64,
    turned_away: AtomicU64,
    requests: AtomicU64,
    faults: AtomicU64,
}

/// Who is signed in: what the connections of one person share, and how each
/// token's connections hear that it ended.
#[derive(Default)]
struct Seats {
    persons: Mutex<HashMap<i64, Weak<Share>>>,
    tokens: Mutex<HashMap<SignedIn, (usize, watch::Sender<bool>)>>,
}

/// One connection that is signed in.
struct Seat {
    all: Arc<Seats>,
    token: SignedIn,
    over: watch::Receiver<bool>,
    payer: Arc<Payer>,
}

/// See [`Host::turn`].
pub(crate) struct Turn {
    _all: (Option<OwnedSemaphorePermit>, OwnedSemaphorePermit),
}

/// What one person with all their agents has of the host at once.
struct Share {
    hands: Arc<Semaphore>,
    /// One of the turns for what is large, so that nobody has them all.
    large: Arc<Semaphore>,
}

/// On whose account the host works.
struct Payer {
    share: Arc<Share>,
    keys: [Key; 2],
}

tokio::task_local! {
    /// Who asked for the work that a task has done, if they are signed in.
    static PAYER: Option<Arc<Payer>>;
}

impl Seats {
    fn take(self: &Arc<Seats>, w: &Who) -> Seat {
        let mut persons = self.persons.lock().unwrap_or_else(PoisonError::into_inner);
        let share = persons.get(&w.person).and_then(Weak::upgrade);
        let share = share.unwrap_or_else(|| {
            persons.retain(|_, h| h.strong_count() > 0);
            let new = Arc::new(Share {
                hands: Arc::new(Semaphore::new(HANDS_EACH)),
                large: Arc::new(Semaphore::new(1)),
            });
            persons.insert(w.person, Arc::downgrade(&new));
            new
        });
        drop(persons);
        let mut tokens = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
        let one = tokens
            .entry(w.signed_in())
            .or_insert_with(|| (0, watch::channel(false).0));
        one.0 += 1;
        Seat {
            all: self.clone(),
            token: w.signed_in(),
            over: one.1.subscribe(),
            payer: Arc::new(Payer {
                share,
                keys: [Key::Token(w.token), Key::Person(w.person)],
            }),
        }
    }

    /// The tokens somebody is signed in with.
    fn tokens(&self) -> Vec<SignedIn> {
        let all = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
        all.keys().copied().collect()
    }

    fn end(&self, token: SignedIn) {
        let all = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, over)) = all.get(&token) {
            over.send_replace(true);
        }
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut all = self
            .all
            .tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(one) = all.get_mut(&self.token) {
            one.0 -= 1;
            if one.0 == 0 {
                all.remove(&self.token);
            }
        }
    }
}

/// Ends when the token of `seat` did, if there is one.
async fn ended(over: Option<watch::Receiver<bool>>) {
    if let Some(mut over) = over
        && over.wait_for(|o| *o).await.is_ok()
    {
        return;
    }
    std::future::pending().await
}

/// Ends at that time, if there is one.
async fn at(time: Option<tokio::time::Instant>) {
    match time {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

/// A running host.
pub struct Server {
    host: Arc<Host>,
    stop: watch::Sender<bool>,
    listener: TcpListener,
    /// Of the certificate that was read.
    stamps: Vec<Option<SystemTime>>,
}

/// Why the host does not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The database or data directory.
    #[error(transparent)]
    Db(#[from] DbError),
    /// Certificate, key or CA.
    #[error("certificate: {0}")]
    Tls(#[from] TransportError),
    /// The address, or another file error.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// A setting that would leave a door open.
    #[error("{0}")]
    Unsafe(String),
}

fn load_tls(s: &Settings) -> Result<Arc<rustls::ServerConfig>, StartError> {
    let m = std::fs::metadata(&s.key)?;
    crate::dir::only_owner(&s.key, &m)?;
    let ca = match &s.client_ca {
        Some(p) => Some(transport::roots(&transport::load_certs(p)?)?),
        None => None,
    };
    Ok(transport::server_config(
        transport::load_certs(&s.cert)?,
        transport::load_key(&s.key)?,
        ca,
    )?)
}

/// When the certificate files last changed, to know when to read them again.
fn stamps(s: &Settings) -> Vec<Option<SystemTime>> {
    [Some(&s.cert), Some(&s.key), s.client_ca.as_ref()]
        .into_iter()
        .flatten()
        .map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
        .collect()
}

fn check(s: &Settings) -> Result<(), StartError> {
    let p = &s.places;
    let bad = if p.reserved >= p.all || p.each_stranger == 0 {
        Some("at least one connection must be open to strangers, or nobody new can sign in")
    } else if [p.people(), p.door, p.each_known, p.each_person].contains(&0) {
        Some("no connection is left for people who sign in")
    } else if s.memory < 2 * sc::packet::MAX_PAYLOAD {
        Some("the memory for messages must hold at least two of the largest")
    } else if [s.greet, s.idle, s.message, s.request]
        .iter()
        .any(Duration::is_zero)
    {
        Some("a time limit of zero lets nobody in")
    } else if crate::dir::repository_around(&std::fs::canonicalize(&s.key)?).is_some() {
        Some(
            "the private key is inside a repository: move it out, and make a new one if it was ever committed",
        )
    } else {
        None
    };
    bad.map_or(Ok(()), |b| Err(StartError::Unsafe(b.into())))
}

impl Server {
    /// Checks the settings, opens the certificate, and listens on `at`. The
    /// database must be open and `workers` running.
    pub async fn bind(
        dir: Arc<DataDir>,
        db: Arc<Db>,
        (workers, jobs): (Workers, Limits),
        at: SocketAddr,
        set: Settings,
        log: Box<Log>,
    ) -> Result<Server, StartError> {
        check(&set)?;
        // First: what changes while it is read is read again.
        let stamps = stamps(&set);
        let tls = RwLock::new(load_tls(&set)?);
        let listener = TcpListener::bind(at).await?;
        let (stop, stopping) = watch::channel(false);
        let host = Host {
            gate: Gate::new(set.places.clone()),
            limiter: Limiter::new(set.rates.clone(), ADDRESSES),
            floods: Floods::default(),
            memory: Arc::new(Semaphore::new(set.memory)),
            large: Arc::new(Semaphore::new(LARGE)),
            hands: Arc::new(Semaphore::new(HANDS)),
            seats: Arc::default(),
            tls,
            ready: Mutex::new(None),
            stopping,
            landers: Default::default(),
            runs: Default::default(),
            began: Instant::now(),
            seen: Seen::default(),
            dir,
            db,
            workers,
            jobs,
            set,
            log,
        };
        Ok(Server {
            host: Arc::new(host),
            stop,
            listener,
            stamps,
        })
    }

    /// The address it listens on.
    pub fn address(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Serves until `until` ends, then stops: no new connections, a while for
    /// what runs, jobs given back, the database closed.
    pub async fn run(self, until: impl Future<Output = ()>) -> Result<(), DbError> {
        let h = self.host;
        h.act("host.start", Outcome::Done, None).await?;
        (h.log)("ready");
        let care = tokio::spawn(h.clone().care(self.stamps));
        let look = tokio::spawn(h.clone().look());
        let mut until = std::pin::pin!(until);
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                () = &mut until => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                got = self.listener.accept() => match got {
                    Ok((tcp, from)) => match h.clone().admit(tcp, from.ip()) {
                        Some(f) => drop(tasks.spawn(f)),
                        None => { h.seen.turned_away.fetch_add(1, Relaxed); }
                    },
                    // Out of file handles, usually: a pause lets some close.
                    Err(e) => {
                        (h.log)(&format!("cannot take connections: {:?}", e.kind()));
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
            }
        }
        drop(self.listener);
        (h.log)("stopping");
        let _ = self.stop.send(true);
        let began = Instant::now();
        let all = async { while tasks.join_next().await.is_some() {} };
        if timeout(h.set.drain, all).await.is_err() {
            (h.log)(&format!("{} connections did not end in time", tasks.len()));
        }
        tasks.shutdown().await;
        care.abort();
        look.abort();
        let left = h
            .set
            .drain
            .saturating_sub(began.elapsed())
            .max(Duration::from_secs(1));
        h.write_floods(true).await;
        let h2 = h.clone();
        let given_back = tokio::task::spawn_blocking(move || h2.workers.stop(left)).await;
        h.act("host.stop", Outcome::Done, None).await?;
        (h.log)(&format!(
            "stopped; {} jobs did not end in time",
            given_back.unwrap_or(0)
        ));
        let h2 = h.clone();
        tokio::task::spawn_blocking(move || h2.db.close())
            .await
            .unwrap_or(Err(DbError::Crashed("closing")))
    }
}

/// A connection after its handshake.
pub(crate) type Tls = Framed<tokio_rustls::server::TlsStream<TcpStream>>;

/// Why a request or the whole connection does not go on.
pub(crate) enum Bye {
    /// This request is refused; the next one may be fine.
    No(u32, Fault),
    /// Said before the connection ends: what follows could not be understood.
    Last(u32, Fault),
    /// Ends without a word.
    Silent,
}

impl From<TransportError> for Bye {
    fn from(e: TransportError) -> Bye {
        match e {
            // The other side does not speak our language: say so once.
            TransportError::Packet(_) => {
                Bye::Last(0, Fault::new(FaultKind::BadRequest, "not an sc/1 message"))
            }
            _ => Bye::Silent,
        }
    }
}

fn fault_of(e: &DbError) -> Fault {
    match e {
        DbError::Busy { retry_after } => Fault {
            retry_ms: u64::try_from(retry_after.as_millis()).ok(),
            ..Fault::new(FaultKind::Busy, "the host is busy; try again soon")
        },
        DbError::TooLate | DbError::NotSaved(_) | DbError::TooSlow(_) => Fault {
            retry_ms: Some(1000),
            ..Fault::new(FaultKind::Busy, "the host is busy; try again soon")
        },
        DbError::Closed => Fault::new(
            FaultKind::Stopping,
            "the host is stopping; try again in a minute",
        ),
        DbError::Reused => Fault::new(
            FaultKind::BadRequest,
            "this request id was used for another request",
        ),
        DbError::Full => Fault::new(
            FaultKind::Refused,
            "the host has no room left: tell who runs it",
        ),
        // Its own words may name files or tables of the host.
        _ => Fault::new(
            FaultKind::Internal,
            "something failed inside the host; who runs it can see what",
        ),
    }
}

impl Host {
    /// Runs blocking work off the threads that serve the network, only so
    /// much at once, and less for one person. How long it takes counts
    /// against whoever asked for it.
    pub(crate) async fn blocking<T: Send + 'static>(
        self: &Arc<Host>,
        f: impl FnOnce(&Host) -> Result<T, DbError> + Send + 'static,
    ) -> Result<T, DbError> {
        let payer = PAYER.try_with(Clone::clone).ok().flatten();
        // Theirs first: who waits for it takes none from others.
        let own = match &payer {
            Some(p) => Some(p.share.hands.clone().acquire_owned().await),
            None => None,
        };
        let Ok(hand) = self.hands.clone().acquire_owned().await else {
            return Err(DbError::Closed);
        };
        let h = self.clone();
        tokio::task::spawn_blocking(move || {
            let _hands = (own, hand);
            let began = Instant::now();
            let done = f(&h);
            if let Some(p) = payer {
                let took = began.elapsed().as_secs_f64();
                let costs = p.keys.map(|k| (k, Cost::Time, took));
                h.limiter.charge(Instant::now(), &costs);
            }
            done
        })
        .await
        .unwrap_or(Err(DbError::Crashed("a request")))
    }

    /// A turn for what may take much memory, of which each person has one.
    pub(crate) async fn turn(&self) -> Option<Turn> {
        let own = match PAYER.try_with(Clone::clone).ok().flatten() {
            Some(p) => Some(p.share.large.clone().acquire_owned().await.ok()?),
            None => None,
        };
        let one = self.large.clone().acquire_owned().await.ok()?;
        Some(Turn { _all: (own, one) })
    }

    async fn act(
        self: &Arc<Host>,
        what: &'static str,
        how: Outcome,
        note: Option<String>,
    ) -> Result<(), DbError> {
        self.blocking(move |h| {
            h.db.write("record", WAIT, move |tx| {
                let l = Line {
                    what,
                    who: "(host)".into(),
                    note,
                    ..Line::default()
                };
                record::add(tx, &l, how, None, 1).map(|_| ())
            })
        })
        .await
    }

    /// Counts something a stranger or a busy client can do thousands of times
    /// and records it as a line a minute.
    async fn flood(self: &Arc<Host>, what: &'static str, who: String, from: String) {
        let key = format!("{who} {from}");
        let Some(times) = self.floods.count(what, &key, Instant::now()) else {
            return;
        };
        // The host's own work: on their account it would come after the wait
        // that they are told, and make that too short.
        let write = self.write_flood(what, who, Some(from), times);
        PAYER.scope(None, write).await;
    }

    async fn write_flood(
        self: &Arc<Host>,
        what: &'static str,
        who: String,
        address: Option<String>,
        times: i64,
    ) {
        let _ = self
            .blocking(move |h| {
                h.db.write("record flood", WAIT, move |tx| {
                    let l = Line {
                        what,
                        who,
                        address,
                        ..Line::default()
                    };
                    record::add(tx, &l, Outcome::Refused, None, times).map(|_| ())
                })
            })
            .await;
    }

    async fn write_floods(self: &Arc<Host>, all: bool) {
        for (what, key, times) in self.floods.rest(Instant::now(), all) {
            self.write_flood(what, key, None, times).await;
        }
    }

    /// Regular care: a changed certificate, and floods not yet written down.
    /// `have` belongs to the certificate in use.
    async fn care(self: Arc<Host>, mut have: Vec<Option<SystemTime>>) {
        let mut hung = 0;
        let mut tidied: Option<Instant> = None;
        loop {
            tokio::time::sleep(self.set.reload).await;
            let before = std::mem::replace(&mut hung, self.workers.hung());
            if hung > before {
                (self.log)(&format!(
                    "{hung} jobs hang; their repositories take no changes until a restart"
                ));
            }
            let now = stamps(&self.set);
            if now != have {
                match load_tls(&self.set) {
                    Ok(new) => {
                        *self.tls.write().unwrap_or_else(PoisonError::into_inner) = new;
                        have = now;
                        (self.log)("new certificate in use");
                    }
                    // Half written, perhaps. The old one goes on.
                    Err(_) => {
                        (self.log)("the changed certificate cannot be used; the old one stays")
                    }
                }
            }
            self.write_floods(false).await;
            if tidied.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600)) {
                tidied = Some(Instant::now());
                self.tidy().await;
            }
            let swept = self.blocking(|h| {
                let there = uploads::directories(&h.dir)?;
                let l = h.jobs.clone();
                h.db.write("sweep uploads", WAIT, move |tx| {
                    uploads::sweep(tx, &l, &there)
                })
            });
            if let Err(e) = swept.await {
                (self.log)(&format!("cleaning up uploads failed: {e}"));
            }
        }
    }

    /// Removes sign-ins that are over for long, one account at a time, and the
    /// transcripts of runs.
    async fn tidy(self: &Arc<Host>) {
        let all = self.blocking(|h| h.db.read("untidy", accounts::untidy));
        for a in all.await.unwrap_or_default() {
            let done = self.blocking(move |h| {
                h.db.write("tidy sign-ins", WAIT, move |tx| accounts::tidy(tx, a))
            });
            if let Err(e) = done.await {
                (self.log)(&format!("cleaning up sign-ins failed: {e}"));
                return;
            }
        }
        let done = self.blocking(|h| {
            h.db.write("forget transcripts", WAIT, crate::runs::forget_notes)
        });
        if let Err(e) = done.await {
            (self.log)(&format!("cleaning up transcripts failed: {e}"));
        }
    }

    /// Whoever was switched off or whose token was ended is out at once: also
    /// one who asks for nothing, or for something that asks for no right.
    async fn look(self: Arc<Host>) {
        loop {
            tokio::time::sleep(LOOK).await;
            if let Err(e) = self.blocking(Host::end_runs).await {
                (self.log)(&format!("looking after the agent runs failed: {e}"));
            }
            let all = self.seats.tokens();
            if all.is_empty() {
                continue;
            }
            let over = self.blocking(move |h| h.db.read("look", |v| accounts::over(v, &all)));
            // If the database did not answer, the next look is soon; and each
            // request asks for itself.
            for t in over.await.unwrap_or_default() {
                self.seats.end(t);
            }
        }
    }

    /// Finds a place for a connection before anything is spent on it.
    fn admit(
        self: Arc<Host>,
        tcp: TcpStream,
        ip: IpAddr,
    ) -> Option<impl Future<Output = ()> + Send + 'static> {
        let pass = self.gate.enter(ip, &self.limiter, Instant::now())?;
        self.seen.connections.fetch_add(1, Relaxed);
        Some(async move {
            let tls = self
                .tls
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let greet = self.set.greet;
            let Ok(Ok(io)) = timeout(greet, transport::accept(tcp, tls)).await else {
                return;
            };
            let c = Conn {
                h: self,
                io,
                ip,
                pass,
                who: None,
                seat: None,
            };
            c.serve().await;
        })
    }

    /// Whether the host can really work: a row written and read back, room on
    /// the disk, a queue that moves. Looked at once a second at most, since
    /// anyone may ask.
    async fn ready(self: &Arc<Host>) -> Ready {
        let cached = || {
            let c = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
            c.as_ref()
                .filter(|(t, _)| t.elapsed() < Duration::from_secs(1))
                .map(|c| c.1.clone())
        };
        if let Some(r) = cached() {
            return r;
        }
        let looked = self
            .blocking(|h| {
                let mut not = Vec::new();
                let now = clock::now_ms();
                let short = Duration::from_secs(5);
                let wrote = h.db.write("ready", short, move |tx| {
                    tx.run("INSERT INTO ready (id, at) VALUES (1, ?1) ON CONFLICT (id) DO UPDATE SET at = excluded.at", [now])
                });
                let read = h.db.read("ready", |v| {
                    Ok::<_, DbError>((
                        v.one("SELECT at FROM ready WHERE id = 1", [], |r| r.get::<_, i64>(0))?,
                        jobs::counts(v)?,
                    ))
                });
                match (wrote, read) {
                    (Ok(_), Ok((Some(at), c))) if at >= now => {
                        if c.oldest_ms > STUCK {
                            not.push("jobs".to_string());
                        }
                    }
                    _ => not.push("database".into()),
                }
                if free_space(h.dir.root()).map_or(true, |f| f < h.set.floor) {
                    not.push("disk".into());
                }
                Ok(Ready { ready: not.is_empty(), not })
            })
            .await;
        let mut r = looked.unwrap_or_else(|_| Ready {
            ready: false,
            not: vec!["database".into()],
        });
        if *self.stopping.borrow() {
            r = Ready {
                ready: false,
                not: vec!["stopping".into()],
            };
        }
        *self.ready.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((Instant::now(), r.clone()));
        r
    }

    fn numbers(&self) -> Result<serde_json::Value, DbError> {
        let (all, strangers) = self.gate.count();
        let s = &self.seen;
        Ok(json!({
            "up_seconds": self.began.elapsed().as_secs(),
            "connections": all,
            "strangers": strangers,
            "connections_so_far": s.connections.load(Relaxed),
            "turned_away": s.turned_away.load(Relaxed),
            "requests": s.requests.load(Relaxed),
            "faults": s.faults.load(Relaxed),
            "message_memory_free": self.memory.available_permits(),
            "limit_buckets": self.limiter.len(),
            "free_bytes": free_space(self.dir.root())?,
            "database": self.db.status(),
            "jobs": self.db.read("numbers", jobs::counts)?,
            "jobs_that_hang": self.workers.hung(),
            "whole_backup_at": crate::whole::own(&self.dir)?.and_then(|o| o.at),
        }))
    }
}

pub(crate) const WAIT: Duration = Duration::from_secs(10);
/// How much of what is still on its way is read, and forgotten, after the last
/// word on a connection. With something unread the word may never arrive.
const HEARD: u64 = 16 << 20;
const HEARD_STRANGER: u64 = 64 << 10;

pub(crate) struct Conn {
    pub(crate) h: Arc<Host>,
    pub(crate) io: Tls,
    pub(crate) ip: IpAddr,
    pass: Pass,
    who: Option<Who>,
    seat: Option<Seat>,
}

impl Conn {
    async fn serve(mut self) {
        let mut stopping = self.h.stopping.clone();
        if let Err(bye) = self.talk(&mut stopping).await {
            let mut most = 0;
            if let Bye::No(stream, fault) | Bye::Last(stream, fault) = bye {
                let _ = self.fault(stream, &fault).await;
                // Someone may be in the middle of sending something large.
                most = if self.who.is_some() {
                    HEARD
                } else {
                    HEARD_STRANGER
                };
            }
            let _ = timeout(Duration::from_secs(2), self.io.part(most)).await;
        }
    }

    async fn talk(&mut self, stopping: &mut watch::Receiver<bool>) -> Result<(), Bye> {
        self.greet().await?;
        // Whoever asks for something now and then would keep a stranger's place
        // for ever, and there are few.
        let begun = tokio::time::Instant::now();
        let stranger = self.who.is_none().then_some(begun + self.h.set.greet * 6);
        let (over, payer) = self
            .seat
            .as_ref()
            .map(|s| (s.over.clone(), s.payer.clone()))
            .unzip();
        loop {
            self.io.set_idle_timeout(if self.who.is_some() {
                self.h.set.idle
            } else {
                self.h.set.greet
            });
            let head = tokio::select! {
                // Only between requests: one that runs gets its time to end.
                _ = stopping.wait_for(|s| *s) => {
                    let f = Fault::new(FaultKind::Stopping, "the host is stopping; try again in a minute");
                    return Err(Bye::Last(0, f));
                }
                () = ended(over.clone()) => return Err(self.out(0)),
                () = at(stranger) => return Err(Bye::Silent),
                h = self.io.recv_header() => h?,
            };
            let Some(head) = head else { return Ok(()) };
            let limit = self.h.set.request;
            let done = {
                let all = PAYER.scope(payer.clone(), timeout(limit, self.request(head)));
                let mut all = std::pin::pin!(all);
                tokio::select! {
                    r = &mut all => Some(r),
                    () = ended(over.clone()) => timeout(LAST_WORD, all).await.ok(),
                }
            };
            let Some(done) = done else {
                return Err(self.out(head.stream));
            };
            match done {
                Ok(Err(Bye::No(stream, f))) if f.kind != FaultKind::SignIn => {
                    self.fault(stream, &f).await?;
                }
                Ok(r) => r?,
                Err(_) => {
                    let f = Fault::new(FaultKind::TooMuch, "this request took too long");
                    return Err(Bye::Last(head.stream, f));
                }
            }
        }
    }

    async fn fault(&mut self, stream: u32, f: &Fault) -> Result<(), Bye> {
        self.h.seen.faults.fetch_add(1, Relaxed);
        self.say(Kind::Error, stream, f).await
    }

    /// Takes in one message, once there is memory for one of its size. Keep
    /// the permit as long as the message.
    pub(crate) async fn message(
        &mut self,
        head: Header,
        most: usize,
    ) -> Result<(Frame, OwnedSemaphorePermit), Bye> {
        if head.len > most {
            let f = Fault::new(FaultKind::BadRequest, "this message is too long");
            return Err(Bye::Last(head.stream, f));
        }
        let n = u32::try_from(head.len).unwrap_or(u32::MAX);
        let limit = self.h.set.message;
        let room = self.h.memory.clone().acquire_many_owned(n);
        let Ok(Ok(room)) = timeout(limit, room).await else {
            let f = Fault {
                retry_ms: Some(5000),
                ..Fault::new(FaultKind::Busy, "the host is busy; try again soon")
            };
            return Err(Bye::Last(head.stream, f));
        };
        self.io.set_idle_timeout(limit);
        Ok((self.io.recv_payload(head).await?, room))
    }

    /// Sends one message. A client that does not read it in time is let go:
    /// what waits for it takes memory.
    pub(crate) async fn say<T: Serialize>(
        &mut self,
        kind: Kind,
        stream: u32,
        v: &T,
    ) -> Result<(), Bye> {
        let all = serde_json::to_vec(v).map_err(|_| Bye::Silent)?;
        let mut parts = all.chunks(sc::packet::MAX_PAYLOAD).peekable();
        while let Some(part) = parts.next() {
            // One too long for a frame goes in several.
            let kind = if parts.peek().is_some() {
                Kind::More
            } else {
                kind
            };
            let f = Frame::new(kind, stream, part.to_vec()).map_err(|_| Bye::Silent)?;
            match timeout(self.h.set.message, self.io.send(&f)).await {
                Ok(Ok(())) => {}
                _ => return Err(Bye::Silent),
            }
        }
        Ok(())
    }

    async fn greet(&mut self) -> Result<(), Bye> {
        let greet = self.h.set.greet;
        self.io.set_idle_timeout(greet);
        let late = |_| Bye::Silent;
        let hello = timeout(greet, async {
            let Some(head) = self.io.recv_header().await? else {
                return Err(Bye::Silent);
            };
            if head.len > GREETING {
                return Err(Bye::Last(
                    0,
                    Fault::new(FaultKind::BadRequest, "this message is too long"),
                ));
            }
            Ok(self.io.recv_payload(head).await?)
        })
        .await
        .map_err(late)??;
        let hello: Hello = Some(&hello)
            .filter(|f| f.kind == Kind::Hello)
            .and_then(sync::read)
            .ok_or_else(|| Bye::Last(0, Fault::new(FaultKind::BadRequest, "say hello first")))?;
        if hello.protocol != PROTOCOL {
            let f = format!(
                "this host speaks version {PROTOCOL}, not {}: use a matching sc",
                hello.protocol
            );
            return Err(Bye::Last(0, Fault::new(FaultKind::BadRequest, f)));
        }
        if let Some(text) = hello.token {
            self.sign_in(text).await?;
        }
        let who = self.who.as_ref().map(|w| w.name.clone());
        let expires = self.who.as_ref().map(|w| w.expires);
        let renews = self.who.as_ref().and_then(Who::renews);
        self.say(
            Kind::Hello,
            0,
            &Welcome {
                protocol: PROTOCOL,
                who,
                expires,
                renews,
            },
        )
        .await
    }

    /// Every bad token gets the same answer. A good one always works: what
    /// others at this address got wrong only slows down more wrong ones.
    async fn sign_in(&mut self, text: String) -> Result<(), Bye> {
        let found = match Token::parse(&text) {
            Some(t) => self
                .h
                .blocking(move |h| {
                    let who = h.db.read("sign in", |v| match accounts::sign_in(v, &t)? {
                        Some(w) => Ok(Some(w)),
                        None => crate::runs::by_pass(v, &t),
                    })?;
                    if let Some(w) = who.as_ref().filter(|w| w.due()) {
                        let id = w.token;
                        // Only for people to look at; a full queue skips it.
                        let _ =
                            h.db.write("token used", WAIT, move |tx| accounts::used(tx, id));
                    }
                    Ok(who)
                })
                .await
                .map_err(|e| self.failed(0, &e))?,
            None => None,
        };
        if let Some(w) = found {
            if !self.pass.welcome(w.person, Instant::now()) {
                let f = Fault {
                    retry_ms: Some(5000),
                    ..Fault::new(
                        FaultKind::TooMuch,
                        "you or everyone together have too many connections open here: close some or wait",
                    )
                };
                return Err(Bye::Last(0, f));
            }
            self.seat = Some(self.h.seats.take(&w));
            self.who = Some(w);
            return Ok(());
        }
        Err(self
            .wrong(
                0,
                "this token does not work here: it is wrong, expired or revoked",
            )
            .await)
    }

    /// Counts a wrong token or code against this address, and answers it.
    async fn wrong(&self, stream: u32, text: &str) -> Bye {
        let wants: Vec<_> = places(self.ip)
            .into_iter()
            .flatten()
            .map(|k| (k, Cost::Failures, 1.0))
            .collect();
        let wait = self.h.limiter.take(Instant::now(), &wants).err();
        self.h
            .flood("sign-in", "(unknown)".into(), place_name(self.ip))
            .await;
        let f = Fault {
            retry_ms: wait.and_then(|w| u64::try_from(w.as_millis()).ok()),
            ..Fault::new(FaultKind::SignIn, text)
        };
        if wait.is_some() {
            // Guessing gets slow, and holds one of the few places for strangers.
            tokio::time::sleep(Duration::from_secs(2).min(self.h.set.greet)).await;
        }
        Bye::Last(stream, f)
    }

    /// Exchanges an invite for a token (docs/host.md, "Joining").
    async fn join(
        &self,
        s: u32,
        code: &str,
        token: &str,
        label: Option<String>,
    ) -> Result<Signed, Bye> {
        let (Some(code), Some(new)) = (Token::parse(code), Token::parse(token)) else {
            return Err(self.wrong(s, NO_INVITE).await);
        };
        let from = place_name(self.ip);
        let done = self
            .h
            .blocking(move |h| {
                Ok(h.db.write("join", WAIT, move |tx| {
                    accounts::join(tx, &code, &new, label.as_deref(), &from)
                }))
            })
            .await;
        match done {
            Ok(Ok(Some(w))) => Ok(Signed {
                who: w.name,
                expires: w.expires,
            }),
            Ok(Ok(None)) => Err(self.wrong(s, NO_INVITE).await),
            Ok(Err(e)) => Err(self.said(s, e)),
            Err(e) => Err(self.failed(s, &e)),
        }
    }

    /// What of an account's trouble its owner may hear.
    fn said(&self, s: u32, e: AccountError) -> Bye {
        match e {
            AccountError::Db(e) => self.failed(s, &e),
            e => Bye::No(s, Fault::new(FaultKind::Refused, e.to_string())),
        }
    }

    /// The sign-ins of whoever asks. Read, so that it never stands in the line
    /// of those who change something.
    async fn own_tokens(&self, s: u32) -> Result<Vec<sync::TokenLine>, Bye> {
        let token = self.still(s, Who::for_themselves).await?.token;
        let look = move |h: &Host| {
            h.db.read("own tokens", |v| {
                let w = accounts::still(v, token)?;
                w.map(|w| accounts::own_tokens(v, &w)).transpose()
            })
        };
        let all = self.h.blocking(look).await;
        all.map_err(|e| self.failed(s, &e))?
            .ok_or_else(|| self.over(s))
    }

    /// Work on their own tokens, for a person who is signed in as such: not
    /// for an agent, and not with a token that was limited on purpose.
    async fn tokens<T: Send + 'static>(
        &self,
        s: u32,
        f: impl FnOnce(&crate::db::Tx<'_>, &Who, &str) -> Result<T, AccountError> + Send + 'static,
    ) -> Result<T, Bye> {
        let token = self.still(s, Who::for_themselves).await?.token;
        let from = place_name(self.ip);
        let done = self
            .h
            .blocking(move |h| {
                // Asked again where nothing can come between: the token may
                // have been ended since.
                Ok(h.db.write("tokens", WAIT, move |tx| {
                    let w = accounts::still(tx, token)?.filter(Who::for_themselves);
                    w.map(|w| f(tx, &w, &from)).transpose()
                }))
            })
            .await;
        match done {
            Ok(Ok(Some(t))) => Ok(t),
            Ok(Ok(None)) => Err(self.over(s)),
            Ok(Err(e)) => Err(self.said(s, e)),
            Err(e) => Err(self.failed(s, &e)),
        }
    }

    fn over(&self, s: u32) -> Bye {
        let f = Fault::new(FaultKind::SignIn, "this token does not work any more");
        Bye::No(s, f)
    }

    /// [`Conn::over`], when the client did not ask, or waits no longer.
    fn out(&self, s: u32) -> Bye {
        match self.over(s) {
            Bye::No(s, f) => Bye::Last(s, f),
            bye => bye,
        }
    }

    /// Tells the log what failed inside, and the client only that it did.
    pub(crate) fn failed(&self, stream: u32, e: &DbError) -> Bye {
        let f = fault_of(e);
        if f.kind == FaultKind::Internal {
            (self.h.log)(&format!("a request failed: {e}"));
        }
        Bye::No(stream, f)
    }

    /// The one gate every request about a repository goes through.
    pub(crate) async fn may(
        &self,
        stream: u32,
        repository: &str,
        need: Permission,
    ) -> Result<(Who, accounts::Place), Bye> {
        let no = |kind, text: &str| Err(Bye::No(stream, Fault::new(kind, text)));
        let Some(w) = &self.who else {
            return no(FaultKind::SignIn, "sign in first");
        };
        let (token, name) = (w.signed_in(), repository.to_string());
        let v = self
            .h
            .blocking(move |h| h.db.read("may", |v| accounts::allow(v, token, &name, need)))
            .await
            .map_err(|e| self.failed(stream, &e))?;
        match v {
            Verdict::Yes(w, p) => Ok((w, p)),
            Verdict::SignInAgain => no(FaultKind::SignIn, "this token does not work any more"),
            Verdict::No(w) => {
                self.h.flood("request", w.name, place_name(self.ip)).await;
                no(
                    FaultKind::NotAllowed,
                    "you may not do this here: ask who runs the host",
                )
            }
            Verdict::Unknown(_) => no(
                FaultKind::Unknown,
                "there is no such repository, or you may not see it",
            ),
        }
    }

    async fn request(&mut self, head: Header) -> Result<(), Bye> {
        self.h.seen.requests.fetch_add(1, Relaxed);
        let most = if self.who.is_some() {
            REQUEST
        } else {
            GREETING
        };
        let (f, _room) = self.message(head, most).await?;
        let s = f.stream;
        self.limit(s).await?;
        if f.kind == Kind::Ping {
            let pong = Frame {
                kind: Kind::Pong,
                ..f
            };
            let sent = timeout(self.h.set.message, self.io.send(&pong)).await;
            return sent.map_err(|_| Bye::Silent)?.map_err(Bye::from);
        }
        let Some(ask) = Some(&f)
            .filter(|f| f.kind == Kind::Ask)
            .and_then(sync::read::<Ask>)
        else {
            return Err(Bye::No(
                s,
                Fault::new(
                    FaultKind::BadRequest,
                    "this host does not know this request",
                ),
            ));
        };
        self.in_bounds(s, &ask)?;
        match ask {
            Ask::Health {} => self.say(Kind::Answer, s, &json!({ "ok": true })).await,
            Ask::Ready {} => {
                let r = self.h.ready().await;
                self.say(Kind::Answer, s, &r).await
            }
            Ask::Numbers {} => {
                // Not with a token that was limited to a repository.
                self.still(s, |w| w.host_admin && w.for_themselves())
                    .await?;
                let n = self
                    .h
                    .blocking(Host::numbers)
                    .await
                    .map_err(|e| self.failed(s, &e))?;
                self.say(Kind::Answer, s, &n).await
            }
            Ask::Join { code, token, label } => {
                let done = self.join(s, &code, &token, label).await?;
                self.say(Kind::Answer, s, &done).await
            }
            Ask::Renew { token } => {
                let Some(new) = Token::parse(&token) else {
                    let f = Fault::new(FaultKind::BadRequest, "this is no token");
                    return Err(Bye::No(s, f));
                };
                self.count(s, Cost::Heavy)?;
                let w = self
                    .tokens(s, move |tx, w, from| accounts::renew(tx, w, &new, from))
                    .await?;
                let costs = self.asking().map(|k| (k, Cost::Heavy, RENEWED));
                let costs: Vec<_> = costs.collect();
                self.h.limiter.charge(Instant::now(), &costs);
                let done = Signed {
                    who: w.name,
                    expires: w.expires,
                };
                self.say(Kind::Answer, s, &done).await
            }
            Ask::Tokens {} => {
                let l = self.own_tokens(s).await?;
                self.say(Kind::Answer, s, &l).await
            }
            Ask::Revoke { id } => {
                self.tokens(s, move |tx, w, from| accounts::revoke_own(tx, w, id, from))
                    .await?;
                self.say(Kind::Answer, s, &json!({ "ok": true })).await
            }
            Ask::Refs { repository } => self.refs(s, &repository).await,
            Ask::Locks { repository, after } => self.locks(s, &repository, after).await,
            Ask::LockLog { repository, from } => self.lock_log(s, &repository, from).await,
            Ask::Lock {
                repository,
                paths,
                note,
            } => {
                self.change_locks(s, &repository, move |r, by| {
                    let l = r.take_locks(&paths, &note, by)?;
                    Ok(l.into_iter().map(|l| l.path).collect())
                })
                .await
            }
            Ask::Unlock {
                repository,
                paths,
                reason,
            } => {
                self.change_locks(s, &repository, move |r, by| {
                    r.unlock_files(&paths, by, reason.as_deref())
                })
                .await
            }
            Ask::RemoveBranch {
                repository,
                branch,
                tip,
            } => {
                self.change_branch(s, &repository, branch, crate::transfer::Change::Remove(tip))
                    .await
            }
            Ask::RestoreBranch {
                repository,
                branch,
                at,
            } => {
                self.change_branch(s, &repository, branch, crate::transfer::Change::Restore(at))
                    .await
            }
            ask @ (Ask::Land { .. }
            | Ask::Queue { .. }
            | Ask::QueueEntry { .. }
            | Ask::QueueLog { .. }
            | Ask::QueueAdd { .. }
            | Ask::QueueRemove { .. }
            | Ask::QueueFirst { .. }
            | Ask::QueuePause { .. }
            | Ask::QueueTable { .. }
            | Ask::LanderBeat { .. }
            | Ask::LanderChange { .. }) => self.landing(s, ask).await,
            Ask::Fetch {
                repository,
                have,
                branches,
                sealed,
                also,
            } => {
                self.fetch(s, &repository, have, (branches, sealed), also)
                    .await
            }
            Ask::Push {
                repository,
                id,
                branch,
                tip,
                objects,
                bytes,
                records,
            } => {
                let a = Announced {
                    of: id,
                    branch,
                    tip,
                    objects,
                    bytes,
                    records,
                };
                self.push(s, &repository, a).await
            }
            ask @ (Ask::RunStart { .. }
            | Ask::RunLook { .. }
            | Ask::Runs {}
            | Ask::RunStop { .. }
            | Ask::RunAsk { .. }
            | Ask::RunRead { .. }
            | Ask::RunTake { .. }
            | Ask::RunBegan { .. }
            | Ask::RunWork { .. }
            | Ask::RunNoted { .. }
            | Ask::RunOver { .. }) => self.runs(s, ask).await,
            Ask::Finish { .. } => {
                let f = Fault::new(
                    FaultKind::BadRequest,
                    "no push is under way on this connection",
                );
                Err(Bye::No(s, f))
            }
            Ask::Repositories {} => {
                let w = self.still(s, |_| true).await?;
                let r = self
                    .h
                    .blocking(move |h| {
                        h.db.read("repositories", |v| accounts::visible(v, w.signed_in()))
                    })
                    .await
                    .map_err(|e| self.failed(s, &e))?;
                let repositories = r
                    .into_iter()
                    .map(|(n, p)| (n, p.word().to_string()))
                    .collect();
                self.say(Kind::Answer, s, &Repositories { repositories })
                    .await
            }
        }
    }

    /// A runner can take runs, and the pass of a run is good for fetching its
    /// repository and pushing its branch. Everything else is refused here,
    /// what is added later too, before anything looks at whose rights it has.
    fn in_bounds(&self, s: u32, ask: &Ask) -> Result<(), Bye> {
        let Some(w) = &self.who else { return Ok(()) };
        let fine = match (&w.run, w.runner) {
            (Some(_), _) => match ask {
                Ask::Health {} | Ask::Ready {} | Ask::Refs { .. } => true,
                Ask::Fetch { sealed, .. } => !sealed,
                Ask::Push { branch, .. } => w.run.as_ref().is_some_and(|r| r.branch == *branch),
                _ => false,
            },
            (None, true) => matches!(
                ask,
                Ask::Health {}
                    | Ask::Ready {}
                    | Ask::Renew { .. }
                    | Ask::Tokens {}
                    | Ask::Revoke { .. }
                    | Ask::RunTake { .. }
                    | Ask::RunBegan { .. }
                    | Ask::RunWork { .. }
                    | Ask::RunNoted { .. }
                    | Ask::RunOver { .. }
            ),
            (None, false) => true,
        };
        if fine {
            return Ok(());
        }
        let why = "a runner's sign-in is good for taking runs, and a run's for its own branch: nothing else";
        Err(Bye::No(s, Fault::new(FaultKind::NotAllowed, why)))
    }

    /// Where the client is, for the record.
    pub(crate) fn from(&self) -> String {
        place_name(self.ip)
    }

    /// Counts one request against everyone it belongs to.
    async fn limit(&self, stream: u32) -> Result<(), Bye> {
        let Err(bye) = self.count(stream, Cost::Requests) else {
            return Ok(());
        };
        let who = self
            .who
            .as_ref()
            .map_or("(unknown)".into(), |w| w.name.clone());
        self.h.flood("request", who, place_name(self.ip)).await;
        Err(bye)
    }

    fn asking(&self) -> impl Iterator<Item = Key> {
        let who = self.seat.iter().flat_map(|s| s.payer.keys);
        places(self.ip).into_iter().flatten().chain(who)
    }

    fn count(&self, stream: u32, what: Cost) -> Result<(), Bye> {
        let mut wants: Vec<_> = self.asking().map(|k| (k, what, 1.0)).collect();
        // Who had more of the host's time than their share waits until that
        // is made up for.
        let time = self.seat.iter().flat_map(|s| s.payer.keys);
        wants.extend(time.map(|k| (k, Cost::Time, 0.0)));
        self.h.limiter.take(Instant::now(), &wants).map_err(|wait| {
            Bye::No(
                stream,
                Fault {
                    retry_ms: u64::try_from(wait.as_millis().max(1)).ok(),
                    ..Fault::new(FaultKind::TooMuch, "too many requests: wait a moment")
                },
            )
        })
    }

    /// The account, if its token still works and `also` holds.
    pub(crate) async fn still(&self, stream: u32, also: impl Fn(&Who) -> bool) -> Result<Who, Bye> {
        let fault = |k, t: &str| Bye::No(stream, Fault::new(k, t));
        let Some(w) = &self.who else {
            return Err(fault(FaultKind::SignIn, "sign in first"));
        };
        let token = w.signed_in();
        let w = self
            .h
            .blocking(move |h| h.db.read("still", |v| accounts::still(v, token)))
            .await
            .map_err(|e| self.failed(stream, &e))?
            .ok_or_else(|| self.over(stream))?;
        if !also(&w) {
            return Err(fault(
                FaultKind::NotAllowed,
                "you may not do this here: ask who runs the host",
            ));
        }
        Ok(w)
    }
}

/// Ends when the system asks the program to stop: Ctrl-C, SIGTERM (systemd),
/// or on Windows closing the window, signing out or shutting down.
pub async fn asked_to_stop() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let other = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => drop(s.recv().await),
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(windows)]
    let other = async {
        use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
        match (ctrl_break(), ctrl_close(), ctrl_shutdown()) {
            (Ok(mut a), Ok(mut b), Ok(mut c)) => {
                tokio::select! { _ = a.recv() => {}, _ = b.recv() => {}, _ = c.recv() => {} }
            }
            _ => std::future::pending().await,
        }
    };
    #[cfg(not(any(unix, windows)))]
    let other = std::future::pending::<()>();
    tokio::select! { () = ctrl_c => {}, () = other => {} }
}
