//! A host that some client keeps as busy as it is let: the others go on, and
//! whoever runs the host can end it.

mod hosted;
#[path = "hosted/programs.rs"]
mod programs;

use hosted::*;
use programs::studio;
use sc::host::{Address, Client, HostError};
use sc::hosts::Known;
use sc::packet::{Frame, Kind};
use sc::sync::{Ask, Fault, FaultKind, Fetched, Hello, Refs, Repositories, Upload};
use sc_host::accounts::{self, Token};
use sc_host::dir::{DataDir, Use};
use sc_host::limits::{Rate, Rates};
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const GAME: &str = "game";

fn fault<T>(r: Result<T, HostError>) -> Fault {
    match r {
        Err(HostError::Fault(f)) => f,
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("it was answered"),
    }
}

fn a_token() -> String {
    Token::random().unwrap().reveal().into()
}

/// Whether to ask once more, after a moment: the answer was that too many read
/// the database at once, as on a slow computer. (Who waited in vain to change
/// something is told to wait longer.)
async fn many_read<T>(r: &Result<T, HostError>, since: Instant) -> bool {
    let busy = matches!(r, Err(HostError::Fault(f)) if f.kind == FaultKind::Busy && f.retry_ms == Some(500));
    if busy {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    busy && since.elapsed() < LONG
}

/// [`Client::connect`], again as long as [`many_read`].
async fn comes(at: Address, token: String) -> Client {
    let since = Instant::now();
    loop {
        let c = Client::connect(&at, Some(token.clone())).await;
        if !many_read(&c, since).await {
            return c.unwrap();
        }
    }
}

/// [`Client::ask`], again as long as [`many_read`].
async fn asks(mut c: Client, ask: Ask) -> Result<Value, HostError> {
    let since = Instant::now();
    loop {
        let r = c.ask(&ask).await;
        if !many_read(&r, since).await {
            return r;
        }
    }
}

/// Asks for one thing after the other until it is turned out; waits as long
/// as it is told to. Returns when that was.
async fn asks_on(mut c: Client, what: impl Fn(u64) -> Ask, answered: Arc<AtomicU64>) -> Instant {
    for n in 0.. {
        match c.ask::<Value>(&what(n)).await {
            Ok(_) => {
                answered.fetch_add(1, SeqCst);
            }
            Err(HostError::Fault(f)) if f.kind != FaultKind::SignIn => {
                let wait = f.retry_ms.unwrap_or(5).min(200);
                tokio::time::sleep(Duration::from_millis(wait)).await;
            }
            Err(_) => return Instant::now(),
        }
    }
    unreachable!()
}

/// T396: `sc-host account off rita` is what ends a flood of rita's, and was
/// told "the host is busy" for as long as it went on. Here she does all there
/// is at once, with ten thousand old sign-ins of hers to list.
#[test]
fn t396_who_runs_the_host_gets_a_turn_and_the_one_who_floods_it_is_out() {
    let w = studio();
    for args in [
        &["account", "add", "rita"][..],
        &["grant", "rita", "game", "push"],
    ] {
        w.host(args);
    }
    let tokens = w.db(|tx| {
        let mut all = Vec::new();
        for who in ["rita", "rita", "rita", "ada"] {
            let t = Token::random()?;
            accounts::make_token(tx, &t, who, "", None, &[])?;
            all.push(t.reveal().to_string());
        }
        // In the last half of its time: it can be renewed, again and again.
        let half = "UPDATE tokens SET created = created - ?1, expires = expires - ?1";
        tx.run(half, [50 * 24 * 3_600_000i64])?;
        tx.run(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000)
             INSERT INTO tokens (account, hash, label, limited, created, expires, revoked, line, life)
             SELECT t.account, randomblob(32), 'old', 0, 5, 9, 7, t.id, t.life
             FROM n, (SELECT * FROM tokens ORDER BY id LIMIT 1) AS t",
            [],
        )?;
        Ok(all)
    });
    let ca = std::fs::read_to_string(w.root.join("data/tls/ca.pem")).unwrap();
    let way = Known {
        at: vec![format!("127.0.0.1:{}", w.port)],
        tls_name: "sc-host".into(),
        ca,
        token: String::new(),
        next: None,
        client: None,
        certificate: None,
    }
    .way()
    .unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let answered: [Arc<AtomicU64>; 5] = Default::default();
    let mut ritas = Vec::new();
    for (n, t) in tokens[..3].iter().enumerate() {
        for i in 0..15 {
            let c = rt.block_on(Client::through(&way, Some(t.clone()))).unwrap();
            let what = move |k: u64| {
                let repository = GAME.to_string();
                match i % 5 {
                    0 | 1 => Ask::Tokens {},
                    2 => Ask::Renew { token: a_token() },
                    3 => {
                        let paths = vec![format!("art/{n}-{i}.png")];
                        if k.is_multiple_of(2) {
                            let note = String::new();
                            Ask::Lock {
                                repository,
                                paths,
                                note,
                            }
                        } else {
                            Ask::Unlock {
                                repository,
                                paths,
                                reason: None,
                            }
                        }
                    }
                    _ => Ask::Refs { repository },
                }
            };
            ritas.push(rt.spawn(asks_on(c, what, answered[i % 5].clone())));
        }
    }
    // And uploads that begin and end.
    for i in 0..4 {
        let (way, t, n) = (way.clone(), tokens[i % 3].clone(), answered[4].clone());
        ritas.push(rt.spawn(async move {
            loop {
                let Ok(c) = Client::through(&way, Some(t.clone())).await else {
                    return Instant::now();
                };
                let tip = a_token()[4..].to_string();
                let what = move |_| Ask::Push {
                    repository: GAME.into(),
                    id: "0".repeat(32),
                    branch: "main".into(),
                    tip: tip.clone(),
                    objects: 1,
                    bytes: 1000,
                    records: 0,
                };
                asks_on(c, what, n.clone()).await;
            }
        }));
    }
    std::thread::sleep(Duration::from_millis(500));
    let to = w.root.join("elsewhere");
    let in_turn = |args: &[&str]| {
        let began = Instant::now();
        w.host(args);
        let took = began.elapsed();
        assert!(took < LONG / 2, "{args:?}: {took:?}");
    };
    in_turn(&["grant", "ada", "game", "push"]);
    in_turn(&["invite", "ada"]);
    in_turn(&["token", "revoke", "2"]);
    in_turn(&["token", "list"]);
    in_turn(&["db", "backup"]);
    in_turn(&["backup", "--to", to.to_str().unwrap()]);
    // Somebody else works on.
    let mut ada = rt
        .block_on(Client::through(&way, Some(tokens[3].clone())))
        .unwrap();
    let refs = Ask::Refs {
        repository: GAME.into(),
    };
    let began = Instant::now();
    let _: Refs = rt.block_on(ada.ask(&refs)).unwrap();
    assert!(began.elapsed() < LONG / 2);
    in_turn(&["account", "off", "rita"]);
    let off = Instant::now();
    for r in ritas {
        let out = rt.block_on(r).unwrap();
        let took = out.saturating_duration_since(off);
        assert!(took < LONG / 2, "{took:?}");
    }
    let answered: Vec<u64> = answered.iter().map(|n| n.load(SeqCst)).collect();
    assert!(answered.iter().all(|n| *n > 0), "it was busy: {answered:?}");
}

/// T397: whatever a request makes the host do, one person gets no more of its
/// time than their share.
#[tokio::test(flavor = "multi_thread")]
async fn t397_who_asks_for_much_work_waits_and_the_others_do_not() {
    let h = start(|s| {
        let r = Rate {
            burst: 0.01,
            each_second: 0.1,
        };
        s.rates = Rates {
            time: [r; 4],
            ..Rates::default()
        };
    })
    .await;
    h.db.write("many", LONG, |tx| {
        tx.run(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
             INSERT INTO repositories (name, max_bytes, created) SELECT 'other-' || i, 5, 5 FROM n",
            [],
        )?;
        tx.run(
            "INSERT OR IGNORE INTO grants SELECT a.id, r.id, 'repositories.read'
             FROM accounts AS a, repositories AS r WHERE a.name = 'bob'",
            [],
        )
    })
    .unwrap();
    let list = Ask::Repositories {};
    // One token more is not more time.
    let (one, other) = (h.token("bob").1, h.token("bob").1);
    let mut bob = h.sign_in(&one).await.unwrap();
    let mut bob2 = h.sign_in(&other).await.unwrap();
    let mut both = None;
    for _ in 0..50 {
        let began = Instant::now();
        let Err(e) = bob.ask::<Repositories>(&list).await else {
            continue;
        };
        let f = fault::<()>(Err(e));
        assert_eq!(f.kind, FaultKind::TooMuch);
        let wait = Duration::from_millis(f.retry_ms.unwrap());
        let second = bob2.ask::<Repositories>(&list).await;
        // On a slow computer the time may be over by now, and says nothing.
        if began.elapsed() < wait {
            assert_eq!(fault(second).kind, FaultKind::TooMuch);
            both = Some(wait);
            break;
        }
        tokio::time::sleep(wait).await;
    }
    let wait = both.expect("he is told to wait");
    let mut ada = h.sign_in(&h.token("ada").1).await.unwrap();
    let r: Repositories = ada.ask(&list).await.unwrap();
    assert_eq!(r.repositories.len(), 1);
    // It is made up for in the time it says.
    tokio::time::sleep(wait + Duration::from_millis(200)).await;
    let r: Repositories = bob.ask(&list).await.unwrap();
    assert_eq!(r.repositories.len(), 5002);
    h.end().await;
}

/// T397: the wait that somebody is told is enough, also when the host had to
/// wait itself to write down that it refused them.
#[tokio::test(flavor = "multi_thread")]
async fn t397_the_wait_that_is_named_is_enough() {
    let h = start(|s| {
        let r = Rate {
            burst: 0.01,
            each_second: 0.1,
        };
        s.rates = Rates {
            time: [r; 4],
            ..Rates::default()
        };
    })
    .await;
    let list = Ask::Repositories {};
    let mut bob = h.sign_in(&h.token("bob").1).await.unwrap();
    let db = h.db.clone();
    let (began, begun) = std::sync::mpsc::channel::<()>();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let slow = std::thread::spawn(move || {
        db.write("slow", LONG, move |_| {
            let _ = began.send(());
            let _ = wait.recv_timeout(LONG);
            std::thread::sleep(Duration::from_secs(1));
            Ok::<_, sc_host::DbError>(())
        })
    });
    begun.recv_timeout(LONG).unwrap();
    // The first that is refused is written down, and the database is busy for
    // a second: on his account that is as much as anybody can owe, 0.4 s more.
    let mut told = None;
    for _ in 0..1000 {
        let _ = go.send(());
        if let Err(e) = bob.ask::<Repositories>(&list).await {
            let f = fault::<()>(Err(e));
            assert_eq!(f.kind, FaultKind::TooMuch);
            told = f.retry_ms;
            break;
        }
    }
    slow.join().unwrap().unwrap();
    let told = Duration::from_millis(told.expect("he is told to wait"));
    tokio::time::sleep(told + Duration::from_millis(20)).await;
    let r: Repositories = bob.ask(&list).await.unwrap();
    assert!(!r.repositories.is_empty());
    h.end().await;
}

/// T397: work that waits holds a place too, and there are only so many.
#[tokio::test(flavor = "multi_thread")]
async fn t397_one_person_never_has_all_hands_of_the_host() {
    let h = start(|_| {}).await;
    let mut bobs = Vec::new();
    for _ in 0..2 {
        let (id, t) = h.token("bob");
        h.db.write("age", LONG, move |tx| {
            let old =
                "UPDATE tokens SET created = created - ?2, expires = expires - ?2 WHERE id = ?1";
            tx.run(old, (id, 50 * 24 * 3_600_000i64))
        })
        .unwrap();
        // At once: one after the other takes Windows two minutes, and the host
        // lets go of who says nothing for so long.
        let mut all = tokio::task::JoinSet::new();
        for _ in 0..32 {
            all.spawn(comes(h.at.clone(), t.clone()));
        }
        bobs.extend(all.join_all().await);
    }
    let ada = comes(h.at.clone(), h.token("ada").1).await;
    // Whatever changes something waits for this.
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let (began, begun) = std::sync::mpsc::channel::<()>();
    let db = h.db.clone();
    let slow = std::thread::spawn(move || {
        db.write("slow", LONG, move |_| {
            let _ = began.send(());
            let _ = wait.recv_timeout(LONG);
            Ok::<_, sc_host::DbError>(())
        })
    });
    begun.recv_timeout(LONG).unwrap();
    let bobs: Vec<_> = bobs
        .into_iter()
        .map(|c| tokio::spawn(asks(c, Ask::Renew { token: a_token() })))
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let r = asks(ada, Ask::Repositories {}).await.unwrap();
    assert_eq!(r["repositories"].as_array().unwrap().len(), 1);
    // With every hand she would wait until some of his give up.
    assert!(bobs.iter().all(|b| !b.is_finished()), "after him");
    go.send(()).unwrap();
    slow.join().unwrap().unwrap();
    let mut done = 0;
    for b in bobs {
        done += usize::from(b.await.unwrap().is_ok());
    }
    assert!(done > 0);
    h.end().await;
}

/// T397: each new sign-in is a line in the record, for good.
#[tokio::test(flavor = "multi_thread")]
async fn t397_a_sign_in_is_not_renewed_all_the_time() {
    let h = start(|_| {}).await;
    let (id, t) = h.token("bob");
    h.db.write("age", LONG, move |tx| {
        let old = "UPDATE tokens SET created = created - ?2, expires = expires - ?2 WHERE id = ?1";
        tx.run(old, (id, 50 * 24 * 3_600_000i64))
    })
    .unwrap();
    let mut c = h.sign_in(&t).await.unwrap();
    let mut done = 0;
    let said = loop {
        let ask = Ask::Renew { token: a_token() };
        match c.ask::<Value>(&ask).await {
            Ok(_) => done += 1,
            Err(e) => break fault::<()>(Err(e)),
        }
    };
    assert_eq!((done, said.kind), (3, FaultKind::TooMuch));
    assert!(said.retry_ms.unwrap() < 5000, "{said:?}");
    h.end().await;
}

/// T397: a ping needs no sign-in and was not counted.
#[tokio::test(flavor = "multi_thread")]
async fn t397_pings_without_end_are_told_to_wait() {
    let h = start(|s| {
        s.rates.requests = [Rate {
            burst: 5.0,
            each_second: 1.0,
        }; 4];
    })
    .await;
    let mut c = h.raw().await;
    let hello = Hello {
        protocol: 1,
        token: None,
    };
    c.send(&sc::sync::frame(Kind::Hello, 0, &hello).unwrap())
        .await
        .unwrap();
    let mut said = Vec::new();
    for n in 0..8 {
        c.send(&Frame::new(Kind::Ping, n, vec![1]).unwrap())
            .await
            .unwrap();
    }
    for _ in 0..9 {
        said.push(c.recv().await.unwrap().unwrap().kind);
    }
    let of = |k: Kind| said.iter().filter(|s| **s == k).count();
    assert_eq!((of(Kind::Pong), of(Kind::Error)), (5, 3), "{said:?}");
    h.end().await;
}

/// T398: whoever is switched off is out, not only when they ask for something:
/// a connection takes a place, and a push in the middle takes room.
#[tokio::test(flavor = "multi_thread")]
async fn t398_who_is_switched_off_is_out_at_once_whatever_they_do() {
    let h = start(|_| {}).await;
    let started = Instant::now();
    let (id, first) = h.token("ada");
    let second = h.token("ada").1;
    let mut stays = h.sign_in(&h.token("bob").1).await.unwrap();
    // One that says nothing, and one in the middle of a push.
    let mut open = Vec::new();
    for t in [&first, &second] {
        for push in [false, true] {
            let mut c = h.raw().await;
            let hello = Hello {
                protocol: 1,
                token: Some(t.clone()),
            };
            c.send(&sc::sync::frame(Kind::Hello, 0, &hello).unwrap())
                .await
                .unwrap();
            assert_eq!(c.recv().await.unwrap().unwrap().kind, Kind::Hello);
            if push {
                let ask = Ask::Push {
                    repository: GAME.into(),
                    id: "0".repeat(32),
                    branch: if t == &first { "one" } else { "two" }.into(),
                    tip: "1".repeat(64),
                    objects: 1,
                    bytes: 1000,
                    records: 0,
                };
                c.send(&sc::sync::frame(Kind::Ask, 7, &ask).unwrap())
                    .await
                    .unwrap();
                let f = c.recv().await.unwrap().unwrap();
                assert!(sc::sync::read::<Upload>(&f).is_some(), "{f:?}");
            }
            open.push((c, if push { 7 } else { 0 }));
        }
    }
    let said = Arc::new(Mutex::new(Vec::new()));
    let ends = |(mut c, stream): (sc::transport::Framed<_>, u32)| {
        let said = said.clone();
        tokio::spawn(async move {
            c.set_idle_timeout(LONG);
            let f = c.recv().await.unwrap().unwrap();
            let why: Fault = sc::sync::read(&f).unwrap();
            assert_eq!((f.stream, why.kind), (stream, FaultKind::SignIn));
            assert!(matches!(c.recv().await, Ok(None) | Err(_)), "closed");
            said.lock().unwrap().push(Instant::now());
        })
    };
    let (two, one) = (open.split_off(2), open);
    let (one, two): (Vec<_>, Vec<_>) = (
        one.into_iter().map(ends).collect(),
        two.into_iter().map(ends).collect(),
    );
    // While all may be here, nobody is sent away.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(said.lock().unwrap().is_empty());
    // One token ended, and then all of ada: by a program beside the host.
    let beside = |all: bool| {
        let root = data(&h.tmp);
        let d = DataDir::open(&root, Use::Beside).unwrap();
        let db = sc_host::db::Db::open(&d, Default::default()).unwrap();
        db.write("by hand", LONG, move |tx| {
            if all {
                accounts::set_active(tx, "ada", false)
            } else {
                accounts::revoke(tx, id).map(|_| ())
            }
        })
        .unwrap();
        db.close().unwrap();
        Instant::now()
    };
    for (all, whole) in [(one, false), (two, true)] {
        let at = beside(whole);
        for c in all {
            tokio::time::timeout(LONG / 2, c)
                .await
                .expect("it stayed")
                .unwrap();
        }
        assert!(at.elapsed() < LONG / 2, "{:?}", at.elapsed());
    }
    assert_eq!(said.lock().unwrap().len(), 4);
    let _: Repositories = stays.ask(&Ask::Repositories {}).await.unwrap();
    assert!(started.elapsed() < LONG, "none of it was the idle limit");
    drop(stays);
    h.end().await;
}

/// T398: whoever ends their own sign-in still gets the answer.
#[tokio::test(flavor = "multi_thread")]
async fn t398_who_ends_their_own_sign_in_hears_that_it_worked() {
    let h = start(|_| {}).await;
    for _ in 0..10 {
        let (id, t) = h.token("ada");
        let mut c = h.sign_in(&t).await.unwrap();
        let _: Value = c.ask(&Ask::Revoke { id }).await.unwrap();
    }
    h.end().await;
}

/// T399: all branches go to everybody first, so whoever may push could make so
/// many that no client takes the list, and nobody clones, pulls or pushes.
#[test]
fn t399_branches_have_an_end_before_nobody_can_be_told_of_them() {
    let w = studio();
    let pc = w.computer("ada-pc");
    pc.joined(&w.invite("ada"));
    std::fs::create_dir(pc.home.join("game")).unwrap();
    pc.sc(&["init", "game"]);
    pc.write(".sc-visibility", "public **\n");
    pc.sc(&["remote", "sc://studio/game"]);
    pc.work("first.txt");
    // As if somebody had pushed them one by one.
    let at = w.root.join("data/repositories/1/.sc/refs.json");
    let mut refs: Value = serde_json::from_slice(&std::fs::read(&at).unwrap()).unwrap();
    let tip = refs["branches"]["main"].clone();
    let name = |n: usize| format!("{}-{n:05}", "b".repeat(94));
    let fits = ((8 << 20) - 74) / 170;
    for n in 1..fits {
        refs["branches"][name(n)] = tip.clone();
    }
    private(&at, &refs.to_string());
    // One more has its place, and the next one does not.
    pc.sc(&["branch", &name(0)]);
    pc.sc(&["switch", &name(0)]);
    pc.work("second.txt");
    pc.sc(&["branch", &name(fits)]);
    pc.sc(&["switch", &name(fits)]);
    pc.write("third.txt", "third");
    pc.sc(&["commit", "-m", "third"]);
    let o = pc.attempt(&["push"]);
    let said = programs::text(&o);
    assert!(!o.status.success() && said.contains("no room"), "{said}");
    // Until one of the others is removed: that makes room for one, not two.
    pc.sc(&["branch", "--remove", "--remote", &name(1)]);
    pc.sc(&["push"]);
    let o = pc.attempt(&["branch", "--restore", "--remote", &name(1)]);
    assert!(!o.status.success() && programs::text(&o).contains("no room"));
    pc.sc(&["branch", "--remove", "--remote", &name(fits)]);
    pc.sc(&["branch", "--restore", "--remote", &name(1)]);
    // The others go on, and what is there can be cloned.
    pc.sc(&["switch", &name(0)]);
    pc.work("fourth.txt");
    // What a clone asks.
    let known: Known = serde_json::from_value(pc.known()["studio"].clone()).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let there: Fetched = rt.block_on(async {
        let way = known.way().unwrap();
        let mut c = Client::through(&way, Some(known.token)).await.unwrap();
        let repository = GAME.to_string();
        let refs: Refs = c.ask(&Ask::Refs { repository }).await.unwrap();
        assert_eq!(refs.branches.len(), fits + 1);
        let repository = GAME.to_string();
        let ask = Ask::Fetch {
            repository,
            have: vec![tip.as_str().unwrap().into(); 1000],
            branches: vec![],
            sealed: true,
            also: vec!["0".repeat(64); 1000],
        };
        c.ask(&ask).await.unwrap()
    });
    assert_eq!(there.refs.branches.len(), fits + 1);
}
