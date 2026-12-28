//! The host on the network, with honest clients and hostile ones.

#[cfg(unix)]
#[path = "hosted/exe.rs"]
mod exe;
mod hosted;

use hosted::*;
use rcgen::KeyPair;
use sc::host::{Address, Client, HostError};
use sc::packet::{Frame, HEADER_LEN, Kind};
use sc::sync::{Ask, Fault, FaultKind, Hello, Ready, Repositories, Signed};
use sc::transport::{self, Framed};
use sc_host::DbError;
use sc_host::accounts::{self, Permission};
use sc_host::db::{self, Db};
use sc_host::dir::{DataDir, Use};
use sc_host::gate::Places;
use sc_host::limits::{Rate, Rates};
use sc_host::record;
use sc_host::server::{Settings, StartError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn fault<T>(r: Result<T, HostError>) -> Fault {
    match r {
        Err(HostError::Fault(f)) => f,
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("it was answered"),
    }
}

fn hello(token: Option<&str>) -> Frame {
    let h = Hello {
        protocol: 1,
        token: token.map(str::to_string),
    };
    sc::sync::frame(Kind::Hello, 0, &h).unwrap()
}

async fn gone(f: &mut Framed<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>) {
    f.set_idle_timeout(LONG);
    loop {
        match f.recv().await {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(transport::TransportError::Timeout) => panic!("still open"),
            Err(_) => return,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_whoever_may_ask() {
    let h = start(|_| {}).await;
    let mut s = h.stranger().await;
    let r: Ready = s.ask(&Ask::Ready {}).await.unwrap();
    assert_eq!(
        r,
        Ready {
            ready: true,
            not: vec![]
        }
    );
    let _: serde_json::Value = s.ask(&Ask::Health {}).await.unwrap();
    assert_eq!(
        fault(s.ask::<Ready>(&Ask::Numbers {}).await).kind,
        FaultKind::SignIn
    );
    let mut ada = h.sign_in(&h.token("ada").1).await.unwrap();
    assert_eq!(ada.who.as_deref(), Some("ada"));
    let n: serde_json::Value = ada.ask(&Ask::Numbers {}).await.unwrap();
    assert!(n["connections"].as_u64().unwrap() >= 1, "{n}");
    let mut bob = h.sign_in(&h.token("bob").1).await.unwrap();
    assert_eq!(
        fault(bob.ask::<Ready>(&Ask::Numbers {}).await).kind,
        FaultKind::NotAllowed
    );
    // A refusal is an answer: the connection goes on.
    let r: Repositories = bob.ask(&Ask::Repositories {}).await.unwrap();
    assert_eq!(
        r.repositories,
        [("game".to_string(), "repositories.read".to_string())],
        "nothing of `hidden`"
    );
    h.end().await;
}

/// A token for one repository, also of who looks after the host, says nothing
/// about the host.
#[tokio::test(flavor = "multi_thread")]
async fn t412_a_limited_token_reads_no_numbers_of_the_host() {
    let h = start(|_| {}).await;
    let limited = |only: &'static str, may| {
        let made = h.db.write("token", LONG, move |tx| {
            let t = accounts::Token::random()?;
            accounts::make_token(tx, &t, "ada", "", None, &[(only.into(), may)])?;
            Ok::<_, accounts::AccountError>(t.reveal().to_string())
        });
        made.unwrap()
    };
    for may in [Permission::Read, Permission::Admin] {
        let mut c = h.sign_in(&limited("game", may)).await.unwrap();
        for ask in [Ask::Numbers {}, Ask::Tokens {}, Ask::Revoke { id: 1 }] {
            let f = fault(c.ask::<serde_json::Value>(&ask).await);
            assert_eq!(f.kind, FaultKind::NotAllowed, "{ask:?}");
        }
        let r: Repositories = c.ask(&Ask::Repositories {}).await.unwrap();
        assert_eq!(r.repositories.len(), 1);
    }
    let mut c = h.sign_in(&h.token("ada").1).await.unwrap();
    let _: serde_json::Value = c.ask(&Ask::Numbers {}).await.unwrap();
    h.end().await;
}

/// J10: whoever asks for something now and then, even a ping, was never silent
/// for long enough to be let go, and there are few places for strangers.
#[tokio::test(flavor = "multi_thread")]
async fn t413_a_stranger_keeps_no_place_by_asking_again_and_again() {
    let h = start(|s| s.greet = Duration::from_secs(1)).await;
    let mut ada = h.sign_in(&h.token("ada").1).await.unwrap();
    let still = Duration::from_millis(100);
    let until = Instant::now() + 2 * LONG;
    let asks = async {
        let mut c = h.stranger().await;
        while c.ask::<serde_json::Value>(&Ask::Health {}).await.is_ok() {
            assert!(Instant::now() < until, "it may stay");
            tokio::time::sleep(still).await;
        }
    };
    let pings = async {
        let mut c = h.raw().await;
        c.send(&hello(None)).await.unwrap();
        c.recv().await.unwrap();
        let ping = Frame::new(Kind::Ping, 6, b"still there?".to_vec()).unwrap();
        while c.send(&ping).await.is_ok() && matches!(c.recv().await, Ok(Some(_))) {
            assert!(Instant::now() < until, "it may stay");
            tokio::time::sleep(still).await;
        }
    };
    tokio::join!(asks, pings);
    // Who signed in stays.
    let _: Repositories = ada.ask(&Ask::Repositories {}).await.unwrap();
    drop(ada);
    h.end().await;
}

/// T354: the last word on a connection arrives, though its other side sent
/// more than the host read by then, and nobody stays by going on with that.
#[tokio::test(flavor = "multi_thread")]
async fn t354_the_last_word_arrives_while_something_is_on_its_way() {
    let h = start(|_| {}).await;
    let mut ada = h.sign_in(&h.token("ada").1).await.unwrap();
    let ping = Frame::new(Kind::Ping, 6, vec![0; 1000]).unwrap().encode();
    let roots = transport::roots(&transport::load_certs(&h.at.ca).unwrap()).unwrap();
    let tls = tokio_rustls::TlsConnector::from(transport::client_config(roots, None).unwrap());
    let tcp = TcpStream::connect(("127.0.0.1", h.at.port)).await.unwrap();
    let mut c = tls
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    // Not what comes first here, and more after it.
    c.write_all(&ping.repeat(40)).await.unwrap();
    // It is closed there by the time this one listens.
    let until = Instant::now() + 2 * LONG;
    loop {
        let n: serde_json::Value = ada.ask(&Ask::Numbers {}).await.unwrap();
        if n["connections"] == 1 {
            break;
        }
        assert!(Instant::now() < until, "it stays");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut said = vec![];
    c.read_to_end(&mut said).await.expect("reset");
    assert!(String::from_utf8_lossy(&said).contains("say hello first"));
    // Linux tells of a reset only here, Windows instead of what was said.
    assert!(c.get_ref().0.take_error().unwrap().is_none(), "reset");
    drop(c);
    let mut c = h.raw().await;
    let until = Instant::now() + 2 * LONG;
    while c
        .send(&Frame::new(Kind::Ping, 6, vec![0; 1000]).unwrap())
        .await
        .is_ok()
    {
        assert!(Instant::now() < until, "it may stay");
    }
    drop(ada);
    h.end().await;
}

/// What a host does before anything was asked.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Ends {
    SaysWhy,
    Closes,
    Answers,
}

/// T354: a host ends a connection by itself, says why, and closes. Whoever
/// asks something on it after that hears it, and sends nothing any more: on
/// Windows the answer to that, a reset, throws away what had arrived.
#[test]
fn t354_the_last_word_is_heard_before_anything_is_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let ca = hosted::ca();
    hosted::certificate(&ca, tmp.path());
    std::fs::write(tmp.path().join("ca.pem"), ca.as_ref().pem()).unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = Address {
        name: "localhost".into(),
        port: l.local_addr().unwrap().port(),
        ca: tmp.path().join("ca.pem"),
    };
    let tls = transport::server_config(
        transport::load_certs(&tmp.path().join("cert.pem")).unwrap(),
        transport::load_key(&tmp.path().join("key.pem")).unwrap(),
        None,
    )
    .unwrap();
    let (said, heard) = std::sync::mpsc::channel();
    let host = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            l.set_nonblocking(true).unwrap();
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            let mut sent = vec![];
            for what in [Ends::SaysWhy, Ends::Closes, Ends::Answers] {
                let tcp = l.accept().await.unwrap().0;
                let mut c = transport::accept(tcp, tls.clone()).await.unwrap();
                c.recv().await.unwrap().unwrap();
                let hello = serde_json::json!({ "protocol": 1 });
                let hello = sc::sync::frame(Kind::Hello, 0, &hello).unwrap();
                c.send(&hello).await.unwrap();
                let last = match what {
                    Ends::SaysWhy => {
                        let f = Fault::new(FaultKind::SignIn, "sign in again");
                        Some(sc::sync::frame(Kind::Error, 0, &f).unwrap())
                    }
                    Ends::Closes => None,
                    // To the question that comes next, before it is asked.
                    Ends::Answers => {
                        let list = serde_json::json!({ "repositories": [] });
                        Some(sc::sync::frame(Kind::Answer, 1, &list).unwrap())
                    }
                };
                if let Some(f) = last {
                    c.send(&f).await.unwrap();
                }
                if what != Ends::Answers {
                    c.shutdown().await.unwrap();
                }
                said.send(()).unwrap();
                while let Ok(Some(f)) = c.recv().await {
                    sent.push(f.kind);
                }
            }
            sent
        })
    });
    // As in `sc`: nothing looks at the network between two requests.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for what in [Ends::SaysWhy, Ends::Closes, Ends::Answers] {
        let mut c = rt.block_on(Client::connect(&at, None)).unwrap();
        heard.recv_timeout(LONG).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let r = rt.block_on(c.ask::<Repositories>(&Ask::Repositories {}));
        match what {
            Ends::SaysWhy => assert_eq!(fault(r).kind, FaultKind::SignIn),
            Ends::Closes => assert!(matches!(r, Err(HostError::Strange(_))), "{r:?}"),
            Ends::Answers => assert!(
                matches!(r, Err(HostError::Strange(why)) if why.contains("nothing")),
                "{r:?}"
            ),
        }
    }
    assert_eq!(host.join().unwrap(), [], "something was asked");
}

#[tokio::test(flavor = "multi_thread")]
async fn t344_a_token_revoked_in_the_middle_ends_there() {
    let h = start(|_| {}).await;
    let (id, t) = h.token("ada");
    let mut c = h.sign_in(&t).await.unwrap();
    let _: serde_json::Value = c.ask(&Ask::Numbers {}).await.unwrap();
    h.db.write("revoke", LONG, move |tx| accounts::revoke(tx, id))
        .unwrap();
    assert_eq!(
        fault(c.ask::<serde_json::Value>(&Ask::Numbers {}).await).kind,
        FaultKind::SignIn
    );
    assert_eq!(fault(h.sign_in(&t).await).kind, FaultKind::SignIn);
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t335_wrong_tokens_slow_down_only_themselves_and_all_sound_alike() {
    let h = start(|s| {
        s.rates.failures = [Rate {
            burst: 3.0,
            each_second: 0.001,
        }; 4];
    })
    .await;
    let (id, revoked) = h.token("bob");
    h.db.write("revoke", LONG, move |tx| accounts::revoke(tx, id))
        .unwrap();
    let mut said = Vec::new();
    for t in [
        revoked.as_str(),
        &format!("sct_{}", "0".repeat(64)),
        "password",
        "",
    ] {
        said.push(fault(h.sign_in(t).await));
    }
    assert!(
        said.iter()
            .all(|f| f.message == said[0].message && f.kind == FaultKind::SignIn)
    );
    assert!(
        said[0].retry_ms.is_none() && said[3].retry_ms.is_some(),
        "{said:?}"
    );
    // From the same address, a good one works at once.
    let good = h.token("ada").1;
    assert_eq!(h.sign_in(&good).await.unwrap().who.as_deref(), Some("ada"));
    let lines = h.db.read("record", |v| record::latest(v, 50)).unwrap();
    let failed: Vec<_> = lines.iter().filter(|l| l.what == "sign-in").collect();
    assert_eq!(failed.len(), 1, "a flood is one line");
    assert_eq!(failed[0].address.as_deref(), Some("127.0.0.1"));
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t351_guessing_an_invite_costs_what_guessing_a_token_does() {
    let h = start(|s| {
        s.rates.failures = [Rate {
            burst: 2.0,
            each_second: 0.001,
        }; 4];
    })
    .await;
    // A token is no invite either.
    let ada = h.token("ada").1;
    let mut said = Vec::new();
    for code in [ada.as_str(), &format!("sct_{}", "0".repeat(64)), ""] {
        let mut c = Client::connect(&h.at, None).await.unwrap();
        let ask = Ask::Join {
            code: code.into(),
            token: format!("sct_{}", "1".repeat(64)),
            label: None,
        };
        said.push(fault(c.ask::<Signed>(&ask).await));
        // One guess for a connection.
        assert!(c.ask::<Ready>(&Ask::Ready {}).await.is_err());
    }
    assert!(
        said.iter()
            .all(|f| f.message == said[0].message && f.kind == FaultKind::SignIn)
    );
    assert!(said[0].retry_ms.is_none() && said[2].retry_ms.is_some());
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t351_an_agent_cannot_touch_its_persons_tokens() {
    let h = start(|_| {}).await;
    h.db.write("agent", LONG, |tx| {
        accounts::add_account(tx, "builder", Some(("ada", "model-5")), false, 1 << 30)
    })
    .unwrap();
    let (ada, _) = h.token("ada");
    let mut c = h.sign_in(&h.token("builder").1).await.unwrap();
    let token = format!("sct_{}", "1".repeat(64));
    for ask in [
        Ask::Tokens {},
        Ask::Revoke { id: ada },
        Ask::Renew { token },
    ] {
        let f = fault(c.ask::<serde_json::Value>(&ask).await);
        assert_eq!(f.kind, FaultKind::NotAllowed, "{ask:?}");
    }
    let still = h.db.read("still", |v| accounts::still(v, ada)).unwrap();
    assert!(still.is_some());
    h.end().await;
}

/// A token of ada's in the last half of its time.
fn old_token(h: &Host) -> (i64, String) {
    let (id, t) = h.token("ada");
    let sql = "UPDATE tokens SET created = created - ?2, expires = expires - ?2 WHERE id = ?1";
    let days = 50 * 24 * 3_600_000i64;
    h.db.write("age", LONG, move |tx| tx.run(sql, (id, days)))
        .unwrap();
    (id, t)
}

fn a_token() -> String {
    accounts::Token::random().unwrap().reveal().into()
}

#[tokio::test(flavor = "multi_thread")]
async fn t366_ending_a_sign_in_ends_its_line_on_open_connections_too() {
    let h = start(|_| {}).await;
    let (id, first) = old_token(&h);
    let mut one = h.sign_in(&first).await.unwrap();
    let next = a_token();
    let ask = Ask::Renew {
        token: next.clone(),
    };
    let _: Signed = one.ask(&ask).await.unwrap();
    let mut two = h.sign_in(&next).await.unwrap();
    let mut desk = h.sign_in(&h.token("ada").1).await.unwrap();
    for c in [&mut one, &mut two] {
        let _: Repositories = c.ask(&Ask::Repositories {}).await.unwrap();
    }
    let _: serde_json::Value = desk.ask(&Ask::Revoke { id }).await.unwrap();
    for c in [&mut one, &mut two] {
        let f = fault(c.ask::<Repositories>(&Ask::Repositories {}).await);
        assert_eq!(f.kind, FaultKind::SignIn);
    }
    for t in [&first, &next] {
        assert_eq!(fault(h.sign_in(t).await).kind, FaultKind::SignIn);
    }
    let _: Repositories = desk.ask(&Ask::Repositories {}).await.unwrap();
    h.end().await;
}

/// The host looks who asks, and then changes something: between the two, the
/// token may be ended.
#[tokio::test(flavor = "multi_thread")]
async fn t366_a_token_ended_while_it_is_renewed_gives_no_other() {
    let h = start(|_| {}).await;
    let (id, t) = old_token(&h);
    let (bobs, _) = h.token("bob");
    let mut asks = Vec::new();
    for ask in [Ask::Renew { token: a_token() }, Ask::Revoke { id: bobs }] {
        asks.push((h.sign_in(&t).await.unwrap(), ask));
    }
    let mut list = h.sign_in(&t).await.unwrap();
    // Changes wait in line behind this one.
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
    let in_line = async |n: usize| {
        let until = Instant::now() + LONG;
        while h.db.status().waiting < n {
            assert!(Instant::now() < until, "not {n} in line");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let db = h.db.clone();
    let ends =
        std::thread::spawn(move || db.write("revoke", LONG, move |tx| accounts::revoke(tx, id)));
    in_line(1).await;
    let all: Vec<_> = asks
        .into_iter()
        .map(|(mut c, ask)| {
            tokio::spawn(async move { fault(c.ask::<serde_json::Value>(&ask).await).kind })
        })
        .collect();
    in_line(3).await;
    // The list changes nothing, so it does not wait for those who do (T396).
    let mine: Vec<sc::sync::TokenLine> = list.ask(&Ask::Tokens {}).await.unwrap();
    assert_eq!((mine[0].id, &*mine[0].state), (id, "works"));
    go.send(()).unwrap();
    slow.join().unwrap().unwrap();
    ends.join().unwrap().unwrap();
    for one in all {
        assert_eq!(one.await.unwrap(), FaultKind::SignIn);
    }
    let f = fault(list.ask::<serde_json::Value>(&Ask::Tokens {}).await);
    assert_eq!(f.kind, FaultKind::SignIn);
    h.end().await;
}

/// T351: whoever finds a token that was limited on purpose gets no other with
/// it, sees none and ends none, also when its person runs the host.
#[tokio::test(flavor = "multi_thread")]
async fn t351_a_token_with_limits_cannot_touch_its_persons_others() {
    let h = start(|_| {}).await;
    let (ada, _) = h.token("ada");
    let t = accounts::Token::random().unwrap();
    let text = t.reveal().to_string();
    h.db.write("limited", LONG, move |tx| {
        let only = [("game".to_string(), accounts::Permission::Admin)];
        let id = accounts::make_token(tx, &t, "ada", "", None, &only)?;
        let old = "UPDATE tokens SET created = created - ?2, expires = expires - ?2 WHERE id = ?1";
        tx.run(old, (id, 50 * 24 * 3_600_000i64))?;
        Ok::<_, accounts::AccountError>(())
    })
    .unwrap();
    let mut c = h.sign_in(&text).await.unwrap();
    for ask in [
        Ask::Tokens {},
        Ask::Revoke { id: ada },
        Ask::Renew { token: a_token() },
    ] {
        let f = fault(c.ask::<serde_json::Value>(&ask).await);
        assert_eq!(f.kind, FaultKind::NotAllowed, "{ask:?}");
    }
    let still = h.db.read("still", |v| accounts::still(v, ada)).unwrap();
    assert!(still.is_some());
    let r: Repositories = c.ask(&Ask::Repositories {}).await.unwrap();
    assert_eq!(r.repositories.len(), 1);
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t335_too_many_requests_are_told_how_long_to_wait() {
    let r = Rate {
        burst: 5.0,
        // Not so many that a slow machine never asks for too much.
        each_second: 1.0,
    };
    let h = start(|s| {
        s.rates = Rates {
            requests: [r; 4],
            ..Rates::default()
        }
    })
    .await;
    let mut c = h.sign_in(&h.token("bob").1).await.unwrap();
    let mut wait = None;
    for _ in 0..50 {
        if let Err(e) = c.ask::<Repositories>(&Ask::Repositories {}).await {
            let f = fault::<()>(Err(e));
            assert_eq!(f.kind, FaultKind::TooMuch);
            wait = f.retry_ms;
            break;
        }
    }
    tokio::time::sleep(Duration::from_millis(wait.unwrap() + 5)).await;
    let _: Repositories = c.ask(&Ask::Repositories {}).await.unwrap();
    drop(c);
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t341_a_flood_of_connections_leaves_room_for_people() {
    let h = start(|s| {
        s.places = Places {
            all: 40,
            reserved: 36,
            door: 20,
            own: 0,
            each_stranger: 4,
            each_known: 12,
            each_person: 3,
        };
        s.greet = Duration::from_secs(20);
    })
    .await;
    // All from this machine, so the limit for a known address is what counts.
    let mut open = Vec::new();
    for _ in 0..12 {
        open.push(TcpStream::connect(("127.0.0.1", h.at.port)).await.unwrap());
    }
    let mut refused = 0;
    for _ in 0..5 {
        let mut one = TcpStream::connect(("127.0.0.1", h.at.port)).await.unwrap();
        let mut b = [0u8; 1];
        let got = tokio::time::timeout(LONG, tokio::io::AsyncReadExt::read(&mut one, &mut b))
            .await
            .unwrap();
        refused += usize::from(!matches!(got, Ok(n) if n > 0));
    }
    assert_eq!(refused, 5, "closed at once");
    drop(open);
    let until = Instant::now() + LONG;
    while h.sign_in(&h.token("bob").1).await.is_err() {
        assert!(Instant::now() < until, "nobody gets in after the flood");
    }
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t341_connections_that_are_opened_and_closed_run_out_too() {
    let h = start(|s| {
        s.rates.connections = [sc_host::limits::Rate {
            burst: 5.0,
            each_second: 0.001,
        }; 4];
    })
    .await;
    let bob = h.token("bob").1;
    // Never more than one at a time, so no place is ever short.
    for _ in 0..5 {
        h.sign_in(&bob).await.unwrap();
    }
    assert!(h.sign_in(&bob).await.is_err(), "the sixth");
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t341_a_person_with_too_many_connections_is_told_and_others_get_in() {
    let h = start(|s| (s.places.own, s.places.each_person) = (0, 3)).await;
    let bob = h.token("bob").1;
    let mut open = Vec::new();
    for _ in 0..3 {
        open.push(h.sign_in(&bob).await.unwrap());
    }
    // Another token is the same person.
    let f = fault(h.sign_in(&h.token("bob").1).await);
    assert_eq!(f.kind, FaultKind::TooMuch);
    assert!(f.retry_ms.is_some() && f.message.contains("connections"));
    h.sign_in(&h.token("ada").1).await.unwrap();
    drop(open.pop());
    let until = Instant::now() + LONG;
    while h.sign_in(&bob).await.is_err() {
        assert!(Instant::now() < until, "a place that was given back");
    }
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t342_slow_and_silent_clients_are_let_go() {
    // Enough for a slow machine to get as far as it is let go for.
    let short = Duration::from_secs(1);
    let h = start(|s| {
        (s.greet, s.idle, s.message) = (short, short, short);
    })
    .await;
    let t0 = Instant::now();
    // Says nothing at all, not even TLS.
    let mut mute = TcpStream::connect(("127.0.0.1", h.at.port)).await.unwrap();
    // A byte of TLS now and then.
    let mut drip = TcpStream::connect(("127.0.0.1", h.at.port)).await.unwrap();
    let dripping = tokio::spawn(async move {
        for b in [22u8, 3, 1, 2, 0, 1, 0, 1, 252, 3, 3]
            .iter()
            .cycle()
            .take(500)
        {
            if drip.write_all(&[*b]).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("it may go on for ever");
    });
    let mut b = [0u8; 1];
    let end = tokio::time::timeout(LONG, tokio::io::AsyncReadExt::read(&mut mute, &mut b))
        .await
        .unwrap();
    assert!(!matches!(end, Ok(n) if n > 0));
    dripping.await.unwrap();
    // TLS, then no hello.
    gone(&mut h.raw().await).await;
    // Signed in, then silent.
    let token = h.token("bob").1;
    let mut c = h.raw().await;
    c.send(&hello(Some(&token))).await.unwrap();
    gone(&mut c).await;
    // Half a message, then nothing.
    let mut c = h.raw().await;
    c.send(&hello(Some(&token))).await.unwrap();
    c.recv().await.unwrap().unwrap();
    let whole = Frame::new(Kind::Ask, 1, vec![b' '; 5000]).unwrap().encode();
    c.send_raw_for_tests(&whole[..HEADER_LEN + 10]).await;
    gone(&mut c).await;
    assert!(t0.elapsed() < LONG);
    h.end().await;
}

/// T342: what waits for a client that asks and never reads takes memory.
#[tokio::test(flavor = "multi_thread")]
async fn t342_a_client_that_never_reads_is_let_go() {
    let h = start(|s| s.message = Duration::from_secs(1)).await;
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
    let mut ada = h.sign_in(&h.token("ada").1).await.unwrap();
    let mut c = h.raw().await;
    c.send(&hello(Some(&h.token("bob").1))).await.unwrap();
    // Answers of a hundred times what a line between the two holds.
    for n in 1..2000 {
        let f = sc::sync::frame(Kind::Ask, n, &Ask::Repositories {}).unwrap();
        if c.send(&f).await.is_err() {
            break;
        }
    }
    let until = Instant::now() + LONG;
    loop {
        let n: serde_json::Value = ada.ask(&Ask::Numbers {}).await.unwrap();
        if n["connections"] == 1 {
            break;
        }
        assert!(Instant::now() < until, "it stays");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(ada);
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t343_lying_lengths_and_nonsense_end_the_connection_and_only_that() {
    let h = start(|_| {}).await;
    let token = h.token("bob").1;
    let header = |kind: u8, len: u32| {
        let mut b = vec![b'S', b'C', 1, kind, 0, 0, 0, 1];
        b.extend(len.to_be_bytes());
        b
    };
    let cases: [(&str, bool, Vec<u8>); 8] = [
        ("4 GB before the hello", false, header(1, u32::MAX)),
        ("1 MB before the hello", false, header(1, 1 << 20)),
        (
            "an ask before the hello",
            false,
            sc::sync::frame(Kind::Ask, 1, &Ask::Health {})
                .unwrap()
                .encode(),
        ),
        ("4 GB", true, header(9, u32::MAX)),
        ("more than a request", true, header(9, 1 << 20)),
        (
            "another protocol",
            false,
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
        ),
        ("an unknown kind", true, header(200, 0)),
        (
            "a hello of the future",
            false,
            sc::sync::frame(Kind::Hello, 0, &serde_json::json!({"protocol": 99}))
                .unwrap()
                .encode(),
        ),
    ];
    for (what, signed_in, bytes) in cases {
        let mut c = h.raw().await;
        if signed_in {
            c.send(&hello(Some(&token))).await.unwrap();
            c.recv().await.unwrap().unwrap();
        }
        c.send_raw_for_tests(&bytes).await;
        c.set_idle_timeout(LONG);
        let f = c
            .recv()
            .await
            .unwrap_or_else(|e| panic!("{what}: {e}"))
            .unwrap();
        assert_eq!(f.kind, Kind::Error, "{what}");
        let f: Fault = sc::sync::read(&f).unwrap();
        assert_eq!(f.kind, FaultKind::BadRequest, "{what}: {f:?}");
        gone(&mut c).await;
    }
    // A request that reads and means nothing is refused; the next one is fine.
    let mut c = h.raw().await;
    c.send(&hello(Some(&token))).await.unwrap();
    c.recv().await.unwrap().unwrap();
    c.send(&Frame::new(Kind::Ask, 5, b"{\"ask\":\"format-disk\"}".to_vec()).unwrap())
        .await
        .unwrap();
    assert_eq!(c.recv().await.unwrap().unwrap().kind, Kind::Error);
    c.send(&Frame::new(Kind::Ping, 6, b"still there?".to_vec()).unwrap())
        .await
        .unwrap();
    let pong = c.recv().await.unwrap().unwrap();
    assert_eq!(
        (pong.kind, pong.payload.as_slice()),
        (Kind::Pong, &b"still there?"[..])
    );
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t343_messages_of_all_connections_share_one_memory() {
    let h = start(|s| {
        s.memory = 2 << 20;
        // All of them have to be there at once: so they connect before.
        s.message = Duration::from_secs(2);
        s.places.each_known = 100;
    })
    .await;
    let token = h.token("bob").1;
    let mut ada = h.sign_in(&h.token("ada").1).await.unwrap();
    let mut waiting = Vec::new();
    for _ in 0..40 {
        let mut c = h.raw().await;
        c.send(&hello(Some(&token))).await.unwrap();
        c.recv().await.unwrap().unwrap();
        waiting.push(c);
    }
    // Each says that 60 KB come and sends none: 40 of them want 2.4 MB, and
    // 30 leave some for ada's questions.
    let whole = Frame::new(Kind::Ask, 1, vec![b' '; 60_000])
        .unwrap()
        .encode();
    for c in &mut waiting[..30] {
        c.send_raw_for_tests(&whole[..HEADER_LEN]).await;
    }
    let free = |n: serde_json::Value| n["message_memory_free"].as_u64().unwrap();
    // The host reads them a moment later, and lets them go soon.
    let until = Instant::now() + LONG;
    loop {
        let n = free(ada.ask(&Ask::Numbers {}).await.unwrap());
        if n < 1 << 20 {
            break;
        }
        assert!(
            Instant::now() < until,
            "{n} left: what they announced is not counted"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for c in &mut waiting[30..] {
        c.send_raw_for_tests(&whole[..HEADER_LEN]).await;
    }
    for c in &mut waiting {
        gone(c).await;
    }
    // All of it came back.
    let n = free(ada.ask(&Ask::Numbers {}).await.unwrap());
    assert!(n > (2 << 20) - 1000, "{n}");
    drop(ada);
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t345_neither_answers_nor_the_log_say_what_they_should_not() {
    let h = start(|s| s.floor = u64::MAX).await;
    let token = h.token("ada").1;
    let mut c = h.sign_in(&token).await.unwrap();
    let r: Ready = c.ask(&Ask::Ready {}).await.unwrap();
    assert_eq!((r.ready, r.not), (false, vec!["disk".to_string()]));
    // Something that goes wrong inside.
    h.db.write("break", LONG, |tx| {
        tx.run("ALTER TABLE repositories RENAME COLUMN name TO nom", [])
    })
    .unwrap();
    let f = fault(c.ask::<Repositories>(&Ask::Repositories {}).await);
    assert_eq!(f.kind, FaultKind::Internal);
    let mut said = format!("{f:?}");
    h.db.write("mend", LONG, |tx| {
        tx.run("ALTER TABLE repositories RENAME COLUMN nom TO name", [])
    })
    .unwrap();
    let _ = h.sign_in(&format!("{token}0")).await;
    let root = h.tmp.path().to_string_lossy().into_owned();
    let (_tmp, log) = h.end().await;
    for word in ["repositories.name", "no such column", "SELECT", &root] {
        assert!(!said.contains(word), "a client was told {word}");
    }
    assert!(
        log.iter().any(|l| l.contains("no such column")),
        "who runs it can see why: {log:?}"
    );
    said += &log.join("\n");
    assert!(!said.contains(&token[4..20]), "the token");
}

#[tokio::test(flavor = "multi_thread")]
async fn t346_unsafe_settings_keep_the_host_from_starting() {
    let why = |r: Result<Host, StartError>| match r {
        Err(e) => e.to_string(),
        Ok(_) => panic!("it started"),
    };
    assert!(why(try_start(|s| s.places.reserved = s.places.all).await).contains("strangers"));
    for (what, set) in [
        ("strangers", (|p| p.each_stranger = 0) as fn(&mut Places)),
        ("who sign in", |p| p.door = p.reserved - p.own),
        ("who sign in", |p| p.door = 0),
        ("who sign in", |p| p.each_known = 0),
        ("who sign in", |p| p.each_person = 0),
    ] {
        let e = why(try_start(|s| set(&mut s.places)).await);
        assert!(e.contains(what), "{what}: {e}");
    }
    assert!(why(try_start(|s| s.memory = 1000).await).contains("memory"));
    for zero in [
        (|s| s.greet = Duration::ZERO) as fn(&mut Settings),
        |s| s.idle = Duration::ZERO,
        |s| s.message = Duration::ZERO,
        |s| s.request = Duration::ZERO,
    ] {
        assert!(why(try_start(zero).await).contains("time limit"));
    }
    for repository in [".git", ".sc"] {
        let e = try_start(|s| {
            let mark = s.key.with_file_name(repository);
            std::fs::create_dir(&mark).unwrap();
            std::fs::write(mark.join("config.json"), "{}").unwrap();
        })
        .await;
        assert!(why(e).contains("inside a repository"), "{repository}");
    }
    // Where `sc` keeps a person's settings is no repository.
    let e = try_start(|s| {
        let settings = s.key.with_file_name(".sc");
        std::fs::create_dir(&settings).unwrap();
        std::fs::write(settings.join("vault-seen"), "").unwrap();
    })
    .await;
    assert!(e.is_ok());
    // A key of another certificate.
    let e = try_start(|s| private(&s.key, &KeyPair::generate().unwrap().serialize_pem())).await;
    assert!(why(e).contains("certificate"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let e = try_start(|s| {
            std::fs::set_permissions(&s.key, std::fs::Permissions::from_mode(0o640)).unwrap()
        })
        .await;
        assert!(why(e).contains("chmod 600"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn t346_a_new_certificate_is_used_without_a_restart_and_a_broken_one_is_not() {
    let h = start(|s| s.reload = Duration::from_millis(30)).await;
    let mut before = h.stranger().await;
    let logged = |what: &'static str| {
        let log = h.log.clone();
        async move {
            let until = Instant::now() + LONG;
            while !log.lock().unwrap().iter().any(|l| l.contains(what)) {
                assert!(
                    Instant::now() < until,
                    "never said: {what}; but {:?}",
                    log.lock().unwrap()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    };
    let cert = h.tmp.path().join("cert.pem");
    let good = std::fs::read_to_string(&cert).unwrap();
    private(&cert, "-----BEGIN CERTIFICATE-----\nhalf");
    logged("the old one stays").await;
    h.stranger().await;
    private(&cert, &good);
    let other = ca();
    certificate(&other, h.tmp.path());
    // The log says "new certificate" for the good one that came back too, so
    // what tells is who can connect.
    let old = std::fs::read_to_string(&h.at.ca).unwrap();
    private(&h.at.ca, &other.as_ref().pem());
    let until = Instant::now() + LONG;
    while let Err(e) = Client::connect(&h.at, None).await {
        assert!(Instant::now() < until, "still the old certificate: {e}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    private(&h.at.ca, &old);
    assert!(Client::connect(&h.at, None).await.is_err());
    // What was open goes on.
    let _: serde_json::Value = before.ask(&Ask::Health {}).await.unwrap();
    h.end().await;
}

/// T346: a certificate that changes while the host starts is a change too. With
/// one thread, nothing of the host has run yet when this one changes.
#[tokio::test]
async fn t346_a_certificate_that_changes_during_the_start_is_seen() {
    let h = start(|s| s.reload = Duration::from_millis(30)).await;
    private(
        &h.tmp.path().join("cert.pem"),
        "-----BEGIN CERTIFICATE-----\nhalf",
    );
    let until = Instant::now() + LONG / 3;
    while !h
        .log
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("the old one stays"))
    {
        assert!(Instant::now() < until, "{:?}", h.log.lock().unwrap());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    h.stranger().await;
    h.end().await;
}

/// T346: and so is one that changes between being read and the end of the
/// reading. The certificate is a pipe here, so the test knows when it is read:
/// the CA was read before it, and changes then.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn t346_a_file_that_changes_just_after_it_was_read_is_seen() {
    let mut writer = None;
    let h = start(|s| {
        s.reload = Duration::from_millis(30);
        let ca = s.cert.with_file_name("asks.pem");
        std::fs::copy(s.cert.with_file_name("ca.pem"), &ca).unwrap();
        s.client_ca = Some(ca.clone());
        let pipe = s.cert.clone();
        let good = std::fs::read(&pipe).unwrap();
        std::fs::remove_file(&pipe).unwrap();
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        writer = Some(std::thread::spawn(move || {
            // Opens once the host reads it.
            let mut p = std::fs::File::options().write(true).open(pipe).unwrap();
            private(&ca, "-----BEGIN CERTIFICATE-----\nhalf");
            let later = std::time::SystemTime::now() + Duration::from_secs(10);
            let f = std::fs::File::options().write(true).open(&ca).unwrap();
            f.set_modified(later).unwrap();
            std::io::Write::write_all(&mut p, &good).unwrap();
        }));
    })
    .await;
    writer.unwrap().join().unwrap();
    let until = Instant::now() + LONG / 3;
    let kept = |l: &String| l.contains("the old one stays");
    while !h.log.lock().unwrap().iter().any(kept) {
        assert!(Instant::now() < until, "{:?}", h.log.lock().unwrap());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn t12_with_a_client_ca_nobody_connects_without_a_certificate() {
    let h = start(|s| s.client_ca = Some(s.cert.with_file_name("ca.pem"))).await;
    assert!(
        Client::connect(&h.at, Some(h.token("ada").1))
            .await
            .is_err()
    );
    h.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_says_so_and_closes_everything() {
    let h = start(|_| {}).await;
    let mut idle = h.raw().await;
    idle.send(&hello(None)).await.unwrap();
    idle.recv().await.unwrap().unwrap();
    let t0 = Instant::now();
    let port = h.at.port;
    let db = h.db.clone();
    let (tmp, log) = h.end().await;
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "an idle connection held it up"
    );
    let f = idle.recv().await.unwrap().unwrap();
    let f: Fault = sc::sync::read(&f).unwrap();
    assert_eq!(f.kind, FaultKind::Stopping);
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    assert!(matches!(
        db.read("x", |_| Ok::<_, DbError>(())),
        Err(DbError::Closed)
    ));
    assert!(log.last().unwrap().starts_with("stopped"), "{log:?}");
    drop(db);
    let d = DataDir::open(&data(&tmp), Use::Host).unwrap();
    let db = Db::open(&d, db::Settings::default()).unwrap();
    let l = db.read("last", |v| record::latest(v, 1)).unwrap();
    assert_eq!(l[0].what, "host.stop");
}

/// Nor does it wait for who is signed in and says nothing, for whom it has much
/// more patience than for a stranger. Both limits it could wait for are longer
/// than this test lets it take.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_does_not_wait_for_who_is_signed_in_and_silent() {
    let h = start(|s| {
        s.drain = LONG;
        assert!(s.idle > LONG);
    })
    .await;
    let mut silent = Vec::new();
    for asks_first in [false, true] {
        let mut c = h.raw().await;
        c.send(&hello(Some(&h.token("ada").1))).await.unwrap();
        assert_eq!(c.recv().await.unwrap().unwrap().kind, Kind::Hello);
        if asks_first {
            let ask = sc::sync::frame(Kind::Ask, 1, &Ask::Repositories {}).unwrap();
            c.send(&ask).await.unwrap();
            let f = c.recv().await.unwrap().unwrap();
            assert!(sc::sync::read::<Repositories>(&f).is_some(), "{f:?}");
        }
        c.set_idle_timeout(LONG);
        silent.push(c);
    }
    let gone = async {
        h.end().await;
        for mut c in silent {
            let f = c.recv().await.unwrap().unwrap();
            let f: Fault = sc::sync::read(&f).unwrap();
            assert_eq!(f.kind, FaultKind::Stopping);
            assert!(matches!(c.recv().await, Ok(None) | Err(_)), "closed");
        }
    };
    let gone = tokio::time::timeout(LONG / 2, gone).await;
    gone.expect("it waited for who says nothing");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_program_runs_answers_and_stops_when_the_system_says_so() {
    use std::process::{Command, Stdio};
    let tmp = tempfile::tempdir().unwrap();
    let ca = ca();
    private(&tmp.path().join("ca.pem"), &ca.as_ref().pem());
    certificate(&ca, tmp.path());
    let port = hosted::free_port();
    let exe = exe::host_exe();
    let mut child = Command::new(&exe)
        .arg("run")
        .env("SC_HOST_DATA", data(&tmp))
        .env("SC_HOST_LISTEN", format!("127.0.0.1:{port}"))
        .env("SC_HOST_CERT", tmp.path().join("cert.pem"))
        .env("SC_HOST_KEY", tmp.path().join("key.pem"))
        .env("SC_HOST_FREE_GB", "0")
        .stderr(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let ask = |what: &str| {
        Command::new(&exe)
            .args(["ask", what, "--host", &format!("localhost:{port}"), "--ca"])
            .arg(tmp.path().join("ca.pem"))
            .stderr(Stdio::null())
            .output()
            .unwrap()
            .status
            .success()
    };
    let until = Instant::now() + LONG;
    while !ask("ready") {
        assert!(Instant::now() < until, "it never got ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!ask("numbers"), "not without signing in");
    let kill = Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(kill.success());
    assert!(child.wait().unwrap().success());
    assert!(!data(&tmp).join("host.db-wal").exists(), "closed cleanly");
}

/// Many shells allow 1024 open files, fewer than all connections need.
#[cfg(target_os = "linux")]
#[test]
fn t341_too_few_open_files_are_said_at_the_start() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let tmp = tempfile::tempdir().unwrap();
    let ca = ca();
    certificate(&ca, tmp.path());
    let first_words = |limit: &str| {
        let mut child = Command::new("sh")
            .args(["-c", "ulimit -Sn $1 && exec $0 run"])
            .arg(exe::host_exe())
            .arg(limit)
            .env("SC_HOST_DATA", data(&tmp))
            .env("SC_HOST_LISTEN", "127.0.0.1:0")
            .env("SC_HOST_CERT", tmp.path().join("cert.pem"))
            .env("SC_HOST_KEY", tmp.path().join("key.pem"))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = String::new();
        for l in BufReader::new(child.stderr.take().unwrap()).lines() {
            said += &(l.unwrap() + "\n");
            if said.contains("listening") {
                break;
            }
        }
        child.kill().unwrap();
        child.wait().unwrap();
        said
    };
    let said = first_words("1024");
    assert!(said.contains("only 1024 files"), "{said}");
    let said = first_words("4096");
    assert!(
        said.contains("listening") && !said.contains("files"),
        "{said}"
    );
}
