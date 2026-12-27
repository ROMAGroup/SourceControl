//! The two programs together, as people use them: a machine is made a host,
//! people join it with an invite and work from there, wherever they are.

mod hosted;
#[path = "hosted/programs.rs"]
mod programs;

use hosted::{LONG, ca, private};
use programs::*;
use rcgen::{CertificateParams, KeyPair};
use sc::host::{Client, Way};
use sc::hosts::{Invite, Known, address};
use sc::packet::Kind;
use sc::remote::RemoteError;
use sc::transport;
use sc_host::accounts::{self, Permission::*, Token, Who};
use sc_host::clock::now_ms;
use sc_host::db::Tx;
use sc_host::dir::{DataDir, Use};
use sc_host::setup::{self, About};
use serde_json::Value;
use std::path::Path;
use std::time::{Duration, Instant};

const DAY: i64 = 24 * 3_600_000;

#[test]
fn t351_people_join_with_an_invite_and_work_with_nothing_else_set() {
    let w = studio();
    assert_eq!(w.host(&["ask", "ready"]).trim(), "ready");
    let desk = w.computer("ada-desk");
    let invite = w.invite("ada");
    // What a command is given, other users of the computer can read.
    let o = desk.attempt(&["host", "join", &invite]);
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o).contains("other users"), "{}", text(&o));
    desk.joined(&invite);
    // Once is once, and the refusal does not say why.
    let thief = w.computer("ada-thief");
    let o = thief.join(&invite);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("does not work"), "{}", text(&o));
    assert!(!thief.home.join("settings/hosts.json").exists());

    std::fs::create_dir(desk.home.join("game")).unwrap();
    desk.sc(&["init", "game"]);
    std::fs::write(desk.home.join("game/.sc-visibility"), "public **\n").unwrap();
    desk.sc(&["remote", "sc://studio/game"]);
    desk.work("a.txt");

    let laptop = w.computer("ada-laptop");
    laptop.joined(&w.invite("ada"));
    laptop.sc(&["clone", "sc://studio/game", "game"]);
    laptop.work("b.txt");
    desk.sc(&["pull"]);
    assert!(desk.home.join("game/b.txt").exists());
    // The working copy names the host and says nothing else about it.
    let remote = std::fs::read_to_string(desk.home.join("game/.sc/local/remote")).unwrap();
    assert_eq!(remote.trim(), "sc://studio/game");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let f = desk.home.join("settings/hosts.json");
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let o = desk.attempt(&["pull"]);
        assert!(text(&o).contains("readable by other users"), "{}", text(&o));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // The laptop is lost: from the desk its token ends at once.
    let all = desk.devices();
    let works = |v: &Value| v["state"] == "works";
    assert_eq!(all.iter().filter(|v| works(v)).count(), 2, "{all:?}");
    let other = all.iter().find(|v| works(v) && v["this"] == false).unwrap();
    desk.sc(&["host", "revoke", "studio", &other["id"].to_string()]);
    let o = laptop.attempt(&["pull"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    // Forgetting ends the token too.
    let token = desk.known()["studio"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    desk.sc(&["host", "forget", "studio"]);
    assert!(desk.known().get("studio").is_none());
    let left = w.db(move |tx| Ok(accounts::sign_in(tx, &Token::parse(&token).unwrap())?));
    assert!(left.is_none());
}

#[test]
fn t352_a_host_is_found_at_whichever_address_works_and_nobody_else_gets_the_token() {
    let mut w = studio();
    let pc = w.computer("ada-pc");
    pc.joined(&w.invite("ada"));
    // Somebody else's computer has the usual address in this network. It is a
    // host too, and would write down who tries to sign in.
    let mut other = World::new();
    let at = format!("127.0.0.1:{}", other.port);
    other.host(&["setup", "--name", "studio", "--at", &at]);
    other.run();
    let (wrong, dead) = (at, format!("127.0.0.1:{}", free_port()));
    // Ours has moved to another port, and starts again with what it has.
    w.stop();
    w.port = free_port();
    w.run();
    let o = pc.attempt(&["host", "test", "studio"]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let right = format!("127.0.0.1:{}", w.port);
    pc.sc(&["host", "at", "studio", &wrong, &dead, &right]);
    let v: Value = serde_json::from_str(&pc.sc(&["host", "test", "studio", "--json"])).unwrap();
    assert!(v["addresses"][0]["error"].is_string(), "{v}");
    assert!(v["addresses"][1]["error"].is_string(), "{v}");
    assert!(v["addresses"][2]["ms"].is_number(), "{v}");
    pc.sc(&["clone", "sc://studio/game", "game"]);
    let log = other.host(&["--json", "log", "show"]);
    assert!(!log.contains("sign-in") && !log.contains("ada"), "{log}");
    // At none of its addresses: every one is named, and later may work.
    let known: Known = serde_json::from_value(pc.known()["studio"].clone()).unwrap();
    let way = Way {
        at: vec![address(&wrong).unwrap(), address(&dead).unwrap()],
        ..known.way().unwrap()
    };
    let e = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(Client::through(&way, Some(known.token)))
        .err()
        .unwrap();
    let said = e.to_string();
    assert!(said.contains(&wrong) && said.contains(&dead), "{said}");
    assert_eq!(RemoteError::from(e).exit_code(), 3);
    // An invite made after `setup` was run again has the new address.
    w.host(&["setup", "--name", "studio", "--at", &right]);
    let new = w.computer("ada-new");
    new.joined(&w.invite("ada"));
    pc.sc(&["host", "at", "studio", &right]);
    pc.sc(&["host", "test", "studio"]);
}

/// Gives `pc` a token for ada that lasts 20 days, and returns it.
fn by_hand(w: &World, pc: &Computer) -> String {
    let made = w.host(&["--json", "token", "new", "ada", "--days", "20"]);
    let made: Value = serde_json::from_str(&made).unwrap();
    let old = made["token"].as_str().unwrap();
    let ca = w.root.join("data/tls/ca.pem");
    let at = format!("127.0.0.1:{}", w.port);
    let add = [
        "host",
        "add",
        "studio",
        "--at",
        &at,
        "--tls-name",
        "sc-host",
        "--ca",
        ca.to_str().unwrap(),
    ];
    let o = pc.try_with(&[("SC_TOKEN", old)], "", &add);
    assert!(o.status.success(), "{}", text(&o));
    old.into()
}

fn token_of(pc: &Computer) -> String {
    pc.known()["studio"]["token"].as_str().unwrap().into()
}

/// As if `days` had gone by for the token `t`.
fn older(w: &World, t: &str, days: f64) -> Who {
    let t = Token::parse(t).unwrap();
    w.db(move |tx| {
        let id = accounts::sign_in(tx, &t)?.unwrap().token;
        Ok(age(tx, id, days))
    })
}

/// The days `t` still works, or 0.
fn days(w: &World, t: &str) -> f64 {
    let t = Token::parse(t).unwrap();
    let who = w.db(move |tx| Ok(accounts::sign_in(tx, &t)?));
    who.map_or(0.0, |w| (w.expires - now_ms()) as f64 / DAY as f64)
}

#[test]
fn t353_a_token_that_is_used_does_not_end_while_someone_travels() {
    let w = studio();
    let pc = w.computer("ada-pc");
    let old = by_hand(&w, &pc);
    let near = |t: &str, want: f64| {
        let is = days(&w, t);
        assert!((is - want).abs() < 0.1, "{is}, not {want}");
    };
    // With plenty of time left, it stays.
    pc.sc(&["clone", "sc://studio/game", "one"]);
    assert_eq!(token_of(&pc), old);
    older(&w, &old, 12.0);
    pc.sc(&["clone", "sc://studio/game", "two"]);
    let new = token_of(&pc);
    assert_ne!(new, old);
    // As long as the first, and that one is over a day after this one is used.
    near(&new, 20.0);
    pc.sc(&["clone", "sc://studio/game", "three"]);
    near(&old, 1.0);
    assert_eq!(token_of(&pc), new);
}

/// T367: until the new sign-in was used, whoever has a copy of the old one
/// could put another in its place. So `sc` uses it at once, not only at the
/// next command, which may come weeks later.
#[test]
fn t367_a_new_sign_in_is_used_as_soon_as_it_is_there() {
    let w = studio();
    let pc = began(&w, "ada-pc");
    let old = token_of(&pc);
    let who = older(&w, &old, 50.0);
    // One connection, and the renewal is the last it does.
    pc.sc(&["pull"]);
    let new = token_of(&pc);
    assert_ne!(new, old);
    assert!(
        (days(&w, &old) - 1.0).abs() < 0.1,
        "a day from its first use"
    );
    let e = w.db(move |tx| {
        let who = accounts::still(tx, who.token)?.unwrap();
        Ok(accounts::renew(tx, &who, &Token::random()?, "there").unwrap_err())
    });
    assert!(e.to_string().contains("in use elsewhere"), "{e}");
}

/// T367: two programs that change the list of hosts at once would each write
/// back what they read, and one lose the other's new token.
#[test]
fn t367_programs_change_the_list_of_hosts_one_after_the_other() {
    let w = studio();
    let pc = w.computer("ada-pc");
    pc.joined(&w.invite("ada"));
    // This test is the other program: it has the lock and has read the list.
    let lock = std::fs::File::open(pc.home.join("settings/hosts.lock")).unwrap();
    lock.lock().unwrap();
    let mut known = pc.known();
    let mut second = pc.start(&["host", "at", "studio", "host.example"], "at.txt");
    std::thread::sleep(Duration::from_millis(1500));
    assert!(second.try_wait().unwrap().is_none(), "it waits");
    assert_eq!(pc.known(), known, "and wrote nothing");
    let mine = Token::random().unwrap().reveal().to_string();
    known["studio"]["next"] = mine.clone().into();
    private(&pc.home.join("settings/hosts.json"), &known.to_string());
    lock.unlock().unwrap();
    assert!(second.wait().unwrap().success());
    let known = pc.known();
    assert_eq!(known["studio"]["next"], *mine);
    assert_eq!(known["studio"]["at"], serde_json::json!(["host.example"]));
}

/// The first commit of the host's empty repository, from a new computer.
fn began(w: &World, name: &str) -> Computer {
    let pc = w.computer(name);
    pc.joined(&w.invite("ada"));
    std::fs::create_dir(pc.home.join("game")).unwrap();
    pc.sc(&["init", "game"]);
    pc.write(".sc-visibility", "public **\n");
    pc.write(".sc-governance", "check tests true\n");
    pc.sc(&["remote", "sc://studio/game"]);
    pc.work("first.txt");
    pc
}

#[test]
fn t367_a_computer_keeps_one_sign_in_whatever_it_does() {
    let w = studio();
    let pc = began(&w, "ada-pc");
    // Each of these makes several connections, and a lander one every few
    // seconds, all begun with a token in the last half of its time.
    older(&w, &token_of(&pc), 50.0);
    let mut lander = pc.start(&queue_run(&[]), "lander.txt");
    pc.work("a.txt");
    for i in 0..3 {
        pc.sc(&["clone", "sc://studio/game", &format!("../copy{i}")]);
    }
    let first = pc.devices().len();
    let live = w.db(|tx| Ok(working(tx)));
    // The day the old one had is over, and the lander goes on.
    w.db(|tx| {
        let old = "UPDATE tokens SET expires = max(created + 1, ?1)
             WHERE id IN (SELECT after FROM tokens)";
        tx.run(old, [now_ms()])?;
        Ok(())
    });
    // It looks at the queue again, and what it finds there it lands.
    pc.sc(&["branch", "more"]);
    pc.sc(&["switch", "more"]);
    pc.write("b.txt", "b");
    pc.sc(&["commit", "-m", "b"]);
    pc.sc(&["queue", "add", "more"]);
    let until = Instant::now() + LONG;
    let landed = || {
        let s: Value = serde_json::from_str(&pc.sc(&["queue", "--json"])).unwrap();
        s["recent"][0]["state"] == "landed"
    };
    while !landed() {
        assert!(Instant::now() < until, "{}", pc.read("../lander.txt"));
        std::thread::sleep(Duration::from_millis(100));
    }
    let runs = lander.try_wait().unwrap().is_none();
    lander.kill().unwrap();
    lander.wait().unwrap();
    let said = pc.read("../lander.txt");
    assert!(runs, "{said}");
    assert!(!said.contains("does not work"), "{said}");
    assert_eq!((first, live), (1, 2), "{:?}", pc.devices());
    assert!(days(&w, &token_of(&pc)) > 89.0);
}

#[test]
fn t367_a_renewal_that_fails_is_said_and_one_whose_answer_is_lost_goes_on() {
    let w = studio();
    let pc = began(&w, "ada-pc");
    let old = token_of(&pc);
    let who = older(&w, &old, 50.0);
    // The host renewed it, and then the line broke.
    let next = Token::random().unwrap();
    let mut known = pc.known();
    known["studio"]["next"] = next.reveal().into();
    private(&pc.home.join("settings/hosts.json"), &known.to_string());
    let (who2, text2) = (who.clone(), next.reveal().to_string());
    w.db(move |tx| accounts::renew(tx, &who2, &next, "here"));
    assert!(
        (days(&w, &old) - 40.0).abs() < 0.1,
        "nobody used the new one"
    );
    let o = pc.attempt(&["pull"]);
    assert!(
        o.status.success() && !text(&o).contains("note"),
        "{}",
        text(&o)
    );
    assert_eq!(token_of(&pc), text2);
    assert!(pc.known()["studio"].get("next").is_none());

    // The same, and nobody pulled until the old one was over.
    let who = older(&w, &text2, 50.0);
    let next = Token::random().unwrap();
    let mut known = pc.known();
    known["studio"]["next"] = next.reveal().into();
    private(&pc.home.join("settings/hosts.json"), &known.to_string());
    let text3 = next.reveal().to_string();
    w.db(move |tx| {
        accounts::renew(tx, &who, &next, "here")?;
        let old = "UPDATE tokens SET expires = created + 1 WHERE id = ?1";
        tx.run(old, [who.token])?;
        Ok(())
    });
    pc.sc(&["pull"]);
    assert_eq!(token_of(&pc), text3);

    // A copy of this computer's settings: only one of the two goes on, and
    // the other is told, at a pull that worked.
    older(&w, &text3, 50.0);
    let copy = w.computer("ada-copy");
    std::fs::create_dir(copy.home.join("settings")).unwrap();
    private(
        &copy.home.join("settings/hosts.json"),
        &pc.known().to_string(),
    );
    copy.sc(&["clone", "sc://studio/game", "game"]);
    copy.sc(&["pull"]);
    let o = pc.attempt(&["pull"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "{said}");
    assert!(
        said.contains("could not be renewed") && said.contains("sc host revoke"),
        "{said}"
    );
    assert!(copy.sc(&["pull"]).contains("up to date"));
}

#[test]
fn t354_a_host_that_asks_for_a_certificate_lets_in_who_has_one() {
    let mut w = studio();
    let pc = w.computer("ada-pc");
    pc.joined(&w.invite("ada"));
    w.stop();
    let own = ca();
    private(&w.root.join("clients.pem"), &own.as_ref().pem());
    let client_ca = w.root.join("clients.pem").display().to_string();
    w.more.push(("SC_HOST_CLIENT_CA", client_ca));
    w.run();
    let o = pc.attempt(&["clone", "sc://studio/game", "none"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let kp = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["ada-pc".into()])
        .unwrap()
        .signed_by(&kp, &own)
        .unwrap();
    private(&pc.home.join("me.pem"), &cert.pem());
    private(&pc.home.join("me.key"), &kp.serialize_pem());
    pc.sc(&["host", "certificate", "studio", "me.pem", "me.key"]);
    pc.sc(&["host", "test", "studio"]);
    // The same without a joined host, from the environment.
    let token = pc.known()["studio"]["token"].as_str().unwrap().to_string();
    let host = format!("sc://localhost:{}/game", w.port);
    let env = [
        ("SC_TOKEN", token.as_str()),
        ("SC_HOST_CA", "ca.pem"),
        ("SC_HOST_CLIENT_CERT", "me.pem"),
        ("SC_HOST_CLIENT_KEY", "me.key"),
    ];
    std::fs::copy(w.root.join("data/tls/ca.pem"), pc.home.join("ca.pem")).unwrap();
    let o = pc.try_with(&env, "", &["clone", &host, "game"]);
    // The host's certificate is for `sc-host`, not for `localhost`: it got as
    // far as that, which without a certificate it would not say.
    assert!(text(&o).contains("certificate"), "{}", text(&o));
    // At once, not after two minutes of trying again.
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
}

/// A host that answers every request with `said`, and an invite to it.
fn hostile(dir: &Path, said: Value) -> String {
    let ca = ca();
    std::fs::create_dir(dir).unwrap();
    hosted::certificate(&ca, dir);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let invite = Invite {
        name: "studio".into(),
        at: vec![l.local_addr().unwrap().to_string()],
        tls_name: "localhost".into(),
        ca: ca.as_ref().pem(),
        code: Token::random().unwrap().reveal().into(),
    };
    let tls = transport::server_config(
        transport::load_certs(&dir.join("cert.pem")).unwrap(),
        transport::load_key(&dir.join("key.pem")).unwrap(),
        None,
    )
    .unwrap();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            l.set_nonblocking(true).unwrap();
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            while let Ok((tcp, _)) = l.accept().await {
                let Ok(mut c) = transport::accept(tcp, tls.clone()).await else {
                    continue;
                };
                while let Ok(Some(f)) = c.recv().await {
                    let hello = serde_json::json!({ "protocol": 1, "who": "ada" });
                    let (kind, v) = match f.kind {
                        Kind::Hello => (Kind::Hello, &hello),
                        _ => (Kind::Answer, &said),
                    };
                    let f = sc::sync::frame(kind, f.stream, v).unwrap();
                    if c.send(&f).await.is_err() {
                        break;
                    }
                }
            }
        });
    });
    invite.text()
}

#[test]
fn t368_a_hosts_names_are_only_text_on_the_screen() {
    let w = World::new();
    let bad = "ada\u{1b}[2J\u{9b}1m\u{202e};rm -rf /\n    9  works    eve";
    let pc = w.computer("ada-pc");
    let evil = hostile(
        &w.root.join("evil"),
        serde_json::json!({ "who": bad, "expires": 1 }),
    );
    let o = pc.join(&evil);
    let said = text(&o);
    assert!(o.status.success(), "{said}");
    let harm = |s: &str| {
        s.contains(|c: char| c.is_control() && c != '\n' || c == '\u{202e}') || s.contains("rm -rf")
    };
    assert!(!harm(&said), "{said:?}");
    assert_eq!(said.trim_end().lines().count(), 2, "{said:?}");

    let line = serde_json::json!([{ "id": 1, "account": bad, "label": bad, "state": bad,
        "expires": i64::MAX, "last_used": i64::MIN, "this": true }]);
    let other = w.computer("ada-other");
    let mut known = pc.known();
    let at = Invite::read(&hostile(&w.root.join("evil2"), line)).unwrap();
    known["studio"]["at"] = at.at.clone().into();
    known["studio"]["ca"] = at.ca.clone().into();
    std::fs::create_dir(other.home.join("settings")).unwrap();
    private(&other.home.join("settings/hosts.json"), &known.to_string());
    let seen = |s: &str| {
        !s.contains(|c: char| c.is_control() && c != '\n' || c == '\u{202e}')
            && s.trim_end().lines().count() == 1
    };
    for json in [
        &["host", "devices", "studio"][..],
        &["host", "devices", "studio", "--json"],
    ] {
        let said = other.sc(json);
        assert!(seen(&said), "{said:?}");
        // Nor hidden in the JSON, where it would come out again.
        assert!(!said.contains("\\u"), "{said:?}");
    }
}

#[test]
fn t351_an_invite_is_not_used_up_with_nothing_to_show_for_it() {
    let mut w = studio();
    let pc = w.computer("ada-pc");
    // The host took it, and then the list of hosts could not be written.
    let first = w.invite("ada");
    let blocked = pc.home.join("settings/hosts.json.tmp");
    std::fs::create_dir_all(&blocked).unwrap();
    assert!(!pc.join(&first).status.success());
    std::fs::remove_dir(&blocked).unwrap();
    pc.joined(&first);
    // The host took it, and this computer went off before it heard so.
    let second = w.invite("ada");
    w.stop();
    let o = pc.join(&second);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let t = std::fs::read(pc.home.join("settings/joining.json")).unwrap();
    let (_, token): (String, String) = serde_json::from_slice(&t).unwrap();
    let code = Token::parse(&Invite::read(&second).unwrap().code).unwrap();
    let new = Token::parse(&token).unwrap();
    w.db(move |tx| accounts::join(tx, &code, &new, None, "here"))
        .unwrap();
    w.run();
    pc.joined(&second);
    assert_eq!(token_of(&pc), token);
    pc.sc(&["host", "test", "studio"]);
    assert!(!pc.home.join("settings/joining.json").exists());
}

/// A database alone, for what takes a year.
fn quiet() -> World {
    let w = World::new();
    w.db(|tx| {
        accounts::add_account(tx, "ada", None, false, 1 << 30)?;
        accounts::add_account(tx, "builder", Some(("ada", "model-5")), false, 1 << 30)?;
        accounts::add_repository(tx, "game", 1 << 30)?;
        accounts::set_grant(tx, "ada", "game", Some(Admin))?;
        accounts::set_grant(tx, "builder", "game", Some(Push))
    });
    w
}

fn new(tx: &Tx<'_>, who: &str, only: &[(String, accounts::Permission)]) -> (Token, Who) {
    let t = Token::random().unwrap();
    accounts::make_token(tx, &t, who, "x", None, only).unwrap();
    let w = accounts::sign_in(tx, &t).unwrap().unwrap();
    (t, w)
}

fn invited(tx: &Tx<'_>, who: &str, only: &[(String, accounts::Permission)]) -> Token {
    let code = Token::random().unwrap();
    accounts::make_invite(tx, &code, who, "pc", Duration::from_secs(60), only).unwrap();
    code
}

#[test]
fn t351_an_invite_does_one_thing_once() {
    let w = quiet();
    w.db(|tx| {
        let game = [("game".to_string(), Read)];
        let code = invited(tx, "ada", &game);
        assert!(accounts::sign_in(tx, &code)?.is_none(), "it is no token");
        let (a, b) = (Token::random()?, Token::random()?);
        let join = |c: &Token, t: &Token| accounts::join(tx, c, t, None, "here");
        assert!(join(&a, &b)?.is_none(), "no such code");
        let who = join(&code, &a)?.unwrap();
        assert_eq!(who.name, "ada");
        // Asked again after a lost answer: the same. For another token: no.
        assert_eq!(join(&code, &a)?.unwrap().token, who.token);
        assert!(join(&code, &b)?.is_none());
        assert!(accounts::sign_in(tx, &b)?.is_none());
        // With the invite's limits, and no renewing or ending of others.
        let may = |need| accounts::allow(tx, who.token, "game", need);
        assert!(matches!(may(Read)?, accounts::Verdict::Yes { .. }));
        assert!(!matches!(may(Push)?, accounts::Verdict::Yes { .. }));
        assert!(!who.for_themselves());
        // Another person's working token does not make a used code work.
        let (other, _) = new(tx, "builder", &[]);
        assert!(join(&code, &other)?.is_none());

        let late = invited(tx, "ada", &[]);
        tx.run(
            "UPDATE tokens SET created = 1, expires = 2 WHERE id = (SELECT max(id) FROM tokens)",
            (),
        )?;
        assert!(join(&late, &b)?.is_none(), "too late");
        let off = invited(tx, "ada", &[]);
        accounts::set_active(tx, "ada", false)?;
        assert!(join(&off, &b)?.is_none(), "switched off");
        accounts::set_active(tx, "ada", true)?;
        let id: i64 = tx
            .one("SELECT max(id) FROM tokens WHERE invite = 1", (), |r| {
                r.get(0)
            })?
            .unwrap();
        assert!(
            tx.run("UPDATE tokens SET invite = 0 WHERE id = ?1", [id])
                .is_err()
        );
        assert!(accounts::rotate(tx, id, &b, Duration::ZERO).is_err());
        let long = Duration::from_secs(15 * 24 * 3600);
        assert!(accounts::make_invite(tx, &b, "ada", "", long, &[]).is_err());
        Ok(())
    });
}

#[test]
fn t353_renewing_has_an_end_and_is_for_people() {
    let w = quiet();
    w.db(|tx| {
        let renew = |w: &Who, t: &Token| accounts::renew(tx, w, t, "here");
        let (_, agent) = new(tx, "builder", &[]);
        let (_, limited) = new(tx, "ada", &[("game".into(), Push)]);
        let t = Token::random()?;
        assert!(renew(&agent, &t).is_err());
        assert!(renew(&limited, &t).is_err());

        let (first, mut now) = new(tx, "ada", &[]);
        let age = |t: i64, days: i64| {
            tx.run(
                "UPDATE tokens SET created = created - ?2, expires = expires - ?2 WHERE id = ?1",
                (t, days * DAY),
            )
        };
        // Fresh: nothing to gain.
        assert!(renew(&now, &t).is_err());
        age(now.token, 80)?;
        let now_again = accounts::still(tx, now.token)?.unwrap();
        let next = renew(&now_again, &t)?;
        assert_eq!(
            renew(&now_again, &t)?.token,
            next.token,
            "after a lost answer"
        );
        accounts::used(tx, next.token)?;
        let old = accounts::sign_in(tx, &first)?.unwrap();
        assert!(old.expires <= now_ms() + DAY);
        // Again and again, but not for ever: the next ones know when the first
        // was made.
        now = next;
        let born = "SELECT born FROM tokens WHERE id = ?1";
        let start: i64 = tx.one(born, [now.token], |r| r.get(0))?.unwrap();
        assert!((now_ms() - start - 80 * DAY).abs() < 60_000);
        assert!(
            tx.run("UPDATE tokens SET born = 5 WHERE id = ?1", [now.token])
                .is_err()
        );
        // Made 400 days ago, one day left.
        let (_, old) = new(tx, "ada", &[]);
        tx.run(
            "UPDATE tokens SET created = created - ?2, expires = ?3 WHERE id = ?1",
            (old.token, 400 * DAY, now_ms() + DAY),
        )?;
        let old = accounts::still(tx, old.token)?.unwrap();
        let e = renew(&old, &Token::random()?).unwrap_err().to_string();
        assert!(e.contains("new invite"), "{e}");
        Ok(())
    });
}

/// As if `days` had gone by for token `t`.
fn age(tx: &Tx<'_>, t: i64, days: f64) -> Who {
    let ms = (days * DAY as f64) as i64;
    tx.run(
        "UPDATE tokens SET created = created - ?2, expires = expires - ?2 WHERE id = ?1",
        (t, ms),
    )
    .unwrap();
    accounts::still(tx, t).unwrap().unwrap()
}

/// Renews `w`, and signs in with what that gave.
fn renewed(tx: &Tx<'_>, w: &Who) -> Who {
    let t = Token::random().unwrap();
    accounts::renew(tx, w, &t, "here").unwrap();
    let w = accounts::sign_in(tx, &t).unwrap().unwrap();
    accounts::used(tx, w.token).unwrap();
    w
}

fn works(tx: &Tx<'_>, w: &Who) -> bool {
    accounts::still(tx, w.token).unwrap().is_some()
}

fn working(tx: &Tx<'_>) -> i64 {
    let n = "SELECT count(*) FROM tokens WHERE revoked IS NULL AND expires > ?1";
    tx.one(n, [now_ms()], |r| r.get(0)).unwrap().unwrap()
}

#[test]
fn t366_ending_one_sign_in_ends_all_that_came_of_it() {
    let w = quiet();
    w.db(|tx| {
        let (_, desk) = new(tx, "ada", &[]);
        // Five ways to name the lost laptop: its invite, and any of its
        // tokens, ended by themselves long ago or not.
        for which in 0..5 {
            let code = invited(tx, "ada", &[]);
            let first = Token::random()?;
            let first = accounts::join(tx, &code, &first, None, "here")?.unwrap();
            let invite: i64 = tx
                .one("SELECT max(id) FROM tokens WHERE invite = 1", (), |r| {
                    r.get(0)
                })?
                .unwrap();
            let second = renewed(tx, &age(tx, first.token, 80.0));
            let third = renewed(tx, &age(tx, second.token, 80.0));
            // Renewed, and the answer got lost: nobody knows of this one.
            let thief = Token::random()?;
            let fourth = accounts::renew(tx, &age(tx, third.token, 80.0), &thief, "there")?;
            assert!(works(tx, &third) && works(tx, &fourth));
            let id = [invite, first.token, second.token, third.token, fourth.token][which];
            if which % 2 == 0 {
                accounts::revoke(tx, id)?;
            } else {
                accounts::revoke_own(tx, &desk, id, "here")?;
            }
            for t in [&first, &second, &third, &fourth] {
                assert!(!works(tx, t), "{which}: {} still works", t.token);
            }
            assert!(accounts::revoke(tx, id).is_err(), "nothing is left to end");
            // What had its own beginning goes on.
            assert!(works(tx, &desk));
        }
        Ok(())
    });
}

#[test]
fn t366_a_stolen_token_makes_no_others_and_the_list_shows_what_works() {
    let w = quiet();
    w.db(|tx| {
        let renew = |w: &Who| accounts::renew(tx, w, &Token::random()?, "there");
        let (_, desk) = new(tx, "ada", &[]);
        let (_, stolen) = new(tx, "ada", &[]);
        let e = renew(&stolen).unwrap_err().to_string();
        assert!(e.contains("last"), "{e}");
        assert!(renew(&age(tx, stolen.token, 44.0)).is_err());
        // Then it can, and however often it does, one place more is taken.
        let old = age(tx, stolen.token, 2.0);
        for _ in 0..60 {
            renew(&old)?;
        }
        assert_eq!(working(tx), 3);
        // Hundreds that are over do not hide the ones that work.
        for _ in 0..250 {
            let (_, t) = new(tx, "ada", &[]);
            accounts::revoke(tx, t.token)?;
        }
        let all = accounts::own_tokens(tx, &desk)?;
        let of = |state: &str| all.iter().filter(|t| t.state == state).count();
        assert_eq!((of("works"), all[0].state.as_str()), (2, "works"));
        assert_eq!(all[1].state, "works", "first those");
        assert!(all.iter().any(|t| t.this && t.id == desk.token));
        assert_eq!(accounts::tokens(tx)?[2].revoked, None);
        Ok(())
    });
}

#[test]
fn t367_renewing_takes_no_place_and_a_lost_answer_costs_nothing() {
    let w = quiet();
    w.db(|tx| {
        // All 50 places of a person are taken.
        let mut one = new(tx, "ada", &[]).1;
        for _ in 1..50 {
            new(tx, "ada", &[]);
        }
        one = age(tx, one.token, 50.0);
        let lost = accounts::renew(tx, &one, &Token::random()?, "here")?;
        // Nobody signed in with it: the old one is as good as before.
        let now = accounts::still(tx, one.token)?.unwrap();
        assert_eq!(now.expires, one.expires);
        let next = renewed(tx, &one);
        assert!(!works(tx, &lost), "in its place, not beside it");
        assert_eq!(working(tx), 51);
        // Whatever still runs with the old one has a day.
        let now = accounts::still(tx, one.token)?.unwrap();
        assert!(now.expires <= now_ms() + DAY);
        // From then on the old one, wherever a copy of it is, takes nobody's
        // place.
        let e = accounts::renew(tx, &now, &Token::random()?, "there").unwrap_err();
        assert!(e.to_string().contains("already"), "{e}");
        assert!(works(tx, &next));
        let last = renewed(tx, &age(tx, next.token, 50.0));
        assert!(!works(tx, &one) && works(tx, &next) && works(tx, &last));
        Ok(())
    });
}

fn rows(tx: &Tx<'_>, line_of: i64) -> i64 {
    let n = "SELECT count(*) FROM tokens WHERE line = (SELECT line FROM tokens WHERE id = ?1)";
    tx.one(n, [line_of], |r| r.get(0)).unwrap().unwrap()
}

/// T395: an old sign-in can ask for a new one again and again, and each took
/// a row, that the list of sign-ins then went through.
#[test]
fn t395_a_sign_in_that_is_renewed_without_end_takes_a_few_rows() {
    let w = quiet();
    w.db(|tx| {
        let renew = |w: &Who, t: &Token| accounts::renew(tx, w, t, "here");
        let (t, ten) = (Token::random()?, Duration::from_secs(10 * 24 * 3600));
        accounts::make_token(tx, &t, "ada", "x", Some(ten), &[])?;
        let first = accounts::sign_in(tx, &t)?.unwrap();
        let mut now = age(tx, first.token, 6.0);
        let mine = Token::random()?;
        let kept = renew(&now, &mine)?;
        for _ in 0..200 {
            renew(&now, &Token::random()?)?;
            assert_eq!(rows(tx, first.token), 2);
        }
        assert!(!works(tx, &kept), "each took the place of the one before");
        // Whose answer was lost, and who heard nothing for as long as that
        // went on, asks for the same one again and has it.
        let again = renew(&now, &mine)?;
        assert_eq!(renew(&now, &mine)?.token, again.token);
        assert_eq!(rows(tx, first.token), 2);
        accounts::used(tx, again.token)?;
        assert!(renew(&now, &Token::random()?).is_err(), "it is in use");
        now = again;

        // Those that were used stay, so any number ends the line.
        for i in 3..12 {
            let old = age(tx, now.token, 6.0);
            for _ in 0..5 {
                renew(&old, &Token::random()?)?;
            }
            now = renewed(tx, &old);
            assert_eq!(rows(tx, first.token), i);
        }
        // Also the numbers of what nobody noted as used but went on from.
        let quiet = renew(&age(tx, now.token, 6.0), &Token::random()?)?;
        let last = renew(&age(tx, quiet.token, 6.0), &Token::random()?)?;
        let last = renew(&age(tx, last.token, 6.0), &Token::random()?)?;
        assert!(works(tx, &last) && !works(tx, &quiet));
        let (_, desk) = new(tx, "ada", &[]);
        let ended = accounts::revoke(tx, quiet.token)?;
        assert!(ended.contains(&last.token) && !works(tx, &last));
        // The list still knows when it was used last, from one that is over.
        tx.run("UPDATE tokens SET last_used = 7 WHERE id = ?1", [now.token])?;
        tx.run(
            "UPDATE tokens SET last_used = NULL WHERE line = ?1 AND id <> ?2",
            (first.token, now.token),
        )?;
        accounts::tidy(tx, desk.account)?;
        assert_eq!(rows(tx, last.token), 2);
        let all = accounts::own_tokens(tx, &desk)?;
        let it = all.iter().find(|t| t.id == last.token).unwrap();
        assert_eq!((&*it.state, it.last_used), ("revoked", Some(7)));
        Ok(())
    });
}

/// T395: nor do those that are over pile up.
#[test]
fn t395_sign_ins_that_are_over_go_and_what_they_say_stays_as_long_as_it_counts() {
    let w = quiet();
    w.db(|tx| {
        let count = || -> i64 {
            tx.one("SELECT count(*) FROM tokens", (), |r| r.get(0))
                .unwrap()
                .unwrap()
        };
        let there = |id: i64| {
            tx.one("SELECT 1 FROM tokens WHERE id = ?1", [id], |_| Ok(()))
                .unwrap()
                .is_some()
        };
        let many = || {
            for _ in 0..250 {
                let (_, t) = new(tx, "ada", &[("game".into(), Read)]);
                accounts::revoke(tx, t.token).unwrap();
            }
        };
        let game = [("game".to_string(), Push)];
        let (_, limited) = new(tx, "ada", &game);
        // An invite that was used gives the same answer again.
        let (code, pc) = (invited(tx, "ada", &[]), Token::random()?);
        let join = || accounts::join(tx, &code, &pc, None, "here");
        let joined = join()?.unwrap();
        // One that was replaced by hand, and what replaced it is over too.
        let (_, old) = new(tx, "ada", &[]);
        let old = age(tx, old.token, 50.0);
        let copy = accounts::renew(tx, &old, &Token::random()?, "there")?;
        let days = Duration::from_secs(60 * 24 * 3600);
        let by_hand = accounts::rotate(tx, copy.token, &Token::random()?, days)?;
        accounts::revoke(tx, by_hand)?;
        // The builder's own are not touched by what ada does.
        let (_, agent) = new(tx, "builder", &[]);
        accounts::revoke(tx, agent.token)?;
        many();
        assert!(count() <= 200 + 10, "{}", count());
        assert!(there(agent.token));
        assert_eq!(join()?.unwrap().token, joined.token);
        assert!(matches!(
            accounts::allow(tx, limited.token, "game", Push)?,
            accounts::Verdict::Yes { .. }
        ));
        for t in [&old, &copy] {
            let t = age(tx, t.token, 1.0);
            let e = accounts::renew(tx, &t, &Token::random()?, "there").unwrap_err();
            assert!(e.to_string().contains("replaced"), "{e}");
        }
        // The newest are the ones that stay, in the list as well.
        let all = accounts::own_tokens(tx, &limited)?;
        assert!(all.iter().filter(|t| t.state == "revoked").count() >= 199);
        assert!(there(all[5].id));

        // After a month they go by themselves; what works does not.
        assert_eq!(accounts::tidy(tx, agent.account)?, 0);
        assert_eq!(accounts::untidy(tx)?.len(), 2);
        tx.run(
            "UPDATE tokens SET created = created - ?1, expires = expires - ?1 WHERE revoked IS NOT NULL",
            [120 * DAY],
        )?;
        for a in accounts::untidy(tx)? {
            accounts::tidy(tx, a)?;
        }
        assert!(!there(agent.token));
        // The invite, what came of it, the limited one and the replaced line.
        assert_eq!(count(), 6, "{:?}", accounts::tokens(tx)?);
        assert!(works(tx, &joined) && works(tx, &limited) && works(tx, &old));
        assert!(!there(9999) && tx.run("DELETE FROM tokens WHERE id = ?1", [old.token]).is_err());
        Ok(())
    });
}

/// T395: rows that are there already, however many, cost one pass.
#[test]
fn t395_a_list_of_sign_ins_costs_one_pass_over_them() {
    let w = quiet();
    w.db(|tx| {
        let (_, desk) = new(tx, "ada", &[]);
        let (_, builder) = new(tx, "builder", &[]);
        // Half in one line, and half in lines of ten; every one is over.
        tx.run(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000)
             INSERT INTO tokens (account, hash, label, limited, created, expires, revoked, last_used, line, life)
             SELECT CASE i % 20 WHEN 11 THEN ?2 ELSE ?1 END, randomblob(32), 'old', 0, 5, 9, 7, CASE i WHEN 20000 THEN i END,
                    CASE i % 2 WHEN 0 THEN ?3 ELSE 100000 + i / 20 END, 4 FROM n",
            (desk.account, builder.account, desk.token),
        )?;
        let began = std::time::Instant::now();
        let all = accounts::own_tokens(tx, &desk)?;
        let took = began.elapsed();
        assert!(took < Duration::from_secs(1), "{took:?}");
        assert_eq!(all.len(), 2 + 200);
        assert!(all.iter().any(|t| t.id == desk.token && t.this && t.last_used == Some(20000)));
        // They go with the next few changes.
        for _ in 0..6 {
            new(tx, "ada", &[]);
        }
        let n = "SELECT count(*) FROM tokens WHERE account = ?1";
        let n: i64 = tx.one(n, [desk.account], |r| r.get(0))?.unwrap();
        assert!(n <= 1 + 1 + 6 + 200, "{n}");
        Ok(())
    });
}

#[test]
fn t366_a_token_that_was_replaced_by_hand_is_not_renewed() {
    let w = quiet();
    w.db(|tx| {
        let (_, old) = new(tx, "ada", &[]);
        let old = age(tx, old.token, 50.0);
        // Whoever has it was quicker, and still loses it.
        let copy = accounts::renew(tx, &old, &Token::random()?, "there")?;
        let day = Duration::from_secs(24 * 3600);
        let by_hand = accounts::rotate(tx, old.token, &Token::random()?, day)?;
        for t in [&old, &copy] {
            let t = accounts::still(tx, t.token)?.unwrap();
            assert!(t.expires <= now_ms() + DAY);
            assert!(accounts::renew(tx, &t, &Token::random()?, "there").is_err());
        }
        // The old one can be ended early, and the new one goes on.
        accounts::revoke(tx, old.token)?;
        assert!(!works(tx, &copy));
        assert!(accounts::still(tx, by_hand)?.is_some());
        Ok(())
    });
}

#[test]
fn t353_a_token_made_for_a_day_never_becomes_a_longer_one() {
    let w = quiet();
    w.db(|tx| {
        let t = Token::random()?;
        let day = Duration::from_secs(24 * 3600);
        accounts::make_token(tx, &t, "ada", "x", Some(day), &[])?;
        let mut now = accounts::sign_in(tx, &t)?.unwrap();
        assert!(accounts::renew(tx, &now, &Token::random()?, "here").is_err());
        for _ in 0..5 {
            now = renewed(tx, &age(tx, now.token, 0.6));
            assert!(now.expires <= now_ms() + DAY, "{}", now.expires);
        }
        Ok(())
    });
}

#[test]
fn t351_a_person_sees_and_ends_their_own_tokens_only() {
    let w = quiet();
    w.db(|tx| {
        accounts::add_account(tx, "bob", None, false, 1 << 30)?;
        let (_, ada) = new(tx, "ada", &[]);
        let (_, agent) = new(tx, "builder", &[]);
        let (_, bob) = new(tx, "bob", &[]);
        let all = accounts::own_tokens(tx, &ada)?;
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|t| t.account != "bob" && t.state == "works"));
        assert!(accounts::revoke_own(tx, &ada, bob.token, "here").is_err());
        assert!(accounts::still(tx, bob.token)?.is_some());
        accounts::revoke_own(tx, &ada, agent.token, "here")?;
        assert!(accounts::still(tx, agent.token)?.is_none());
        assert!(accounts::revoke_own(tx, &ada, agent.token, "here").is_err());
        Ok(())
    });
}

#[test]
fn t352_setting_up_again_keeps_what_people_trust() {
    let w = World::new();
    let d = DataDir::open(&w.root.join("data"), Use::Host).unwrap();
    let about = |name: &str, at: &[&str]| About {
        name: name.into(),
        at: at.iter().map(ToString::to_string).collect(),
    };
    for (name, at) in [
        ("", &["a"][..]),
        ("a/b", &["a"]),
        ("studio", &[]),
        ("studio", &["a b"]),
        ("studio", &["a"; 9]),
    ] {
        assert!(
            setup::set_up(&d, &about(name, at), now_ms()).is_err(),
            "{name} {at:?}"
        );
    }
    assert!(setup::about(&d).unwrap().is_none());
    let f = setup::set_up(&d, &about("studio", &["a"]), now_ms()).unwrap();
    let read = |p: &Path| std::fs::read(p).unwrap();
    let (ca, key, cert) = (read(&f.ca), read(&f.key), read(&f.cert));
    setup::set_up(&d, &about("other", &["b"]), now_ms()).unwrap();
    assert!(read(&f.ca) == ca && read(&f.key) == key && read(&f.cert) != cert);
    assert_eq!(setup::about(&d).unwrap().unwrap().at, ["b"]);
    #[cfg(unix)]
    for p in [&f.key, &f.ca, &d.root().join("tls/ca.key")] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(p.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
    // Without its key the CA cannot go on, and is not replaced in silence.
    std::fs::rename(d.root().join("tls/ca.key"), w.root.join("ca.key")).unwrap();
    let e = setup::set_up(&d, &about("studio", &["a"]), now_ms());
    assert!(e.unwrap_err().to_string().contains("backup"));
    assert!(read(&f.ca) == ca);
}
