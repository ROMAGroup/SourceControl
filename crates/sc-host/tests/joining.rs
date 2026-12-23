//! The two programs together, as people use them: a machine is made a host,
//! people join it with an invite and work from there, wherever they are.

mod hosted;

use hosted::{LONG, ca, private};
use rcgen::{CertificateParams, KeyPair};
use sc::host::{Client, Way};
use sc::hosts::{Known, address};
use sc::remote::RemoteError;
use sc_host::accounts::{self, AccountError, Permission::*, Token, Who};
use sc_host::clock::now_ms;
use sc_host::db::{self, Db, Tx};
use sc_host::dir::{DataDir, Use};
use sc_host::setup::{self, About};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

const DAY: i64 = 24 * 3_600_000;

/// The `sc` of this source, whatever this test was started with.
fn sc() -> &'static Path {
    static SC: OnceLock<PathBuf> = OnceLock::new();
    SC.get_or_init(|| {
        let done = Command::new(env!("CARGO"))
            .args(["build", "-q", "-p", "sc", "--bin", "sc"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .status()
            .unwrap();
        assert!(done.success());
        let here = Path::new(env!("CARGO_BIN_EXE_sc-host"));
        here.with_file_name(format!("sc{}", std::env::consts::EXE_SUFFIX))
    })
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// A machine that is a host, and people's computers.
struct World {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    port: u16,
    more: Vec<(&'static str, String)>,
    host: Option<Child>,
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop();
    }
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

impl World {
    fn new() -> World {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        World {
            _tmp: tmp,
            root,
            port: free_port(),
            more: Vec::new(),
            host: None,
        }
    }

    fn host_command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sc-host"));
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("SC_") {
                c.env_remove(k);
            }
        }
        c.env("SC_HOST_DATA", self.root.join("data"))
            .env("SC_HOST_LISTEN", format!("127.0.0.1:{}", self.port))
            .env("SC_HOST_FREE_GB", "0")
            .envs(self.more.iter().map(|(k, v)| (k, v)));
        c
    }

    fn try_host(&self, args: &[&str]) -> Output {
        self.host_command().args(args).output().unwrap()
    }

    fn host(&self, args: &[&str]) -> String {
        let o = self.try_host(args);
        assert!(o.status.success(), "{args:?}: {}", text(&o));
        String::from_utf8(o.stdout).unwrap()
    }

    /// Starts the host and waits until it listens.
    fn run(&mut self) {
        let mut child = self
            .host_command()
            .arg("run")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let mut said = Vec::new();
        loop {
            let Some(Ok(l)) = lines.next() else {
                panic!("it did not start: {said:?}");
            };
            let up = l.ends_with(" ready");
            said.push(l);
            if up {
                break;
            }
        }
        std::thread::spawn(move || for _ in lines {});
        self.host = Some(child);
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.host.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn computer(&self, name: &str) -> Computer {
        let home = self.root.join(name);
        std::fs::create_dir(&home).unwrap();
        Computer {
            home,
            person: name.split('-').next().unwrap().into(),
        }
    }

    fn invite(&self, who: &str) -> String {
        let v = self.host(&["--json", "invite", who]);
        let v: Value = serde_json::from_str(&v).unwrap();
        v["invite"].as_str().unwrap().into()
    }

    fn db<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Tx<'_>) -> Result<T, AccountError> + Send + 'static,
    ) -> T {
        let d = DataDir::for_command(&self.root.join("data")).unwrap();
        let db = Db::open(&d, db::Settings::default()).unwrap();
        let out = db.write("act", LONG, f).unwrap();
        db.close().unwrap();
        out
    }
}

struct Computer {
    home: PathBuf,
    person: String,
}

impl Computer {
    fn try_with(&self, env: &[(&str, &str)], stdin: &str, args: &[&str]) -> Output {
        let mut c = Command::new(sc());
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("SC_") {
                c.env_remove(k);
            }
        }
        let mut p = c
            .current_dir(if self.home.join("game/.sc").exists() {
                self.home.join("game")
            } else {
                self.home.clone()
            })
            .env("SC_HOME", self.home.join("settings"))
            .envs(env.iter().copied())
            .args(["--person", &self.person])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may not want any.
        let _ = p.stdin.take().unwrap().write_all(stdin.as_bytes());
        p.wait_with_output().unwrap()
    }

    fn attempt(&self, args: &[&str]) -> Output {
        self.try_with(&[], "", args)
    }

    fn sc(&self, args: &[&str]) -> String {
        let o = self.attempt(args);
        assert!(o.status.success(), "{args:?}: {}", text(&o));
        String::from_utf8(o.stdout).unwrap()
    }

    fn join(&self, invite: &str) -> Output {
        self.try_with(&[], &format!("{invite}\n"), &["host", "join", "-"])
    }

    fn joined(&self, invite: &str) {
        let o = self.join(invite);
        assert!(o.status.success(), "{}", text(&o));
    }

    fn known(&self) -> Value {
        let t = std::fs::read(self.home.join("settings/hosts.json")).unwrap();
        serde_json::from_slice(&t).unwrap()
    }

    fn devices(&self) -> Vec<Value> {
        serde_json::from_str(&self.sc(&["host", "devices", "studio", "--json"])).unwrap()
    }

    fn work(&self, file: &str) {
        let dir = self.home.join("game");
        std::fs::write(dir.join(file), format!("{file} by {}", self.person)).unwrap();
        self.sc(&["commit", "-m", file]);
        self.sc(&["push"]);
    }
}

/// A host called studio, with a repository, and ada, who may push to it.
fn studio() -> World {
    let mut w = World::new();
    let at = format!("127.0.0.1:{}", w.port);
    w.host(&["setup", "--name", "studio", "--at", &at]);
    w.host(&["account", "add", "ada"]);
    w.host(&["repository", "add", "game"]);
    w.host(&["grant", "ada", "game", "admin"]);
    w.run();
    w
}

#[test]
fn t251_people_join_with_an_invite_and_work_with_nothing_else_set() {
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
fn t252_a_host_is_found_at_whichever_address_works_and_nobody_else_gets_the_token() {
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

#[test]
fn t253_a_token_that_is_used_does_not_end_while_someone_travels() {
    let w = studio();
    let pc = w.computer("ada-pc");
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
    pc.sc(&["clone", "sc://studio/game", "one"]);
    let new = pc.known()["studio"]["token"].as_str().unwrap().to_string();
    assert_ne!(new, old);
    let life = |t: &str| {
        let t = Token::parse(t).unwrap();
        let w = w.db(move |tx| Ok(accounts::sign_in(tx, &t)?)).unwrap();
        (w.expires - now_ms()) as f64 / DAY as f64
    };
    assert!((life(&new) - 90.0).abs() < 0.1, "{}", life(&new));
    assert!((life(old) - 1.0).abs() < 0.1, "{}", life(old));
    // With plenty of time left, it stays.
    pc.sc(&["clone", "sc://studio/game", "two"]);
    assert_eq!(pc.known()["studio"]["token"], new);
}

#[test]
fn t254_a_host_that_asks_for_a_certificate_lets_in_who_has_one() {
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
fn t251_an_invite_does_one_thing_once() {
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
fn t253_renewing_has_an_end_and_is_for_people() {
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

#[test]
fn t251_a_person_sees_and_ends_their_own_tokens_only() {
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
fn t252_setting_up_again_keeps_what_people_trust() {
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
