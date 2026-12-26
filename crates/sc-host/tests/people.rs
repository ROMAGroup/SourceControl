//! Who may do what: tokens, permissions, quotas, limits and the record.

#[path = "hosted/exe.rs"]
mod exe;

use sc_host::DbError;
use sc_host::accounts::{self, AccountError, Permission::*, Token, Verdict, Who};
use sc_host::db::{Db, Settings, Tx};
use sc_host::dir::{DataDir, RESTORING, Use};
use sc_host::limits::{Cost, Key, Limiter, Rate, Rates, place_name, places};
use sc_host::quota::{self, NoRoom};
use sc_host::record::{self, Floods, Line, Outcome};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const LONG: Duration = Duration::from_secs(30);
const GB: u64 = 1_000_000_000;

struct Host {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

/// [`DataDir::open`], patient: a program that another test starts holds this
/// one's locks for a moment, until it runs.
fn data(root: &Path, how: Use) -> DataDir {
    for _ in 0..10_000 {
        match DataDir::open(root, how) {
            Err(DbError::InUse(_)) => std::thread::sleep(Duration::from_millis(1)),
            other => return other.unwrap(),
        }
    }
    panic!("{} is in use", root.display());
}

fn host() -> (Host, DataDir, Db) {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap().join("data");
    let d = data(&root, Use::Host);
    let db = Db::open(&d, Settings::default()).unwrap();
    // ada may push to `game` and read `tools`; her agent may push to both.
    act(&db, |tx| {
        accounts::add_account(tx, "ada", None, true, GB)?;
        accounts::add_account(tx, "bob", None, false, GB)?;
        accounts::add_account(tx, "builder", Some(("ada", "model-5")), false, GB)?;
        for r in ["game", "tools", "secret-plan"] {
            accounts::add_repository(tx, r, 10 * GB)?;
        }
        accounts::set_grant(tx, "ada", "game", Some(Push))?;
        accounts::set_grant(tx, "ada", "tools", Some(Read))?;
        accounts::set_grant(tx, "builder", "game", Some(Push))?;
        accounts::set_grant(tx, "builder", "tools", Some(Push))
    })
    .unwrap();
    (Host { _tmp: tmp, root }, d, db)
}

fn act<T: Send + 'static>(
    db: &Db,
    f: impl FnOnce(&Tx<'_>) -> Result<T, AccountError> + Send + 'static,
) -> Result<T, AccountError> {
    db.write("act", LONG, f)
}

fn token(db: &Db, who: &'static str, only: &[(&str, accounts::Permission)]) -> (i64, String) {
    let only: Vec<_> = only.iter().map(|(r, p)| (r.to_string(), *p)).collect();
    act(db, move |tx| {
        let t = Token::random()?;
        let id = accounts::make_token(tx, &t, who, "test", None, &only)?;
        Ok((id, t.reveal().to_string()))
    })
    .unwrap()
}

fn sign_in(db: &Db, t: &str) -> Option<Who> {
    let t = Token::parse(t)?;
    db.read("sign in", |v| accounts::sign_in(v, &t)).unwrap()
}

fn ask(db: &Db, token: i64, repo: &str, need: accounts::Permission) -> &'static str {
    match db
        .read("ask", |v| accounts::allow(v, token, repo, need))
        .unwrap()
    {
        Verdict::Yes(..) => "yes",
        Verdict::SignInAgain => "sign in",
        Verdict::No(_) => "no",
        Verdict::Unknown(_) => "unknown",
    }
}

#[test]
fn t331_a_token_is_random_shown_once_and_kept_only_as_a_hash() {
    let (h, d, db) = host();
    let (_, a) = token(&db, "ada", &[]);
    let (_, b) = token(&db, "ada", &[]);
    assert_ne!(a, b);
    assert!(a.starts_with("sct_") && a.len() == 68);
    assert_eq!(sign_in(&db, &a).unwrap().name, "ada");
    let mut near = a.clone();
    let last = near.pop().unwrap();
    near.push(if last == '0' { '1' } else { '0' });
    for bad in [
        near.as_str(),
        "",
        "sct_",
        &a[4..],
        &a.to_uppercase(),
        &format!("{a} "),
    ] {
        assert!(sign_in(&db, bad).is_none(), "{bad:?}");
    }
    assert_eq!(format!("{:?}", Token::parse(&a).unwrap()), "Token(hidden)");
    db.close().unwrap();
    sc_host::backup::backup(&d, Default::default()).unwrap();
    // Windows lets nobody read a file that is locked.
    drop(d);
    let mut todo = vec![h.root.clone()];
    while let Some(p) = todo.pop() {
        if p.is_dir() {
            todo.extend(std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
        } else {
            let raw = std::fs::read(&p).unwrap();
            for part in [&a[..], &a[4..36]] {
                assert!(
                    !raw.windows(part.len()).any(|w| w == part.as_bytes()),
                    "the token is in {}",
                    p.display()
                );
            }
        }
    }
}

#[test]
fn t331_revoked_expired_and_switched_off_tokens_stop_at_once() {
    let (_h, _d, db) = host();
    let (id, t) = token(&db, "ada", &[]);
    assert_eq!(ask(&db, id, "game", Push), "yes");
    act(&db, move |tx| accounts::revoke(tx, id)).unwrap();
    assert!(sign_in(&db, &t).is_none());
    assert_eq!(ask(&db, id, "game", Read), "sign in");
    assert!(
        act(&db, move |tx| accounts::revoke(tx, id)).is_err(),
        "once"
    );

    // Switching a person off stops their agents too.
    let (id, t) = token(&db, "builder", &[]);
    act(&db, |tx| accounts::set_active(tx, "ada", false)).unwrap();
    assert!(sign_in(&db, &t).is_none());
    assert_eq!(ask(&db, id, "game", Read), "sign in");
    act(&db, |tx| accounts::set_active(tx, "ada", true)).unwrap();
    assert_eq!(ask(&db, id, "game", Read), "yes");

    let (id, t) = act(&db, |tx| {
        let t = Token::random()?;
        let id = accounts::make_token(tx, &t, "ada", "", Some(Duration::from_millis(30)), &[])?;
        Ok((id, t.reveal().to_string()))
    })
    .unwrap();
    std::thread::sleep(Duration::from_millis(60));
    assert!(sign_in(&db, &t).is_none());
    assert_eq!(ask(&db, id, "game", Read), "sign in");
    let too_long = Duration::from_secs(400 * 86400);
    assert!(
        act(&db, move |tx| accounts::make_token(
            tx,
            &Token::random()?,
            "ada",
            "",
            Some(too_long),
            &[]
        ))
        .is_err()
    );
}

/// Our own code asking for it must not be enough.
#[test]
fn t331_the_database_itself_refuses_to_give_a_token_more() {
    let (_h, _d, db) = host();
    let (id, _) = token(&db, "ada", &[("game", Read)]);
    for sql in [
        "UPDATE tokens SET expires = expires + 1 WHERE id = ?1",
        "UPDATE tokens SET limited = 0 WHERE id = ?1",
        "UPDATE tokens SET hash = zeroblob(32) WHERE id = ?1",
        "UPDATE tokens SET account = 2 WHERE id = ?1",
    ] {
        assert!(
            db.write("more", LONG, move |tx| tx.run(sql, [id])).is_err(),
            "{sql}"
        );
    }
    act(&db, move |tx| accounts::revoke(tx, id)).unwrap();
    let back = "UPDATE tokens SET revoked = NULL WHERE id = ?1";
    assert!(
        db.write("more", LONG, move |tx| tx.run(back, [id]))
            .is_err()
    );
}

#[test]
fn t331_a_rotated_token_overlaps_and_keeps_its_limits() {
    let (_h, _d, db) = host();
    let (old, old_text) = token(&db, "ada", &[("game", Read)]);
    let turn = |id: i64, overlap: Duration| {
        act(&db, move |tx| {
            let t = Token::random()?;
            Ok((
                accounts::rotate(tx, id, &t, overlap)?,
                t.reveal().to_string(),
            ))
        })
    };
    let (new, new_text) = turn(old, Duration::from_millis(200)).unwrap();
    assert!(sign_in(&db, &new_text).is_some());
    assert_eq!(ask(&db, new, "game", Read), "yes");
    assert_eq!(ask(&db, new, "game", Push), "no", "the limits came along");
    std::thread::sleep(Duration::from_millis(250));
    assert!(sign_in(&db, &old_text).is_none(), "the old one ended");
    assert!(turn(old, LONG).is_err(), "an ended token gives no new one");
}

#[test]
fn t332_the_token_decides_the_name() {
    let (_h, _d, db) = host();
    let by = sign_in(&db, &token(&db, "builder", &[]).1).unwrap().by();
    assert_eq!(by.person.as_deref(), Some("ada"));
    assert_eq!(by.agent.as_deref(), Some("builder"));
    assert_eq!(by.model.as_deref(), Some("model-5"));
    let by = sign_in(&db, &token(&db, "bob", &[]).1).unwrap().by();
    assert_eq!((by.person.as_deref(), by.agent), (Some("bob"), None));
    // No name can be taken for another's, or do anything in a log.
    for bad in ["ADA", "Ada"] {
        assert!(matches!(
            act(&db, move |tx| accounts::add_account(
                tx, bad, None, false, GB
            )),
            Err(AccountError::Taken(_))
        ));
    }
    let long = "x".repeat(65);
    for bad in [
        "",
        "аda",
        "a b",
        "a\n",
        "-a",
        "a-",
        "../x",
        "a/b",
        "a\u{202e}b",
        long.leak(),
    ] {
        assert!(
            act(&db, move |tx| accounts::add_account(
                tx, bad, None, false, GB
            ))
            .is_err(),
            "{bad:?}"
        );
        assert!(
            act(&db, move |tx| accounts::add_repository(tx, bad, GB)).is_err(),
            "{bad:?}"
        );
    }
    // An agent has a person, never another agent, and is never a host admin.
    assert!(
        act(&db, |tx| accounts::add_account(
            tx,
            "sub",
            Some(("builder", "m")),
            false,
            GB
        ))
        .is_err()
    );
    assert!(
        act(&db, |tx| accounts::add_account(
            tx,
            "sub",
            Some(("ada", "m")),
            true,
            GB
        ))
        .is_err()
    );
}

#[test]
fn t333_every_case_of_who_may_do_what() {
    let (_h, _d, db) = host();
    let (ada, _) = token(&db, "ada", &[]);
    let (bob, _) = token(&db, "bob", &[]);
    let (agent, _) = token(&db, "builder", &[]);
    let (narrow, _) = token(&db, "ada", &[("game", Read)]);
    let (wishful, _) = token(&db, "ada", &[("tools", Admin)]);
    #[rustfmt::skip]
    let cases = [
        (ada, "game", Push, "yes"), (ada, "game", Admin, "no"), (ada, "GAME", Read, "yes"),
        (ada, "tools", Read, "yes"), (ada, "tools", Push, "no"),
        (ada, "secret-plan", Read, "unknown"), (ada, "no-such-thing", Read, "unknown"),
        (bob, "game", Read, "unknown"),
        // Its own grant says push; its person may only read.
        (agent, "game", Push, "yes"), (agent, "tools", Read, "yes"), (agent, "tools", Push, "no"),
        (narrow, "game", Read, "yes"), (narrow, "game", Push, "no"), (narrow, "tools", Read, "unknown"),
        // A token's limits never give more than its account has.
        (wishful, "tools", Push, "no"), (wishful, "game", Read, "unknown"),
        (0, "game", Read, "sign in"), (9999, "game", Read, "sign in"),
    ];
    for (t, r, need, want) in cases {
        assert_eq!(ask(&db, t, r, need), want, "token {t} in {r} for {need:?}");
    }
    // The list of what one can see says the same for each.
    for t in [ada, bob, agent, narrow, wishful, 9999] {
        let mut want = Vec::new();
        for r in ["game", "secret-plan", "tools"] {
            let most = [Admin, Push, Read]
                .into_iter()
                .find(|p| ask(&db, t, r, *p) == "yes");
            want.extend(most.map(|p| (r.to_string(), p)));
        }
        let seen = db.read("visible", |v| accounts::visible(v, t)).unwrap();
        assert_eq!(seen, want, "token {t}");
    }
    // Taken from the person, it is gone from the agent.
    act(&db, |tx| accounts::set_grant(tx, "ada", "game", None)).unwrap();
    assert_eq!(ask(&db, agent, "game", Read), "unknown");
}

fn sc_host(root: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let o = Command::new(exe::host_exe())
        .arg("--data")
        .arg(root)
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    let v = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("{o:?}"));
    (o.status.code().unwrap(), v)
}

#[test]
fn t334_a_restore_never_gives_back_what_was_taken_away() {
    let (h, d, db) = host();
    let (kept, kept_text) = token(&db, "ada", &[]);
    let (gone, gone_text) = token(&db, "ada", &[]);
    let (_, bobs) = token(&db, "bob", &[]);
    act(&db, |tx| {
        accounts::set_grant(tx, "ada", "tools", Some(Push))
    })
    .unwrap();
    let b = sc_host::backup::backup(&d, Default::default()).unwrap();
    act(&db, move |tx| accounts::revoke(tx, gone)).unwrap();
    act(&db, |tx| accounts::set_active(tx, "bob", false)).unwrap();
    act(&db, |tx| {
        accounts::set_grant(tx, "ada", "tools", Some(Read))
    })
    .unwrap();
    act(&db, |tx| accounts::add_repository(tx, "newer", GB)).unwrap();
    db.close().unwrap();
    drop((db, d));

    let (code, said) = sc_host(&h.root, &["db", "restore", b.to_str().unwrap()]);
    assert_eq!((code, &said["tokens"]), (0, &2.into()), "{said}");
    let d = data(&h.root, Use::Host);
    let db = Db::open(&d, Settings::default()).unwrap();
    assert_eq!(ask(&db, kept, "newer", Read), "unknown", "it is the backup");
    assert_eq!(sign_in(&db, &kept_text).unwrap().name, "ada");
    assert_eq!(ask(&db, kept, "game", Push), "yes");
    assert!(
        sign_in(&db, &gone_text).is_none(),
        "a revoked token came back"
    );
    assert!(sign_in(&db, &bobs).is_none(), "someone who left came back");
    assert_ne!(
        ask(&db, kept, "tools", Push),
        "yes",
        "a permission came back"
    );
    let l = db.read("last", |v| record::latest(v, 1)).unwrap();
    assert_eq!(l[0].what, "database.restore");
    assert_eq!(record::check(&db, None).unwrap().problem, None);
    drop((db, d));

    // The present database is gone: nobody knows what was revoked.
    std::fs::remove_file(h.root.join("host.db")).unwrap();
    let (code, said) = sc_host(&h.root, &["db", "restore", b.to_str().unwrap()]);
    assert_eq!((code, &said["tokens"]), (0, &0.into()), "{said}");
    std::fs::remove_file(h.root.join("host.db")).unwrap();
    let (_, said) = sc_host(
        &h.root,
        &["db", "restore", "--keep-tokens", b.to_str().unwrap()],
    );
    assert_eq!(said["tokens"], 3);
}

/// Backs up, then takes from ada and bob what the backup still gives them.
fn taken_since_a_backup(d: &DataDir, db: &Db) -> PathBuf {
    act(db, |tx| accounts::set_grant(tx, "bob", "game", Some(Admin))).unwrap();
    let b = sc_host::backup::backup(d, Default::default()).unwrap();
    act(db, |tx| {
        accounts::set_grant(tx, "bob", "game", None)?;
        accounts::set_grant(tx, "ada", "tools", None)?;
        accounts::set_active(tx, "bob", false)
    })
    .unwrap();
    db.close().unwrap();
    b
}

/// Accounts that are on, and what they may do.
fn rights(root: &Path) -> (Vec<String>, Vec<(String, String)>) {
    let d = data(root, Use::Host);
    let db = Db::open(&d, Settings::default()).unwrap();
    db.read("rights", |v| {
        Ok::<_, DbError>((
            v.all(
                "SELECT name FROM accounts WHERE active = 1 ORDER BY name",
                [],
                |r| r.get(0),
            )?,
            v.all(
                "SELECT a.name, r.name FROM grants AS g JOIN accounts AS a ON a.id = g.account
                 JOIN repositories AS r ON r.id = g.repository ORDER BY a.name, r.name",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?,
        ))
    })
    .unwrap()
}

#[test]
fn t334_a_restore_run_again_after_a_kill_gives_no_right_back() {
    for step in [
        "nothing moved",
        "log moved",
        "all moved",
        "the new one is in",
    ] {
        let (h, d, db) = host();
        let b = taken_since_a_backup(&d, &db);
        drop((db, d));
        // The last right is taken away in the log only.
        let c = rusqlite::Connection::open(h.root.join("host.db")).unwrap();
        c.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        )
        .unwrap();
        c.execute(
            "DELETE FROM grants WHERE account = (SELECT id FROM accounts WHERE name = 'builder')",
            [],
        )
        .unwrap();
        drop(c);
        // As a kill leaves it.
        std::fs::write(
            h.root.join(RESTORING),
            "A restore moves files here.\nput aside in: replaced-x\n\n",
        )
        .unwrap();
        let aside = h.root.join("replaced-x");
        std::fs::create_dir(&aside).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&aside, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let files: &[&str] = match step {
            "nothing moved" => &[],
            "log moved" => &["host.db-shm", "host.db-wal"],
            _ => &["host.db-shm", "host.db-wal", "host.db"],
        };
        for f in files {
            std::fs::rename(h.root.join(f), aside.join(f)).unwrap();
        }
        if step == "the new one is in" {
            std::fs::copy(&b, h.root.join("host.db")).unwrap();
        }
        let (code, said) = sc_host(&h.root, &["db", "restore", b.to_str().unwrap()]);
        assert_eq!((code, &said["rights_known"]), (0, &true.into()), "{said}");
        let (on, may) = rights(&h.root);
        assert_eq!(on, ["ada", "builder"], "{step}");
        assert_eq!(may, [("ada".into(), "game".into())], "{step}");
    }
}

#[test]
fn t334_without_the_replaced_database_nobody_has_a_right_left() {
    let (h, d, db) = host();
    let b = taken_since_a_backup(&d, &db);
    drop((db, d));
    // A marker that does not say where the old files are.
    std::fs::write(h.root.join(RESTORING), b"").unwrap();
    std::fs::rename(h.root.join("host.db"), h.root.join("moved.db")).unwrap();
    let (code, said) = sc_host(&h.root, &["db", "restore", b.to_str().unwrap()]);
    assert_eq!((code, &said["rights_known"]), (0, &false.into()), "{said}");
    assert_eq!(rights(&h.root), (vec![], vec![]));
    std::fs::remove_file(h.root.join("host.db")).unwrap();
    let args = ["db", "restore", "--keep-tokens", b.to_str().unwrap()];
    assert_eq!(sc_host(&h.root, &args).0, 0);
    let (on, may) = rights(&h.root);
    assert_eq!((on.len(), may.len()), (3, 5), "asked for: as in the backup");
}

#[test]
fn t334_a_restore_gives_no_number_out_again() {
    let (h, d, db) = host();
    let b = sc_host::backup::backup(&d, Default::default()).unwrap();
    let known = act(&db, |tx| accounts::add_repository(tx, "secret", GB)).unwrap();
    // One that only its directory still tells of.
    let gone = known + 5;
    for id in [known, gone] {
        let r = sc_host::places::open(&d, id).unwrap();
        std::fs::write(r.root().join("plan"), b"only for ada").unwrap();
    }
    let (token_id, _) = token(&db, "ada", &[]);
    db.close().unwrap();
    drop((db, d));
    for old_database in [true, false] {
        if !old_database {
            std::fs::remove_file(h.root.join("host.db")).unwrap();
        }
        let (code, said) = sc_host(&h.root, &["db", "restore", b.to_str().unwrap()]);
        assert_eq!(code, 0, "{said}");
        let d = data(&h.root, Use::Host);
        let db = Db::open(&d, Settings::default()).unwrap();
        if old_database {
            assert!(token(&db, "ada", &[]).0 > token_id);
        }
        let new = act(&db, |tx| accounts::add_repository(tx, "new", GB)).unwrap();
        assert!(new > gone, "{new} was given before");
        let r = sc_host::places::open(&d, new).unwrap();
        assert!(!r.root().join("plan").exists());
        std::fs::remove_dir_all(r.root()).unwrap();
        db.close().unwrap();
    }
    // Files where a new repository would go are never opened as its own.
    std::fs::create_dir(h.root.join(format!("repositories/{}", gone + 2))).unwrap();
    let (code, said) = sc_host(&h.root, &["repository", "add", "other"]);
    assert_eq!(code, 2, "{said}");
    assert!(said.to_string().contains("is there already"), "{said}");
    let d = data(&h.root, Use::Host);
    let db = Db::open(&d, Settings::default()).unwrap();
    let left = db.read("left", |v| {
        v.one(
            "SELECT 1 FROM repositories WHERE name = 'other'",
            [],
            |_| Ok(()),
        )
    });
    assert_eq!(left.unwrap(), None);
}

#[test]
fn t334_first_uses_at_once_make_one_whole_repository() {
    let (_h, d, _db) = host();
    for id in 1..40 {
        let go = std::sync::Barrier::new(4);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    go.wait();
                    sc_host::places::open(&d, id).unwrap();
                });
            }
        });
        let r = sc_host::places::open(&d, id).unwrap();
        assert!(r.fsck().unwrap().is_empty() && r.branches().unwrap().is_empty());
    }
}

#[test]
fn t331_an_expired_token_stays_expired_when_the_clock_is_set_back() {
    let (h, d, db) = host();
    token(&db, "ada", &[]);
    db.close().unwrap();
    let b = sc_host::backup::backup(&d, Default::default()).unwrap();
    drop((db, d));
    let minute = 60_000;
    // Seen by the last run: the clock was further, and the token expired.
    let seen = |ms: i64| {
        let c = rusqlite::Connection::open(h.root.join("host.db")).unwrap();
        c.execute(
            "UPDATE clock SET seen = ?1",
            [sc_host::clock::now_ms() + ms],
        )
        .unwrap();
    };
    let list = || {
        let o = Command::new(exe::host_exe())
            .args(["token", "list", "--data"])
            .arg(&h.root)
            .output()
            .unwrap();
        let said = [o.stdout, o.stderr].concat();
        (o.status.code().unwrap(), String::from_utf8(said).unwrap())
    };
    let c = rusqlite::Connection::open(h.root.join("host.db")).unwrap();
    let expires = sc_host::clock::now_ms() + 10 * minute;
    c.execute("UPDATE tokens SET expires = ?1", [expires])
        .unwrap();
    drop(c);
    assert!(list().1.contains("works until"));
    seen(30 * minute);
    assert!(list().1.contains("expired"), "{:?}", list());
    // Nor does a restore take the time back.
    assert_eq!(
        sc_host(&h.root, &["db", "restore", b.to_str().unwrap()]).0,
        0
    );
    assert!(list().1.contains("expired"), "{:?}", list());
    // A clock that was wrong by weeks: said, and there is a way out.
    seen(20 * 24 * 60 * minute);
    let (code, said) = list();
    assert_eq!(code, 2);
    assert!(said.contains("sc-host db accept-clock"), "{said}");
    assert_eq!(sc_host(&h.root, &["db", "accept-clock"]).0, 0);
    let (code, said) = list();
    assert!(code == 0 && said.contains("works until"), "{said}");
    let (_, l) = sc_host(&h.root, &["log", "show"]);
    assert!(l.to_string().contains("database.accept-clock"), "{l}");
}

fn small_rates() -> Rates {
    let r = Rate {
        burst: 10.0,
        each_second: 1.0,
    };
    Rates {
        requests: [r; 4],
        bytes: [r; 4],
        heavy: [r; 4],
        time: [r; 4],
        connections: [r; 4],
        arrivals: r,
        strangers: r,
        failures: [r; 4],
        network: 3.0,
    }
}

#[test]
fn t335_a_bucket_empties_refills_and_takes_all_or_nothing() {
    let l = Limiter::new(small_rates(), 100);
    let t0 = Instant::now();
    let at = |s: f64| t0 + Duration::from_secs_f64(s);
    let (me, repo) = (Key::Person(1), Key::Repository(1));
    for _ in 0..10 {
        l.take(t0, &[(me, Cost::Requests, 1.0)]).unwrap();
    }
    let wait = l.take(t0, &[(me, Cost::Requests, 1.0)]).unwrap_err();
    assert!((wait.as_secs_f64() - 1.0).abs() < 0.01, "{wait:?}");
    // Refused for me, so the repository's bucket keeps all it has.
    for _ in 0..50 {
        assert!(
            l.take(
                t0,
                &[(repo, Cost::Requests, 1.0), (me, Cost::Requests, 1.0)]
            )
            .is_err()
        );
    }
    l.take(t0, &[(repo, Cost::Requests, 10.0)]).unwrap();
    l.take(at(1.0), &[(me, Cost::Requests, 1.0)]).unwrap();
    assert!(l.take(at(1.0), &[(me, Cost::Requests, 1.0)]).is_err());
    assert!(
        l.take(
            at(1.0),
            &[
                (Key::Person(2), Cost::Requests, 1.0),
                (me, Cost::Heavy, 1.0)
            ]
        )
        .is_ok()
    );
    // Never more than a full bucket, however long it rested.
    assert!(l.take(at(9999.0), &[(me, Cost::Requests, 10.0)]).is_ok());
    assert!(l.take(at(9999.0), &[(me, Cost::Requests, 0.5)]).is_err());
    // More than a bucket holds: once, from a full one, and then paid back.
    l.take(t0, &[(me, Cost::Bytes, 25.0)]).unwrap();
    assert!(l.take(at(15.5), &[(me, Cost::Bytes, 1.0)]).is_err());
    assert!(l.take(at(16.0), &[(me, Cost::Bytes, 1.0)]).is_ok());
    // A clock that seems to go back gives nothing and breaks nothing.
    assert!(l.take(t0, &[(me, Cost::Requests, 1.0)]).is_err());
}

#[test]
fn t335_the_wait_it_names_is_enough() {
    let l = Limiter::new(small_rates(), 100);
    let mut now = Instant::now();
    for i in 0..200 {
        let want = [(Key::Token(1), Cost::Requests, 0.7 + f64::from(i % 5))];
        if let Err(wait) = l.take(now, &want) {
            now += wait;
            l.take(now, &want).unwrap();
        }
    }
}

#[test]
fn t335_addresses_share_what_one_attacker_can_make_up() {
    let l = Limiter::new(small_rates(), 100);
    let now = Instant::now();
    let from = |s: String| {
        let wants: Vec<_> = places(s.parse().unwrap())
            .into_iter()
            .flatten()
            .map(|k| (k, Cost::Requests, 1.0))
            .collect();
        l.take(now, &wants).is_ok()
    };
    let same_64 = (0..100)
        .filter(|i| from(format!("2001:db8:1:1::{i:x}")))
        .count();
    assert_eq!(same_64, 10, "one home, one bucket");
    let same_48 = (2..100)
        .filter(|i| from(format!("2001:db8:1:{i:x}::1")))
        .count();
    assert_eq!(same_48, 20, "a /48 is looser, and has an end");
    assert!(from("2001:db8:2:1::1".into()));
    let v4 = (0..100).filter(|_| from("192.0.2.7".into())).count();
    assert_eq!(v4, 10);
    assert!(
        !from("::ffff:192.0.2.7".into()),
        "the same address in other clothes"
    );
    assert!(from("192.0.2.8".into()));
    assert_eq!(
        place_name("2001:db8:1:1::99".parse().unwrap()),
        "2001:db8:1:1::/64"
    );
}

#[test]
fn t335_a_flood_of_addresses_takes_no_memory_and_no_ones_place() {
    let l = Limiter::new(small_rates(), 1000);
    let now = Instant::now();
    let me = [(Key::Person(1), Cost::Requests, 1.0)];
    l.take(now, &me).unwrap();
    let known = [(Key::Address(1), Cost::Requests, 10.0)];
    l.take(now, &known).unwrap();
    let through = (0..200_000u64)
        .filter(|i| {
            l.take(now, &[(Key::Address(1000 + i), Cost::Requests, 1.0)])
                .is_ok()
        })
        .count();
    assert!(l.len() <= 1002, "{} buckets", l.len());
    assert!(through < 1100, "{through} strangers past the limit");
    assert!(l.take(now, &me).is_ok(), "people keep their own buckets");
    assert!(
        l.take(now, &[(Key::Address(1), Cost::Requests, 1.0)])
            .is_err(),
        "and nobody gets a new one"
    );
    // Later the quiet ones make room.
    let later = now + Duration::from_secs(60);
    assert!(
        l.take(later, &[(Key::Address(5_000_000), Cost::Requests, 10.0)])
            .is_ok()
    );
    assert!(l.len() < 10, "{} buckets", l.len());
}

#[test]
fn t336_many_uploads_at_once_never_pass_a_limit() {
    let (_h, _d, db) = host();
    act(&db, |tx| {
        tx.run("UPDATE repositories SET max_bytes = 1000 WHERE id = 1", [])?;
        tx.run("UPDATE accounts SET max_bytes = 600 WHERE name = 'bob'", [])?;
        Ok(())
    })
    .unwrap();
    let hold = |repo: i64, who: i64, bytes: u64, free: u64| {
        db.write("hold", LONG, move |tx| {
            quota::hold(tx, (repo, who), bytes, (free, 500), LONG)
        })
    };
    let ok: Vec<i64> = std::thread::scope(|s| {
        let ts: Vec<_> = (0..20)
            .map(|_| s.spawn(|| hold(1, 1, 90, 1 << 40)))
            .collect();
        ts.into_iter()
            .filter_map(|t| t.join().unwrap().ok())
            .collect()
    });
    assert_eq!(ok.len(), 11, "11 times 90 fit into 1000");
    assert!(matches!(
        hold(1, 2, 11, 1 << 40),
        Err(NoRoom::Repository { left: 10, need: 11 })
    ));
    for (i, h) in ok.into_iter().enumerate() {
        let used = if i < 5 { 80 } else { 0 };
        db.write("settle", LONG, move |tx| quota::settle(tx, h, (1, 1), used))
            .unwrap();
    }
    let h = hold(1, 2, 600, 1 << 40).unwrap();
    assert!(
        matches!(hold(2, 2, 1, 1 << 40), Err(NoRoom::Person { .. })),
        "over all repositories"
    );
    // 600 are promised, 500 must stay free.
    assert!(matches!(hold(2, 1, 100, 1199), Err(NoRoom::Disk)));
    hold(2, 1, 100, 1200).unwrap();
    db.write("settle", LONG, move |tx| quota::settle(tx, h, (1, 2), 600))
        .unwrap();
    assert!(matches!(
        hold(1, 1, 1, 1 << 40),
        Err(NoRoom::Repository { left: 0, .. })
    ));
}

#[test]
fn t336_a_promise_nobody_ends_runs_out() {
    let (_h, _d, db) = host();
    let hold = |life| {
        db.write("hold", LONG, move |tx| {
            quota::hold(tx, (1, 1), GB, (1 << 40, 0), life)
        })
    };
    // Long beside a slow machine's pauses: it must still stand for the next line.
    let short = Duration::from_secs(2);
    hold(short).unwrap();
    assert!(hold(LONG).is_err());
    std::thread::sleep(short + Duration::from_millis(100));
    let h = hold(Duration::MAX).unwrap();
    assert!(hold(LONG).is_err(), "it stands, for a day at most");
    // Made while the machine's clock was a year ahead.
    act(&db, move |tx| {
        let year = 365 * 24 * 3_600_000i64;
        tx.run(
            "UPDATE holds SET until = until + ?2 WHERE id = ?1",
            [h, year],
        )?;
        Ok(())
    })
    .unwrap();
    hold(LONG).unwrap();
}

#[test]
fn t337_the_record_shows_every_change_to_it() {
    let (_h, _d, db) = host();
    let whole = record::check(&db, None).unwrap();
    assert!(whole.lines >= 10 && whole.problem.is_none(), "{whole:?}");
    assert_eq!(record::check(&db, Some(&whole.tip)).unwrap().problem, None);
    for sql in [
        "UPDATE record SET who = 'bob' WHERE seq = 2",
        "DELETE FROM record WHERE seq = 2",
    ] {
        assert!(
            db.write("tamper", LONG, move |tx| tx.run(sql, [])).is_err(),
            "{sql}"
        );
    }
    // Someone with the file can drop the guards; the chain still shows it.
    for (sql, line) in [
        ("UPDATE record SET who = 'bob' WHERE seq = 2", "line 2"),
        (
            "UPDATE record SET note = coalesce(note, '') || '!' WHERE seq = 5",
            "line 5",
        ),
        ("UPDATE record SET times = 9 WHERE seq = 3", "line 3"),
        (
            "UPDATE record SET repository = NULL, address = repository WHERE seq = 4",
            "line 4",
        ),
        ("DELETE FROM record WHERE seq = 6", "line 6"),
        ("DELETE FROM record WHERE seq > 6", "not in it"),
    ] {
        let tip = whole.tip.clone();
        let found = db.write("tamper and look", LONG, move |tx| {
            tx.run("DROP TRIGGER record_no_update", [])?;
            tx.run("DROP TRIGGER record_no_delete", [])?;
            tx.run(sql, [])?;
            Err::<(), _>(DbError::Unsafe(format!(
                "{:?}",
                record::check_in(tx, Some(&tip))?.problem
            )))
        });
        let found = found.unwrap_err().to_string();
        assert!(found.contains(line), "{sql}: {found}");
    }
    assert_eq!(
        record::check(&db, None).unwrap().problem,
        None,
        "all undone"
    );
}

/// Someone with the file, without our program.
fn by_hand(root: &Path, sql: &str) {
    let c = rusqlite::Connection::open(root.join("host.db")).unwrap();
    let guards: Vec<String> = c
        .prepare(
            "SELECT sql FROM sqlite_schema WHERE name IN ('record_no_update', 'record_no_delete')",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    c.execute_batch("DROP TRIGGER record_no_update; DROP TRIGGER record_no_delete;")
        .unwrap();
    c.execute_batch(sql).unwrap();
    c.execute_batch(&guards.join(";")).unwrap();
}

#[test]
fn t337_lines_cut_off_the_end_are_missed_without_a_noted_tip() {
    for (sql, line) in [
        ("DELETE FROM record WHERE seq > 6", "after 6"),
        ("DELETE FROM record", "after 0"),
    ] {
        let (h, d, db) = host();
        db.close().unwrap();
        drop((db, d));
        assert_eq!(sc_host(&h.root, &["log", "verify"]).0, 0);
        by_hand(&h.root, sql);
        let (code, said) = sc_host(&h.root, &["log", "verify"]);
        assert_eq!(code, 1, "{said}");
        assert!(said["problem"].as_str().unwrap().contains(line), "{said}");
    }
}

#[test]
fn t337_every_field_of_a_line_is_in_its_hash() {
    let (_h, _d, db) = host();
    let line = Line {
        what: "push",
        who: "ada".into(),
        token: Some(3),
        repository: Some("game".into()),
        address: Some("192.0.2.7".into()),
        note: Some("a note".into()),
    };
    let last = db
        .write("line", LONG, move |tx| {
            let began = record::add(tx, &line, Outcome::Started, None, 1)?;
            record::add(tx, &line, Outcome::Done, Some(began), 4)
        })
        .unwrap();
    for change in [
        "at = at + 1",
        "what = 'pull'",
        "who = 'bob'",
        "token = 4",
        "repository = 'tools'",
        "address = '192.0.2.8'",
        "result = 'failed'",
        "ends = 1",
        "times = 5",
        "note = NULL",
        "prev = zeroblob(32)",
    ] {
        let found = db.write("change and look", LONG, move |tx| {
            tx.run("DROP TRIGGER record_no_update", [])?;
            let sql = format!("UPDATE record SET {change} WHERE seq = {last}");
            assert_eq!(tx.run(&sql, [])?, 1);
            Err::<(), _>(DbError::Unsafe(format!(
                "{:?}",
                record::check_in(tx, None)?.problem
            )))
        });
        let found = found.unwrap_err().to_string();
        assert!(
            found.contains(&format!("line {last} was changed")),
            "{change}: {found}"
        );
    }
}

#[test]
fn t337_what_a_crash_cut_off_is_said() {
    let (_h, _d, db) = host();
    let line = Line {
        what: "push",
        who: "ada".into(),
        repository: Some("game".into()),
        ..Line::default()
    };
    let (a, b) = db
        .write("begin two", LONG, move |tx| {
            let a = record::add(tx, &line, Outcome::Started, None, 1)?;
            let b = record::add(tx, &line, Outcome::Started, None, 1)?;
            record::end(tx, a, Outcome::Done, Some("3 commits".into()))?;
            Ok::<_, DbError>((a, b))
        })
        .unwrap();
    assert!(
        db.write("twice", LONG, move |tx| record::end(
            tx,
            a,
            Outcome::Failed,
            None
        ))
        .is_err(),
        "an act ends once"
    );
    let start = |going: Vec<i64>| {
        db.write("start", LONG, move |tx| record::end_cut_off(tx, &going))
            .unwrap()
    };
    assert_eq!(start(vec![b]), 0, "a job in the queue goes on with it");
    assert_eq!(start(vec![]), 1);
    assert_eq!(start(vec![]), 0);
    let last = &db.read("last", |v| record::latest(v, 1)).unwrap()[0];
    assert_eq!((last.result, last.ends), (Outcome::CutOff, Some(b)));
    assert_eq!((last.who.as_str(), last.what.as_str()), ("ada", "push"));
    // Put back by hand and done after all: said as well, not an error.
    db.write("late", LONG, move |tx| {
        record::end_again(tx, b, Outcome::Done, None)
    })
    .unwrap();
    let last = &db.read("last", |v| record::latest(v, 1)).unwrap()[0];
    assert_eq!((last.result, last.ends), (Outcome::Done, None));
}

#[test]
fn t337_a_flood_is_a_line_a_minute() {
    let f = Floods::default();
    let t0 = Instant::now();
    let lines: Vec<i64> = (0..60_000u64)
        .filter_map(|ms| f.count("sign-in", "192.0.2.7", t0 + Duration::from_millis(ms * 3)))
        .collect();
    assert_eq!(lines.len(), 3, "three minutes: {lines:?}");
    let rest: i64 = f
        .rest(t0 + Duration::from_secs(180), true)
        .iter()
        .map(|r| r.2)
        .sum();
    assert_eq!(
        lines.iter().sum::<i64>() + rest,
        60_000,
        "every one is counted"
    );
    let many = (0..5000)
        .filter(|i| f.count("sign-in", &format!("place {i}"), t0).is_some())
        .count();
    assert!(many <= 1025, "{many} lines from made-up places");
}

#[test]
fn the_commands_make_a_working_token_and_check_the_record() {
    let (h, d, db) = host();
    // Beside a running host.
    let (code, t) = sc_host(
        &h.root,
        &["token", "new", "bob", "--only", "game=read", "--days", "1"],
    );
    assert_eq!(code, 0, "{t}");
    let id = t["id"].as_i64().unwrap();
    assert!(sign_in(&db, t["token"].as_str().unwrap()).is_some());
    assert_eq!(ask(&db, id, "game", Read), "unknown", "no grant yet");
    assert_eq!(sc_host(&h.root, &["grant", "bob", "game", "admin"]).0, 0);
    assert_eq!(ask(&db, id, "game", Read), "yes");
    assert_eq!(ask(&db, id, "game", Push), "no");
    assert_eq!(sc_host(&h.root, &["token", "revoke", &id.to_string()]).0, 0);
    assert_eq!(ask(&db, id, "game", Read), "sign in");
    let (code, l) = sc_host(&h.root, &["log", "verify"]);
    assert_eq!((code, &l["ok"]), (0, &true.into()));
    let (code, _) = sc_host(&h.root, &["log", "verify", "--tip", &"0".repeat(64)]);
    assert_eq!(code, 1);
    let (_, l) = sc_host(&h.root, &["log", "show"]);
    assert!(!l.to_string().contains("sct_"), "a token in the record");
    let (_, l) = sc_host(&h.root, &["token", "list"]);
    assert!(l.to_string().contains("bob") && !l.to_string().contains("sct_"));
    assert_eq!(sc_host(&h.root, &["repository", "add", "art"]).0, 0);
    assert_eq!(sc_host(&h.root, &["repository", "add", "ART"]).0, 1);
    drop((db, d));
}
