//! The whole program, killed while people push.

mod hosted;

use hosted::*;
use sc::remote::Remote;
use sc::repo::{By, CommitOpts, Repo};
use sc_host::accounts::{self, Permission::*, Token};
use sc_host::db::{self, Db};
use sc_host::dir::{DataDir, Use};
use sc_host::record;
use std::collections::HashSet;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

fn run(root: &Path, port: u16) -> Child {
    Command::new(env!("CARGO_BIN_EXE_sc-host"))
        .arg("run")
        .env("SC_HOST_DATA", root.join("data"))
        .env("SC_HOST_LISTEN", format!("127.0.0.1:{port}"))
        .env("SC_HOST_CERT", root.join("cert.pem"))
        .env("SC_HOST_KEY", root.join("key.pem"))
        .env("SC_HOST_FREE_GB", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// Rounds: a few in CI; `SC_HOST_KILLS=60` for a long run.
#[test]
fn t249_a_host_killed_while_people_push_loses_and_doubles_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let ca = ca();
    private(&root.join("ca.pem"), &ca.as_ref().pem());
    certificate(&ca, &root);
    let tokens: Vec<String> = {
        let d = DataDir::open(&root.join("data"), Use::Host).unwrap();
        let db = Db::open(&d, db::Settings::default()).unwrap();
        db.write("people", LONG, |tx| {
            accounts::add_repository(tx, "game", 1 << 30)?;
            ["ada", "bob", "cy"]
                .into_iter()
                .map(|p| {
                    accounts::add_account(tx, p, None, false, 1 << 30)?;
                    accounts::set_grant(tx, p, "game", Some(Push))?;
                    let t = Token::random()?;
                    accounts::make_token(tx, &t, p, "", None, &[])?;
                    Ok::<_, accounts::AccountError>(t.reveal().to_string())
                })
                .collect()
        })
        .unwrap()
    };
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let rounds: u64 = std::env::var("SC_HOST_KILLS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(4);
    let mut host = run(&root, port);
    let first = Repo::init(&{
        let p = root.join("ada");
        std::fs::create_dir(&p).unwrap();
        p
    })
    .unwrap();
    let commit = |r: &Repo, who: &str, n: usize| {
        std::fs::write(r.root().join(".sc-visibility"), "public **\n").unwrap();
        std::fs::write(r.root().join(format!("{who}.txt")), format!("{n}\n")).unwrap();
        let by = By {
            person: Some(who.into()),
            ..By::default()
        };
        let o = CommitOpts {
            message: format!("{who} {n}"),
            by,
            allow_exposure: true,
            skip_private: false,
        };
        r.commit(&o, None).unwrap().id
    };
    let url = format!("sc://localhost:{port}/game");
    let remote = |t: &str| {
        let r = Remote::new(&url, root.join("ca.pem"), t).unwrap();
        r.with_pauses(vec![Duration::from_millis(60); 400])
    };
    commit(&first, "ada", 0);
    remote(&tokens[0]).push(&first, "main").unwrap();
    let stop = AtomicBool::new(false);
    let mut done: Vec<(String, Vec<String>)> = std::thread::scope(|s| {
        let ts: Vec<_> = ["ada", "bob", "cy"]
            .into_iter()
            .zip(&tokens)
            .map(|(who, t)| {
                let (remote, commit, stop, root, url) = (&remote, &commit, &stop, &root, &url);
                s.spawn(move || {
                    let by = By {
                        person: Some(who.into()),
                        ..By::default()
                    };
                    let r = remote(t)
                        .clone_to(url, &root.join(format!("{who}-copy")), &by, None)
                        .unwrap()
                        .0;
                    r.switch(who, None, true, &by).unwrap();
                    let mut tips = Vec::new();
                    for n in 1.. {
                        tips.push(commit(&r, who, n));
                        remote(t).push(&r, who).unwrap();
                        if stop.load(SeqCst) {
                            break;
                        }
                    }
                    (who.to_string(), tips)
                })
            })
            .collect();
        for round in 0..rounds {
            std::thread::sleep(Duration::from_millis(150 + (round * 7919) % 230));
            host.kill().unwrap();
            host.wait().unwrap();
            host = run(&root, port);
        }
        std::thread::sleep(Duration::from_millis(300));
        stop.store(true, SeqCst);
        ts.into_iter().map(|t| t.join().unwrap()).collect()
    });
    host.kill().unwrap();
    host.wait().unwrap();
    done.sort();
    let hosted = Repo::open(&root.join("data/repositories/1")).unwrap();
    assert!(hosted.fsck().unwrap().is_empty() && hosted.audit().unwrap().problems.is_empty());
    let have = hosted.branches().unwrap();
    let journal = hosted.journal_entries().unwrap();
    for (who, tips) in &done {
        assert_eq!(have.get(who), tips.last(), "{who}'s last push");
        let moves: Vec<&String> = journal
            .iter()
            .filter(|e| e.branch == *who)
            .filter_map(|e| e.new.as_ref())
            .collect();
        let once: HashSet<_> = moves.iter().collect();
        assert_eq!(
            once.len(),
            tips.len(),
            "every push of {who} is in the journal"
        );
        // `sc` writes the journal before it moves the branch, so a kill
        // between the two leaves a line for a move that is made again.
        assert!(
            moves.len() <= tips.len() + rounds as usize,
            "{who}'s pushes were done twice"
        );
    }
    // One more start: what was cut off is said, and everything is tidied up.
    let d = DataDir::open(&root.join("data"), Use::Host).unwrap();
    let db = Db::open(&d, db::Settings::default()).unwrap();
    let left = db.read("left", |v| {
        v.one(
            "SELECT (SELECT count(*) FROM holds), (SELECT count(*) FROM uploads)",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
    });
    assert_eq!(left.unwrap(), Some((0, 0)), "promised room, uploads");
    assert!(sc_host::backup::check_database(&d).unwrap().is_empty());
    assert_eq!(record::check(&db, None).unwrap().problem, None);
    println!(
        "{} pushes over {rounds} kills",
        done.iter().map(|d| d.1.len()).sum::<usize>()
    );
}
