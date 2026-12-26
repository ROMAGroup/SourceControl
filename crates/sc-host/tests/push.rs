//! Push, pull and clone over the network: whole or not at all, by the
//! repository's own rules, under the token's name.

mod hosted;

use hosted::*;
use sc::host::{Client, HostError};
use sc::packet::{self, Frame, Kind, MAX_PAYLOAD, Piece};
use sc::remote::{Remote, RemoteError};
use sc::repo::{By, CommitOpts, Repo, RepoError};
use sc::sync::{Ask, Fault, FaultKind, Fetched, Pushed, Refs, Upload};
use sc::transport::{self, Framed};
use sc_host::accounts::{self, Permission::*};
use sc_host::db::{self, Db};
use sc_host::dir::{DataDir, Use};
use sc_host::jobs::{self, Handle, State};
use sc_host::limits::Rate;
use sc_host::places;
use sc_host::quota::NoRoom;
use sc_host::record::{self, Outcome};
use sc_host::server::Settings;
use sc_host::uploads::{self, Announced};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;

fn by(person: &str) -> By {
    By {
        person: Some(person.into()),
        ..By::default()
    }
}

/// A host in the background, and a place for working copies.
struct World {
    rt: Runtime,
    h: Host,
    work: PathBuf,
}

impl World {
    fn new(change: impl FnOnce(&mut Settings)) -> World {
        let rt = Runtime::new().unwrap();
        let h = rt.block_on(start(change));
        h.db.write("more", LONG, |tx| {
            accounts::set_grant(tx, "bob", "game", Some(Push))
        })
        .unwrap();
        let work = std::fs::canonicalize(h.tmp.path()).unwrap().join("work");
        std::fs::create_dir(&work).unwrap();
        World { rt, h, work }
    }

    fn url(&self, repo: &str) -> String {
        format!("sc://localhost:{}/{repo}", self.h.at.port)
    }

    fn remote(&self, token: &str, repo: &str) -> Remote {
        Remote::new(&self.url(repo), self.h.at.ca.clone(), token).unwrap()
    }

    /// A working copy of `who`'s own, cloned from the host.
    fn clone(&self, token: &str, name: &str, who: &str) -> Repo {
        let url = self.url("game");
        self.remote(token, "game")
            .clone_to(&url, &self.work.join(name), &by(who), None)
            .unwrap()
            .0
    }

    /// The hosted repository itself.
    fn hosted(&self) -> Repo {
        Repo::open(&data(&self.h.tmp).join("repositories").join("1")).unwrap()
    }

    fn last_push(&self) -> record::Stored {
        let l = self
            .h
            .db
            .read("record", |v| record::latest(v, 100))
            .unwrap();
        l.into_iter()
            .find(|l| l.what == "push" && l.result != Outcome::Started)
            .unwrap()
    }

    /// Nothing of an upload is left: no room promised, no files.
    fn clean(&self) {
        let until = Instant::now() + LONG;
        let uploads = data(&self.h.tmp).join("uploads");
        loop {
            let held = self.h.db.read("held", |v| {
                v.one(
                    "SELECT (SELECT count(*) FROM holds) + (SELECT count(*) FROM uploads)",
                    [],
                    |r| r.get::<_, i64>(0),
                )
            });
            let files = std::fs::read_dir(&uploads).map_or(0, |d| d.count());
            if held.unwrap() == Some(0) && files == 0 {
                return;
            }
            assert!(Instant::now() < until, "something of an upload stayed");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn end(self) {
        self.rt.block_on(self.h.end());
    }
}

fn put(r: &Repo, file: &str, text: impl AsRef<[u8]>) {
    let p = r.root().join(file);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn commit(r: &Repo, who: &By, message: &str) -> String {
    let o = CommitOpts {
        message: message.into(),
        by: who.clone(),
        allow_exposure: true,
        skip_private: false,
    };
    r.commit(&o, None).unwrap().id
}

/// A repository of its own with a public file.
fn fresh(at: &Path, who: &str) -> Repo {
    std::fs::create_dir_all(at).unwrap();
    let r = Repo::init(at).unwrap();
    put(&r, ".sc-visibility", "public **\n");
    put(&r, "src/a.txt", "one\n");
    commit(&r, &by(who), "first");
    r
}

fn said(r: Result<impl Sized, RemoteError>) -> Fault {
    match r {
        Err(RemoteError::Host(HostError::Fault(f))) => f,
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("it worked"),
    }
}

#[test]
fn push_clone_pull_and_push_back() {
    let w = World::new(|_| {});
    let (ada, bob) = (w.h.token("ada").1, w.h.token("bob").1);
    let a = fresh(&w.work.join("a"), "ada");
    // Enough for several messages, and one file larger than one.
    let big: Vec<u8> = (0..3_000_000u32)
        .flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes())
        .take(5_000_001)
        .collect();
    put(&a, "art/big.bin", &big);
    (0..300).for_each(|i| {
        put(
            &a,
            &format!("many/{}/{i}.txt", i % 7),
            format!("file {i}\n"),
        )
    });
    let tip = commit(&a, &by("ada"), "more");
    let r = w.remote(&ada, "game").push(&a, "main").unwrap();
    assert_eq!(
        (r.outcome, r.commits, r.tip.as_deref()),
        ("created", 2, Some(tip.as_str()))
    );
    let hosted = w.hosted();
    assert_eq!(
        hosted.id(),
        a.id(),
        "an empty repository takes on the first one's id"
    );
    assert!(hosted.fsck().unwrap().is_empty());
    w.clean();

    let b = w.clone(&bob, "b", "bob");
    assert_eq!(std::fs::read(b.root().join("art/big.bin")).unwrap(), big);
    assert_eq!(b.head().unwrap(), Some(tip.clone()));
    assert_eq!(b.host_remote(), Some(w.url("game")));
    assert!(b.status().unwrap().is_empty() && b.fsck().unwrap().is_empty());
    assert!(!b.parcel_dir().exists());

    put(&b, "src/a.txt", "two\n");
    let next = commit(&b, &by("bob"), "bob's");
    let r = w.remote(&bob, "game").push(&b, "main").unwrap();
    assert_eq!((r.outcome, r.commits), ("pushed", 1));
    assert!(r.objects <= 4, "{} objects for one changed file", r.objects);
    assert_eq!(
        w.remote(&bob, "game").push(&b, "main").unwrap().outcome,
        "up-to-date"
    );
    let r = w
        .remote(&ada, "game")
        .pull(&a, "main", false, &by("ada"), None)
        .unwrap();
    assert_eq!((r.outcome, r.commits), ("pulled", 1));
    assert_eq!(std::fs::read(a.root().join("src/a.txt")).unwrap(), b"two\n");
    assert_eq!(a.head().unwrap(), Some(next));

    // Both moved: as from a directory, nothing here changes unasked.
    put(&a, "x", "a");
    commit(&a, &by("ada"), "a's");
    put(&b, "x", "b");
    commit(&b, &by("bob"), "b's");
    w.remote(&ada, "game").push(&a, "main").unwrap();
    assert_eq!(
        said(w.remote(&bob, "game").push(&b, "main")).kind,
        FaultKind::Refused
    );
    let r = w
        .remote(&bob, "game")
        .pull(&b, "main", false, &by("bob"), None)
        .unwrap();
    assert_eq!(r.outcome, "diverged");
    let l = w.last_push();
    assert_eq!((l.who.as_str(), l.result), ("bob", Outcome::Refused));
    w.clean();
    w.end();
}

/// Every file below `at`, with what is in it.
fn files(at: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut all = Vec::new();
    let mut dirs = vec![at.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else {
                let bytes = std::fs::read(&p).unwrap();
                all.push((p, bytes));
            }
        }
    }
    all
}

/// Copies a directory as `cp -a` does, permissions included.
fn copy(from: &Path, to: &Path) {
    std::fs::create_dir(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let p = e.unwrap().path();
        let q = to.join(p.file_name().unwrap());
        if p.is_dir() {
            copy(&p, &q);
        } else {
            std::fs::copy(&p, &q).unwrap();
        }
    }
    std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
}

#[test]
fn a_host_moves_to_another_machine_and_no_repository_says_where_it_is() {
    let w = World::new(|_| {});
    let (ada, bob) = (w.h.token("ada").1, w.h.token("bob").1);
    let a = fresh(&w.work.join("a"), "ada");
    w.remote(&ada, "game").push(&a, "main").unwrap();
    let b = w.clone(&bob, "b", "bob");
    put(&b, "b.txt", "bob's");
    commit(&b, &by("bob"), "bob's");
    w.remote(&bob, "game").push(&b, "main").unwrap();
    w.remote(&ada, "game")
        .pull(&a, "main", false, &by("ada"), None)
        .unwrap();
    a.set_host_remote(&w.url("game")).unwrap();

    // Where the host is, and what opens it, is nowhere but in the one file
    // that never leaves a working copy.
    let place = format!("localhost:{}", w.h.at.port);
    let ca = w.h.at.ca.to_str().unwrap();
    let has = |bytes: &[u8], what: &str| bytes.windows(what.len()).any(|x| x == what.as_bytes());
    let hosted = data(&w.h.tmp).join("repositories");
    let mut seen = Vec::new();
    for at in [&w.work, &hosted] {
        let all = files(at);
        assert!(all.iter().any(|(_, t)| has(t, "bob's")), "objects are read");
        for (p, bytes) in all {
            for (what, name) in [
                (&*place, "place"),
                (ca, "CA"),
                (&ada, "token"),
                (&bob, "token"),
            ] {
                if has(&bytes, what) {
                    seen.push((p.strip_prefix(at).unwrap().to_path_buf(), name));
                }
            }
        }
    }
    seen.sort();
    let only = |r: &str| (Path::new(r).join(".sc/local/remote"), "place");
    assert_eq!(seen, [only("a"), only("b")]);

    // The data goes to another machine, with another name.
    let World { rt, h, .. } = w;
    let (old, _) = rt.block_on(h.end());
    let new = tempfile::tempdir().unwrap();
    copy(&data(&old), &data(&new));
    let ca = hosted::ca();
    hosted::private(&new.path().join("ca.pem"), &ca.as_ref().pem());
    hosted::certificate_for("127.0.0.1", &ca, new.path());
    let there = hosted::opened(&new);
    let h = rt
        .block_on(hosted::serve(new, "127.0.0.1", there, |s| s.floor = 0))
        .unwrap();
    let url = format!("sc://127.0.0.1:{}/game", h.at.port);
    b.set_host_remote(&url).unwrap();
    put(&b, "b.txt", "after the move");
    let tip = commit(&b, &by("bob"), "after the move");
    let r = Remote::new(&b.host_remote().unwrap(), h.at.ca.clone(), &bob)
        .unwrap()
        .push(&b, "main")
        .unwrap_or_else(|e| panic!("{e}: {:?}", h.log.lock().unwrap()));
    assert_eq!(
        (r.outcome, r.commits),
        ("pushed", 1),
        "the token still works"
    );
    Remote::new(&url, h.at.ca.clone(), &ada)
        .unwrap()
        .pull(&a, "main", false, &by("ada"), None)
        .unwrap();
    assert_eq!(a.head().unwrap(), Some(tip));
    rt.block_on(h.end());
}

#[test]
fn t348_a_commit_in_someone_elses_name_is_refused() {
    let w = World::new(|_| {});
    let (ada, bob) = (w.h.token("ada").1, w.h.token("bob").1);
    let a = fresh(&w.work.join("a"), "ada");
    w.remote(&ada, "game").push(&a, "main").unwrap();
    let b = w.clone(&bob, "b", "bob");
    let main = b.head().unwrap().unwrap();
    for (n, liar) in [
        by("ada"),
        By::default(),
        By {
            person: Some("Bob".into()),
            ..By::default()
        },
    ]
    .iter()
    .enumerate()
    {
        let branch = format!("lie{n}");
        b.switch("main", None, false, &by("bob")).unwrap();
        b.switch(&branch, None, true, &by("bob")).unwrap();
        put(&b, "src/a.txt", format!("a lie {n}"));
        commit(&b, liar, "not me");
        let f = said(w.remote(&bob, "game").push(&b, &branch));
        assert_eq!(f.kind, FaultKind::Refused);
        assert!(f.message.contains("signed in as bob"), "{}", f.message);
    }
    assert_eq!(
        w.hosted().branches().unwrap(),
        BTreeMap::from([("main".to_string(), main)])
    );
    // What others already brought here is no lie.
    b.switch("main", None, false, &by("bob")).unwrap();
    put(&b, "b.txt", "mine");
    commit(&b, &by("bob"), "mine, on ada's");
    w.remote(&bob, "game").push(&b, "main").unwrap();

    // An agent's token stands for that agent only, a person's also for theirs.
    w.h.db
        .write("agent", LONG, |tx| {
            accounts::add_account(tx, "helper", Some(("bob", "m1")), false, 1 << 30)?;
            accounts::set_grant(tx, "helper", "game", Some(Push))
        })
        .unwrap();
    let helper = w.h.token("helper").1;
    let agent = By {
        person: Some("bob".into()),
        agent: Some("helper".into()),
        model: Some("m1".into()),
    };
    put(&b, "b.txt", "by bob himself");
    commit(&b, &by("bob"), "bob's");
    assert_eq!(
        said(w.remote(&helper, "game").push(&b, "main")).kind,
        FaultKind::Refused
    );
    w.remote(&bob, "game").push(&b, "main").unwrap();
    put(&b, "b.txt", "by the agent");
    commit(&b, &agent, "helper's");
    w.remote(&helper, "game").push(&b, "main").unwrap();
    assert_eq!(w.last_push().who, "helper (m1) for bob");
    let j = w.hosted().journal_entries().unwrap();
    assert_eq!(
        j.last().unwrap().by,
        agent,
        "the journal has the token's name"
    );
    // Someone with admin rights brings in others' work, like an old history.
    put(&a, "c.txt", "by carol");
    w.remote(&ada, "game")
        .pull(&a, "main", false, &by("ada"), None)
        .unwrap_err();
    std::fs::remove_file(a.root().join("c.txt")).unwrap();
    w.remote(&ada, "game")
        .pull(&a, "main", false, &by("ada"), None)
        .unwrap();
    put(&a, "c.txt", "by carol");
    commit(&a, &by("carol"), "carol's");
    w.remote(&ada, "game").push(&a, "main").unwrap();
    w.end();
}

#[test]
fn t347_private_files_and_the_repositorys_rules_stop_a_push_whole() {
    let w = World::new(|_| {});
    let ada = w.h.token("ada").1;
    let a = fresh(&w.work.join("a"), "ada");
    let carol = sc::gov::public_key_hex(&sc::crypto::Key::generate().unwrap()).unwrap();
    put(
        &a,
        ".sc-governance",
        format!("branch main\nprotect src/\napprover carol {carol}\n"),
    );
    commit(&a, &by("ada"), "rules");
    w.remote(&ada, "game").push(&a, "main").unwrap();
    let before = w.hosted().branches().unwrap();
    put(&a, "src/a.txt", "unapproved");
    let o = CommitOpts {
        message: "x".into(),
        by: by("ada"),
        allow_exposure: true,
        skip_private: false,
    };
    // Locally the rules may refuse already; then go round them, as someone would.
    if a.commit(&o, None).is_err() {
        a.switch("side", None, true, &by("ada")).unwrap();
        a.commit(&o, None).unwrap();
        let side = a.head().unwrap().unwrap();
        let p = a.root().join(".sc/refs.json");
        let mut refs: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        refs["branches"]["main"] = side.into();
        std::fs::write(&p, refs.to_string()).unwrap();
    }
    let f = said(w.remote(&ada, "game").push(&a, "main"));
    assert!(f.message.contains("approv"), "{}", f.message);
    assert_eq!(f.kind, FaultKind::Refused);
    assert_eq!(
        w.hosted().branches().unwrap(),
        before,
        "the rules of the host's `main` hold"
    );

    // Private files go only encrypted. Without the vault that is said here,
    // before anything is sent, and the host takes no commit that has some
    // while they are not there.
    let vault =
        sc::vault::Vault::init(&w.work.join("vault"), &sc::crypto::Key::generate().unwrap())
            .unwrap();
    let c = w.clone(&ada, "c", "ada");
    c.switch("design", None, true, &by("ada")).unwrap();
    put(&c, ".sc-visibility", "public **\nprivate design/**\n");
    put(&c, "design/plan.txt", "a secret plan");
    c.commit(
        &CommitOpts {
            message: "p".into(),
            by: by("ada"),
            ..o
        },
        Some(&vault),
    )
    .unwrap();
    match w.remote(&ada, "game").push(&c, "design") {
        Err(RemoteError::Repo(RepoError::OnlyInVault)) => {}
        other => panic!("{other:?}"),
    }
    let tip = c.head().unwrap().unwrap();
    let f =
        w.rt.block_on(raw_push(&w, &ada, &c, "design", &tip, |_| {}))
            .unwrap_err();
    assert!(f.message.contains("private files"), "{}", f.message);
    assert_eq!(w.hosted().branches().unwrap(), before);
    w.remote(&ada, "game")
        .push_with(&c, "design", &by("ada"), Some(&vault))
        .unwrap();
    assert_eq!(w.hosted().branches().unwrap()["design"], tip);
    w.clean();
    w.end();
}

/// All that a repository on the host is, but not what `sc` only remembers to
/// be faster.
fn lasting(repo: &Repo) -> Vec<(PathBuf, Vec<u8>)> {
    let at = repo.root().join(".sc");
    let mut all = files(&at);
    all.retain(|(p, _)| !p.starts_with(at.join("local")) && !p.ends_with("lock"));
    all.sort();
    all
}

/// Puts a branch of `r` at `tip`, as someone does who goes round the rules
/// of their own `sc`.
fn set_branch(r: &Repo, branch: &str, tip: &str) {
    let p = r.root().join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    refs["branches"][branch] = tip.into();
    std::fs::write(&p, refs.to_string()).unwrap();
}

/// What a repository and a person are down for.
fn used(db: &Db) -> (u64, u64) {
    let sql =
        "SELECT (SELECT sum(used_bytes) FROM repositories), (SELECT sum(used_bytes) FROM accounts)";
    let both = db.read("used", |v| v.one(sql, [], |r| Ok((r.get(0)?, r.get(1)?))));
    both.unwrap().unwrap()
}

/// Whatever the reason, not one byte stays, nor does an approval or a check.
#[test]
fn t375_a_refused_push_leaves_nothing_in_the_repository() {
    let w = World::new(|_| {});
    let (ada, bob) = (w.h.token("ada").1, w.h.token("bob").1);
    let key = sc::crypto::Key::generate().unwrap();
    let public = sc::gov::public_key_hex(&key).unwrap();
    let a = fresh(&w.work.join("a"), "ada");
    put(
        &a,
        ".sc-governance",
        format!("branch main\nprotect core/\napprover carol {public}\n"),
    );
    commit(&a, &by("ada"), "rules");
    w.remote(&ada, "game").push(&a, "main").unwrap();
    let b = w.clone(&bob, "b", "bob");
    w.clean();
    let start = (lasting(&w.hosted()), used(&w.h.db));
    let mut n = 0;
    // Each on a branch of its own at bob's, sent as `to`.
    let mut refused = |file: &str, to: &str, why: &str, start: &(Vec<_>, _)| {
        n += 1;
        let from = format!("try-{n}");
        b.switch("main", None, false, &by("bob")).unwrap();
        b.switch(&from, None, true, &by("bob")).unwrap();
        put(&b, file, format!("{why}\n").repeat(50_000));
        let tip = commit(&b, &by("bob"), why);
        // An approval by somebody who may not give one comes along.
        let mallory = sc::crypto::Key::generate().unwrap();
        b.approve(&tip, to, &mallory, "mallory", false, "", &by("mallory"))
            .unwrap();
        let was = b.branches().unwrap().get(to).cloned();
        set_branch(&b, to, &tip);
        let f = said(w.remote(&bob, "game").push(&b, to));
        assert_eq!(f.kind, FaultKind::Refused);
        assert!(f.message.contains(why), "{why}: {}", f.message);
        set_branch(&b, to, &was.unwrap_or(tip));
        w.clean();
        assert!(lasting(&w.hosted()) == start.0, "{why}: something stayed");
        assert_eq!(used(&w.h.db), start.1, "{why}");
    };
    refused("core/a.txt", "main", "approv", &start);
    // A file somebody else has locked, on a new branch.
    let locked = ["src/a.txt".to_string()];
    w.hosted().take_locks(&locked, "", &by("ada")).unwrap();
    let start = (lasting(&w.hosted()), used(&w.h.db));
    refused("src/a.txt", "side", "locked", &start);
    w.hosted().unlock_files(&locked, &by("ada"), None).unwrap();
    // The branch moved meanwhile.
    put(&a, "later.txt", "x");
    commit(&a, &by("ada"), "later");
    w.remote(&ada, "game").push(&a, "main").unwrap();
    w.clean();
    let start = (lasting(&w.hosted()), used(&w.h.db));
    refused("mine.txt", "main", "Pull first", &start);
    w.end();
}

/// The approval a rule asks for may come in the same push.
#[test]
fn an_approval_that_comes_with_its_commit_counts() {
    let w = World::new(|_| {});
    let ada = w.h.token("ada").1;
    let key = sc::crypto::Key::generate().unwrap();
    let public = sc::gov::public_key_hex(&key).unwrap();
    let a = fresh(&w.work.join("a"), "ada");
    put(
        &a,
        ".sc-governance",
        format!("branch main\nprotect core/\napprover carol {public}\n"),
    );
    commit(&a, &by("ada"), "rules");
    let far = w.remote(&ada, "game");
    far.push(&a, "main").unwrap();
    a.switch("core", None, true, &by("ada")).unwrap();
    put(&a, "core/a.txt", "x");
    let tip = commit(&a, &by("ada"), "the core");
    a.approve(&tip, "main", &key, "carol", false, "read it", &by("carol"))
        .unwrap();
    a.switch("main", None, false, &by("ada")).unwrap();
    a.merge("core", &by("ada"), None).unwrap();
    // Without it, the host says no.
    let kept = a.root().join(".sc/approvals");
    let aside = w.work.join("approvals");
    std::fs::rename(&kept, &aside).unwrap();
    assert!(said(far.push(&a, "main")).message.contains("approv"));
    std::fs::rename(&aside, &kept).unwrap();
    assert_eq!(far.push(&a, "main").unwrap().outcome, "pushed");
    assert_eq!(w.hosted().approvals(&tip).unwrap().len(), 1);
    w.clean();
    w.end();
}

/// Stores `raw` as an object of `r`, as another program than `sc` could.
fn forge(r: &Repo, raw: &[u8]) -> String {
    let id = blake3::hash(raw).to_hex().to_string();
    let at = r.root().join(".sc/objects").join(&id[..2]);
    std::fs::create_dir_all(&at).unwrap();
    std::fs::write(at.join(&id[2..]), raw).unwrap();
    id
}

#[test]
fn t8_the_host_refuses_a_secret_that_another_program_committed() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    w.remote(&bob, "game").push(&a, "main").unwrap();
    let before = w.hosted().branches().unwrap();
    put(&a, "deploy/notes.txt", "nothing yet\n");
    let honest = commit(&a, &by("bob"), "notes");
    let secret = format!("ghp_{}", "aB3dE5fG7h".repeat(4));
    // `sc` itself does not commit it.
    put(&a, "deploy/notes.txt", format!("the token:\n\n{secret}\n"));
    let o = CommitOpts {
        message: "x".into(),
        by: by("bob"),
        allow_exposure: true,
        skip_private: false,
    };
    assert!(matches!(a.commit(&o, None), Err(RepoError::Blocked(_))));
    // So the honest commit is made anew by hand, with another file in it.
    let read = |id: &str| a.object_piece(id, 0, MAX_PAYLOAD).unwrap().1;
    let mut old = blake3::hash(b"sc-blob\nnothing yet\n").to_hex().to_string();
    let mut new = forge(&a, format!("sc-blob\nthe token:\n\n{secret}\n").as_bytes());
    let main = before["main"].clone();
    let out = a.outgoing(&[honest], &[main]).unwrap();
    // Its directory, the one above and the commit each name the one before.
    for _ in 0..3 {
        let named = |id: &&String| String::from_utf8(read(id)).unwrap().contains(&old);
        let id = out.objects.iter().find(named).unwrap().clone();
        let raw = String::from_utf8(read(&id)).unwrap();
        (new, old) = (forge(&a, raw.replace(&old, &new).as_bytes()), id);
    }
    let p = a.root().join(".sc/refs.json");
    let refs = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, refs.replace(&old, &new)).unwrap();
    let a = Repo::open(a.root()).unwrap();
    assert_eq!(a.head().unwrap(), Some(new.clone()));
    let f = said(w.remote(&bob, "game").push(&a, "main"));
    assert_eq!(f.kind, FaultKind::Refused);
    let at = format!("{}:deploy/notes.txt:3:1 (github-token)", &new[..12]);
    assert!(f.message.contains(&at), "{}", f.message);
    // No flag gets there, so none is offered.
    assert!(f.message.contains("A host lets none through"));
    assert!(!f.message.contains("--allow-secret"), "{}", f.message);
    assert_eq!(w.hosted().branches().unwrap(), before);
    w.clean();
    // Not in the answer, and nowhere on the host.
    let jobs = w.h.db.read("jobs", |v| jobs::list(v, None, 99)).unwrap();
    let said = format!("{f:?} {jobs:?} {:?}", w.last_push());
    assert!(!said.contains(&secret[..12]), "{said}");
    assert!(w.hosted().leaks().unwrap().is_empty());
    w.end();
}

/// Tests can need made-up keys. Whoever runs the host lets them in on its own
/// machine, where the hosted repository is a folder; then nobody is asked again.
#[test]
fn t44_made_up_keys_come_in_on_the_machine_of_the_host() {
    let w = World::new(|_| {});
    let ada = w.h.token("ada").1;
    let far = w.remote(&ada, "game");
    let mut a = fresh(&w.work.join("a"), "ada");
    far.push(&a, "main").unwrap();
    let key = format!("let key = \"ghp_{}\";\n", "aB3dE5fG7h".repeat(4));
    put(&a, "tests/key.rs", &key);
    let o = CommitOpts {
        message: "a made-up key".into(),
        by: by("ada"),
        allow_exposure: false,
        skip_private: false,
    };
    let looks = |a: &Repo| a.secrets_found()[0].name.clone().unwrap();
    a.commit(&o, None).unwrap_err();
    a.allow_secrets(vec![looks(&a)]);
    a.commit(&o, None).unwrap();
    // Her yes here is in her own journal, and no host reads that.
    let mut a = Repo::open(a.root()).unwrap();
    let f = said(far.push(&a, "main"));
    assert!(f.message.contains("tests/key.rs:1:"), "{}", f.message);
    let hosted = w.hosted().root().to_path_buf();
    a.push(&hosted, "main", &by("ada"), None, None).unwrap_err();
    a.allow_secrets(vec![looks(&a)]);
    a.push(&hosted, "main", &by("ada"), None, None).unwrap();
    // From then on it is like any other file there.
    let b = w.clone(&ada, "b", "ada");
    b.switch("moved", None, true, &by("ada")).unwrap();
    std::fs::rename(b.root().join("tests/key.rs"), b.root().join("key.rs")).unwrap();
    // (`sc` asks about a commit here, as ever; the host does not.)
    let mut b = Repo::open(b.root()).unwrap();
    b.commit(&o, None).unwrap_err();
    b.allow_secrets(vec![looks(&b)]);
    b.commit(&o, None).unwrap();
    far.push(&b, "moved").unwrap();
    // A change to it is new.
    put(&b, "key.rs", key.replace("aB3", "bC4"));
    let mut b = Repo::open(b.root()).unwrap();
    b.commit(&o, None).unwrap_err();
    b.allow_secrets(vec![looks(&b)]);
    b.commit(&o, None).unwrap();
    assert_eq!(said(far.push(&b, "moved")).kind, FaultKind::Refused);
    w.end();
}

/// The newest commit of `r` made anew by hand: by `who`, and with or without
/// the note that a person agreed to what its rules open.
fn made_anew(r: &Repo, who: &By, agreed: bool) -> String {
    let id = r.head().unwrap().unwrap();
    let raw = r.object_piece(&id, 0, MAX_PAYLOAD).unwrap().1;
    let raw = raw.strip_prefix(b"sc-commit\n").unwrap();
    let mut c: serde_json::Value = serde_json::from_slice(raw).unwrap();
    c["by"] = serde_json::to_value(who).unwrap();
    c.as_object_mut().unwrap().remove("exposed");
    if agreed {
        c["exposed"] = serde_json::json!([".sc-visibility"]);
    }
    let new = forge(r, format!("sc-commit\n{c}").as_bytes());
    let branch = r.current_branch().unwrap();
    set_branch(r, &branch, &new);
    new
}

/// Rules that let everyone read what was closed get to the host only with a
/// person's yes in the commit itself, and the host knows whose commit it is.
#[test]
fn t45_rules_that_open_need_the_yes_of_the_person_who_is_signed_in() {
    const SHUT: &str = "public **\nprivate plans/**\n";
    let w = World::new(|_| {});
    let (ada, bob) = (w.h.token("ada").1, w.h.token("bob").1);
    w.h.db
        .write("agent", LONG, |tx| {
            accounts::add_account(tx, "helper", Some(("ada", "m1")), false, 1 << 30)?;
            accounts::set_grant(tx, "helper", "game", Some(Admin))
        })
        .unwrap();
    let helper = w.h.token("helper").1;
    let agent = By {
        person: Some("ada".into()),
        agent: Some("helper".into()),
        model: Some("m1".into()),
    };
    let a = fresh(&w.work.join("a"), "ada");
    put(&a, ".sc-visibility", SHUT);
    commit(&a, &by("ada"), "plans are ours");
    w.remote(&ada, "game").push(&a, "main").unwrap();
    let before = w.hosted().branches().unwrap();

    let open = |r: &Repo, branch: &str, who: &By, agreed: bool| {
        r.switch("main", None, false, who).unwrap();
        r.switch(branch, None, true, who).unwrap();
        put(r, ".sc-visibility", "public **\n");
        commit(r, &by("ada"), "open");
        let id = made_anew(r, who, agreed);
        (Repo::open(r.root()).unwrap(), id)
    };
    for (n, (token, who, agreed, why)) in [
        // An agent's yes is none, whatever its rights are here.
        (&helper, &agent, true, "a person who agrees"),
        (&helper, &agent, false, "a person who agrees"),
        // Nor does it speak for a person, its own one included.
        (&helper, &by("ada"), true, "signed in as"),
        // And a person has to say so.
        (&bob, &by("bob"), false, "a person who agrees"),
        (&bob, &by("ada"), true, "signed in as"),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("c{n}");
        let r = w.clone(token, &name, "bob");
        // On a branch that is there, and on one that is new.
        let (r, id) = open(&r, &name, who, agreed);
        set_branch(&r, "main", &id);
        for branch in ["main", &name] {
            let r = Repo::open(r.root()).unwrap();
            let f = said(w.remote(token, "game").push(&r, branch));
            assert_eq!(f.kind, FaultKind::Refused, "{n} {branch}");
            assert!(f.message.contains(why), "{n} {branch}: {}", f.message);
            assert!(!f.message.contains("run it again"), "{}", f.message);
            assert_eq!(w.hosted().branches().unwrap(), before, "{n} {branch}");
        }
    }

    // What the refusal says to do works: here for a person who first took
    // over what an agent did.
    let b = w.clone(&bob, "b", "bob");
    let (b, _) = open(&b, "side", &by("bob"), false);
    w.remote(&bob, "game").push(&b, "side").unwrap_err();
    put(&b, ".sc-visibility", SHUT);
    commit(&b, &by("bob"), "back");
    put(&b, ".sc-visibility", "public **\n");
    let o = CommitOpts {
        message: "open".into(),
        by: by("bob"),
        allow_exposure: false,
        skip_private: false,
    };
    b.commit(&o, None).unwrap_err();
    commit(&b, &by("bob"), "open, and I agree");
    let far = w.remote(&bob, "game");
    far.push(&b, "side").unwrap();
    // Others need no second yes for what it has: the commit says it.
    w.remote(&helper, "game")
        .pull(&a, "side", false, &agent, None)
        .unwrap();
    a.switch("side", None, false, &agent).unwrap();
    put(&a, "more.txt", "more");
    commit(&a, &agent, "on top");
    w.remote(&helper, "game").push(&a, "side").unwrap();
    // A landing changes no such rules, whoever agreed.
    let f = said(far.land(&w.clone(&bob, "l", "bob"), "side", "main"));
    assert!(f.message.contains(".sc-visibility"), "{}", f.message);
    assert_eq!(w.hosted().branches().unwrap()["main"], before["main"]);
    // The push that moves `main` there is one.
    set_branch(&b, "main", &b.head().unwrap().unwrap());
    far.push(&Repo::open(b.root()).unwrap(), "main").unwrap();
    w.end();
}

/// A yes that a person gives when they merge counts as one in a commit.
#[test]
fn t45_a_yes_at_a_merge_gets_to_the_host() {
    let w = World::new(|_| {});
    let ada = w.h.token("ada").1;
    let far = w.remote(&ada, "game");
    let a = fresh(&w.work.join("a"), "ada");
    a.switch("old", None, true, &by("ada")).unwrap();
    a.switch("main", None, false, &by("ada")).unwrap();
    put(&a, ".sc-visibility", "public **\nprivate plans/**\n");
    commit(&a, &by("ada"), "plans are ours");
    far.push(&a, "main").unwrap();
    // The other side opens more, and nobody was asked.
    a.switch("side", None, true, &by("ada")).unwrap();
    put(&a, ".sc-visibility", "public **\n");
    commit(&a, &by("ada"), "open");
    made_anew(&a, &by("ada"), false);
    let a = Repo::open(a.root()).unwrap();
    a.switch("main", None, false, &by("ada")).unwrap();
    put(&a, "b.txt", "b");
    commit(&a, &by("ada"), "meanwhile");
    a.merge("side", &by("ada"), None).unwrap_err();
    commit(&a, &by("ada"), "merge, and I agree");
    far.push(&a, "main").unwrap();
    let now = w.hosted().branches().unwrap()["main"].clone();
    assert_eq!(Some(now), a.head().unwrap());
    w.end();
}

/// A commit made by hand, by a client that asks nobody: every file is one that
/// anyone can read. Returns its id.
fn by_hand(r: &Repo, who: &By, parents: &[&str], files: &[(&str, &str)]) -> String {
    agreed_by_hand(r, who, parents, files, false)
}

/// [`by_hand`], with or without a yes to what its rules open.
fn agreed_by_hand(
    r: &Repo,
    who: &By,
    parents: &[&str],
    files: &[(&str, &str)],
    yes: bool,
) -> String {
    fn tree(r: &Repo, files: &[(&str, &str)]) -> String {
        let mut here = BTreeMap::new();
        let mut below: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
        for (p, text) in files {
            match p.split_once('/') {
                Some((dir, rest)) => below.entry(dir).or_default().push((rest, text)),
                None => {
                    here.insert(*p, forge(r, format!("sc-blob\n{text}").as_bytes()));
                }
            }
        }
        let dirs: BTreeMap<_, _> = below.iter().map(|(d, f)| (*d, tree(r, f))).collect();
        let node = serde_json::json!({ "files": here, "dirs": dirs });
        forge(r, format!("sc-tree\n{node}").as_bytes())
    }
    let mut c = serde_json::json!({
        "format": 2, "parents": parents, "tree": tree(r, files),
        "message": "by hand", "by": who, "time": 1_760_000_000,
    });
    if yes {
        c["exposed"] = serde_json::json!([".sc-visibility"]);
    }
    forge(r, format!("sc-commit\n{c}").as_bytes())
}

/// T400: a file that everyone can read never lands where the rules beside it
/// say private: not on `main`, not on a new branch, however it is brought.
#[test]
fn t400_a_readable_file_under_a_private_path_is_refused() {
    const SHUT: &str = "public **\nprivate plans/**\nnever *.psd\n";
    const RULES: (&str, &str) = (".sc-visibility", SHUT);
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let (far, who) = (w.remote(&bob, "game"), by("bob"));
    let a = fresh(&w.work.join("a"), "bob");
    put(&a, ".sc-visibility", SHUT);
    let shut = commit(&a, &who, "plans are ours");
    far.push(&a, "main").unwrap();
    let before = w.hosted().branches().unwrap();
    let one = ("src/a.txt", "one\n");
    let hand = |parents: &[&str], files: &[(&str, &str)]| by_hand(&a, &who, parents, files);

    let plan = ("plans/x.txt", "the plan");
    let added = hand(&[&shut], &[RULES, one, plan]);
    // Taken out again by the next one: it stays in the history.
    let out = hand(&[&added], &[RULES, one]);
    // Another way to write the same path, and a file never to be stored.
    let alike = hand(&[&shut], &[RULES, one, ("Plans/deep/x.txt", "the plan")]);
    let never = hand(&[&shut], &[RULES, one, ("art/hero.psd", "layers")]);
    // Moved there, from where anyone could read it.
    let moved = hand(&[&shut], &[RULES, ("plans/a.txt", "one\n")]);
    // Closed in the same push, with the file left where it was: rules first,
    // file first, and both at once.
    let more = (
        ".sc-visibility",
        "public **\nprivate {plans,src}/**\nnever *.psd\n",
    );
    let closed = hand(&[&shut], &[more, one]);
    // The rules are hidden, or make no sense, and the file comes with that or
    // after it.
    let hidden = hand(&[&shut], &[one, plan]);
    let first = hand(&[&shut], &[one]);
    let later = hand(&[&first], &[one, plan]);
    let odd = hand(&[&shut], &[(".sc-visibility", "nonsense\n"), one, plan]);
    // A merge, of which one side says nothing of it, and one with a history
    // of its own.
    let side = hand(&[&shut], &[RULES, one, ("b.txt", "b")]);
    let merge = hand(&[&shut, &side], &[RULES, one, ("b.txt", "b"), plan]);
    let own = hand(&[], &[RULES, plan]);
    let rootless = hand(&[], &[plan]);
    let joins = hand(&[&shut, &rootless], &[RULES, one]);
    for (what, tip, path) in [
        ("added", &added, "plans/x.txt"),
        ("taken out again", &out, "plans/x.txt"),
        ("another case", &alike, "Plans/deep/x.txt"),
        ("never", &never, "art/hero.psd"),
        ("moved", &moved, "plans/a.txt"),
        ("closed since", &closed, "src/a.txt"),
        ("no rules", &hidden, "plans/x.txt"),
        ("rules gone before", &later, "plans/x.txt"),
        ("odd rules", &odd, "plans/x.txt"),
        ("a merge", &merge, "plans/x.txt"),
        ("a history of its own", &own, "plans/x.txt"),
        ("one that is joined", &joins, "plans/x.txt"),
    ] {
        for branch in ["main", "new"] {
            if branch == "main" && tip == &own {
                continue; // Not a step forward: refused for that.
            }
            set_branch(&a, branch, tip);
            let f = said(far.push(&Repo::open(a.root()).unwrap(), branch));
            assert_eq!(f.kind, FaultKind::Refused, "{what} {branch}");
            let named = f.message.contains(path) || what == "odd rules" && branch == "main";
            assert!(named, "{what} {branch}: {}", f.message);
            assert!(!f.message.contains("--allow-exposure"), "{}", f.message);
            assert_eq!(w.hosted().branches().unwrap(), before, "{what} {branch}");
        }
        // So it gets no place in the line of what is to land either.
        let r = Repo::open(a.root()).unwrap();
        said(far.queue_add(&r, "new", "main", ""));
        assert!(
            !w.hosted()
                .root()
                .join(".sc/objects")
                .join(&tip[..2])
                .join(&tip[2..])
                .exists()
        );
    }

    // What is as the rules say lands, and so does closing a path as `sc` does:
    // the file is gone from what everyone reads.
    let good = hand(&[&shut, &side], &[RULES, one, ("b.txt", "b")]);
    let good = hand(&[&good], &[more, ("b.txt", "b")]);
    set_branch(&a, "main", &good);
    far.push(&Repo::open(a.root()).unwrap(), "main").unwrap();
    w.clean();
    w.end();
}

/// T400: what is on the host from before this was looked for stays usable. It
/// gets onto no other branch, by a push, a landing or the queue's push.
#[test]
fn t400_old_history_stays_usable_and_goes_nowhere_else() {
    const RULES: (&str, &str) = (".sc-visibility", "public **\nprivate plans/**\n");
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let (far, who) = (w.remote(&bob, "game"), by("bob"));
    let a = fresh(&w.work.join("a"), "bob");
    put(&a, ".sc-visibility", RULES.1);
    let shut = commit(&a, &who, "plans are ours");
    far.push(&a, "main").unwrap();
    // Put there by hand, as if an older host had let it in.
    let hosted = w.hosted();
    let (one, plan) = (("src/a.txt", "one\n"), ("plans/x.txt", "the plan"));
    let old = [&hosted, &a].map(|r| by_hand(r, &who, &[&shut], &[RULES, one, plan]));
    assert_eq!(old[0], old[1]);
    set_branch(&hosted, "old", &old[0]);
    let push = |branch: &str, tip: &str| {
        set_branch(&a, branch, tip);
        far.push(&Repo::open(a.root()).unwrap(), branch)
    };
    let hand = |parents: &[&str], files: &[(&str, &str)]| by_hand(&a, &who, parents, files);

    // Work goes on there, and a branch can start there.
    let on = hand(&[&old[0]], &[RULES, one, plan, ("b.txt", "b")]);
    push("old", &on).unwrap();
    push("again", &on).unwrap();
    // The file itself does not change where everyone can read it.
    let edit = hand(&[&on], &[RULES, one, ("plans/x.txt", "a new plan")]);
    let f = said(push("old", &edit));
    assert!(f.message.contains("plans/x.txt"), "{}", f.message);
    set_branch(&a, "old", &on);
    // `main` does not take it, neither as it is nor merged.
    let f = said(push("main", &on));
    assert!(f.message.contains("plans/x.txt"), "{}", f.message);
    let f = said(far.land(&a, "old", "main"));
    assert!(f.message.contains("plans/x.txt"), "{}", f.message);
    let main = hand(&[&shut], &[RULES, one, ("c.txt", "c")]);
    push("main", &main).unwrap();
    let both = [RULES, one, plan, ("b.txt", "b"), ("c.txt", "c")];
    let merged = hand(&[&main, &on], &both);
    let f = said(push("main", &merged));
    assert!(f.message.contains("plans/x.txt"), "{}", f.message);
    let f = said(far.land(&a, "old", "main"));
    assert!(f.message.contains("plans/x.txt"), "{}", f.message);
    // Without that file it is welcome.
    let clean = hand(&[&main, &on], &[both[0], both[1], both[3], both[4]]);
    push("main", &clean).unwrap();
    w.clean();
    w.end();
}

/// T401: ada opens the rules on a branch of her own and closes them again. An
/// agent that merges the older commit brings her yes to nobody.
#[test]
fn t401_a_yes_that_was_taken_back_lands_nowhere() {
    const SHUT: [(&str, &str); 1] = [(".sc-visibility", "public **\nprivate plans/**\n")];
    const OPEN: [(&str, &str); 1] = [(".sc-visibility", "public **\n")];
    let w = World::new(|_| {});
    w.h.db
        .write("agent", LONG, |tx| {
            accounts::add_account(tx, "helper", Some(("ada", "m1")), false, 1 << 30)?;
            accounts::set_grant(tx, "helper", "game", Some(Push))
        })
        .unwrap();
    let (ada, helper) = (w.h.token("ada").1, w.h.token("helper").1);
    let agent = By {
        person: Some("ada".into()),
        agent: Some("helper".into()),
        model: Some("m1".into()),
    };
    let a = fresh(&w.work.join("a"), "ada");
    let push = |token: &str, branch: &str, tip: &str| {
        set_branch(&a, branch, tip);
        w.remote(token, "game")
            .push(&Repo::open(a.root()).unwrap(), branch)
    };
    let shut = by_hand(&a, &by("ada"), &[], &SHUT);
    push(&ada, "main", &shut).unwrap();
    for again in [false, true] {
        let main = w.hosted().branches().unwrap()["main"].clone();
        let yes = agreed_by_hand(&a, &by("ada"), &[&main], &OPEN, true);
        push(&ada, "side", &yes).unwrap();
        let closed = by_hand(&a, &by("ada"), &[&yes], &SHUT);
        push(&ada, "side", &closed).unwrap();
        // The older commit as it is, merged, and by way of another branch.
        push(&helper, "mine", &yes).unwrap();
        let on = by_hand(&a, &agent, &[&main, &yes], &OPEN);
        for tip in [&yes, &on] {
            let f = said(push(&helper, "main", tip));
            assert_eq!(f.kind, FaultKind::Refused);
            assert!(f.message.contains("a person who agrees"), "{}", f.message);
        }
        assert_eq!(w.hosted().branches().unwrap()["main"], main);
        // She says it once more, and then it counts for the agent as well.
        if again {
            let yes = agreed_by_hand(&a, &by("ada"), &[&closed], &OPEN, true);
            push(&ada, "side", &yes).unwrap();
            let on = by_hand(&a, &agent, &[&main, &yes], &OPEN);
            push(&helper, "main", &on).unwrap();
        } else {
            // `main` takes in what closed it too.
            let on = by_hand(&a, &agent, &[&main, &closed], &SHUT);
            push(&helper, "main", &on).unwrap();
        }
    }
    w.clean();
    w.end();
}

/// T402: an admin may bring in what others wrote. A yes in it counts, so the
/// push names it, and so does the repository's journal.
#[test]
fn t402_an_admin_hears_whose_yes_they_bring() {
    const SHUT: [(&str, &str); 1] = [(".sc-visibility", "public **\nprivate plans/**\n")];
    const OPEN: [(&str, &str); 1] = [(".sc-visibility", "public **\n")];
    let w = World::new(|_| {});
    let ada = w.h.token("ada").1;
    let a = fresh(&w.work.join("a"), "ada");
    let push = |tip: &str| {
        set_branch(&a, "main", tip);
        let a = Repo::open(a.root()).unwrap();
        w.remote(&ada, "game").push(&a, "main").unwrap().notes
    };
    let last = || w.hosted().journal_entries().unwrap().pop().unwrap();
    let shut = by_hand(&a, &by("ada"), &[], &SHUT);
    assert!(push(&shut).is_empty());
    let yes = agreed_by_hand(&a, &by("carol"), &[&shut], &OPEN, true);
    let more = by_hand(&a, &by("carol"), &[&yes], &OPEN);
    let notes = push(&more);
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].contains(&format!("commit {yes} by carol")),
        "{notes:?}"
    );
    assert_eq!(last().yes_brought, [format!("{yes} by carol")]);
    // Her own says nothing new to her.
    let own = by_hand(&a, &by("ada"), &[&more], &SHUT);
    push(&own);
    let own = agreed_by_hand(&a, &by("ada"), &[&own], &OPEN, true);
    assert!(push(&own).is_empty() && last().yes_brought.is_empty());
    // A long list is cut short, and the journal has more of it.
    let mut tip = own;
    for _ in 0..25 {
        let shut = by_hand(&a, &by("carol"), &[&tip], &SHUT);
        tip = agreed_by_hand(&a, &by("carol"), &[&shut], &OPEN, true);
    }
    assert_eq!((push(&tip).len(), last().yes_brought.len()), (21, 25));
    assert!(w.hosted().audit().unwrap().ok);
    w.end();
}

/// A connection by hand, signed in.
async fn raw_hello(
    w: &World,
    token: &str,
) -> Framed<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let mut c = w.h.raw().await;
    c.set_idle_timeout(LONG);
    let hello = sc::sync::Hello {
        protocol: 1,
        token: Some(token.into()),
    };
    c.send(&sc::sync::frame(Kind::Hello, 0, &hello).unwrap())
        .await
        .unwrap();
    c.recv().await.unwrap().unwrap();
    c
}

/// A push by hand, with `twist` applied to what would be sent.
async fn raw_push(
    w: &World,
    token: &str,
    r: &Repo,
    branch: &str,
    tip: &str,
    twist: impl FnOnce(&mut Vec<Vec<u8>>),
) -> Result<Pushed, Fault> {
    let mut c = raw_hello(w, token).await;
    let out = r
        .outgoing(
            &[tip.to_string()],
            &w.hosted()
                .branches()
                .unwrap()
                .into_values()
                .collect::<Vec<_>>(),
        )
        .unwrap();
    let ask = Ask::Push {
        repository: "game".into(),
        id: r.id().into(),
        branch: branch.into(),
        tip: tip.into(),
        objects: out.objects.len() as u64,
        bytes: out.bytes,
        records: 0,
    };
    c.send(&sc::sync::frame(Kind::Ask, 1, &ask).unwrap())
        .await
        .unwrap();
    let f = c.recv().await.unwrap().unwrap();
    if f.kind == Kind::Error {
        return Err(sc::sync::read(&f).unwrap());
    }
    let up: Upload = sc::sync::read(&f).unwrap();
    let mut parts = Vec::new();
    for hex in &out.objects {
        let (total, bytes) = r.object_piece(hex, 0, MAX_PAYLOAD / 2).unwrap();
        let id = packet::id_list(std::slice::from_ref(hex))
            .unwrap()
            .try_into()
            .unwrap();
        let mut p = Vec::new();
        Piece {
            id,
            total,
            from: 0,
            bytes: &bytes,
        }
        .put(&mut p);
        parts.push(p);
    }
    twist(&mut parts);
    for p in parts {
        let _ = c.send(&Frame::new(Kind::Part, 1, p).unwrap()).await;
    }
    let ask = Ask::Finish {
        upload: up.upload,
        attempt: "a".repeat(32),
    };
    let _ = c.send(&sc::sync::frame(Kind::Ask, 1, &ask).unwrap()).await;
    let f = c.recv().await.unwrap().unwrap();
    match f.kind {
        Kind::Answer => Ok(sc::sync::read(&f).unwrap()),
        _ => Err(sc::sync::read(&f).unwrap()),
    }
}

#[test]
fn t347_objects_that_are_wrong_missing_or_too_many_never_reach_the_repository() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    let tip = a.head().unwrap().unwrap();
    type Twist = fn(&mut Vec<Vec<u8>>);
    let cases: [(&str, Twist); 8] = [
        ("does not match its id", |p| *p[0].last_mut().unwrap() ^= 1),
        ("missing", |p| drop(p.remove(0))),
        ("is missing", |p| drop(p.pop())),
        ("out of order", |p| p[0][39] = 0xff),
        ("does not read", |p| p[0][47] = 1),
        ("not read", |p| p[0][51] = 0xff),
        ("no kind of object", |p| {
            let junk = b"not an object of ours".to_vec();
            let mut one = Vec::new();
            Piece {
                id: *blake3::hash(&junk).as_bytes(),
                total: junk.len() as u64,
                from: 0,
                bytes: &junk,
            }
            .put(&mut one);
            p[0] = one;
        }),
        ("more than was announced", |p| {
            let one = p[0].clone();
            p.extend(std::iter::repeat_n(one, 50));
        }),
    ];
    for (what, twist) in cases {
        let f =
            w.rt.block_on(raw_push(&w, &bob, &a, "main", &tip, twist))
                .expect_err(what);
        assert!(
            matches!(f.kind, FaultKind::Refused | FaultKind::BadRequest),
            "{what}: {f:?}"
        );
        assert!(f.message.contains(what), "{what}: {}", f.message);
        assert!(
            !f.message.contains(w.h.tmp.path().to_str().unwrap()),
            "{what}: {}",
            f.message
        );
        assert!(w.hosted().branches().unwrap().is_empty(), "{what}");
        assert!(w.hosted().fsck().unwrap().is_empty(), "{what}");
    }
    // The same push, honest, still works after all that.
    assert_eq!(
        w.remote(&bob, "game").push(&a, "main").unwrap().outcome,
        "created"
    );
    assert!(w.hosted().fsck().unwrap().is_empty());
    w.clean();
    w.end();
}

#[test]
fn t347_an_announcement_that_makes_no_sense_is_not_stored() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let long = "b".repeat(301);
    let (id, tip) = ("a".repeat(32), "b".repeat(64));
    let bad = [
        ("", "main", tip.as_str()),
        (&id[1..], "main", &tip),
        ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "main", &tip),
        ("../../../../../../../../../../etc", "main", &tip),
        (&id, "main", ""),
        (&id, "main", &tip[1..]),
        (&id, "main", &id),
        (&id, "", &tip),
        (&id, "../up", &tip),
        (&id, "two words\n", &tip),
        (&id, &long, &tip),
    ];
    w.rt.block_on(async {
        let mut c = Client::connect(&w.h.at, Some(bob)).await.unwrap();
        for (id, branch, tip) in bad {
            let ask = Ask::Push {
                repository: "game".into(),
                id: id.into(),
                branch: branch.into(),
                tip: tip.into(),
                objects: 1,
                bytes: 1,
                records: 0,
            };
            match c.ask::<Upload>(&ask).await {
                Err(HostError::Fault(f)) => assert_eq!(f.kind, FaultKind::BadRequest, "{ask:?}"),
                r => panic!("{ask:?}: {r:?}"),
            }
        }
    });
    let begun = w.h.db.read("begun", |v| {
        v.one("SELECT count(*) FROM uploads", [], |r| r.get::<_, i64>(0))
    });
    assert_eq!(begun.unwrap(), Some(0));
    w.end();
}

/// One answer to a pull of a host that means harm.
struct Hostile {
    objects: u64,
    bytes: u64,
    offers: Vec<Vec<String>>,
    parts: Vec<Vec<u8>>,
}

/// Answers one client so, and returns the port it does that on.
async fn hostile(dir: &Path, r: &Repo, h: Hostile) -> u16 {
    let tls = transport::server_config(
        transport::load_certs(&dir.join("cert.pem")).unwrap(),
        transport::load_key(&dir.join("key.pem")).unwrap(),
        None,
    )
    .unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let refs = Refs {
        id: r.id().into(),
        head: "main".into(),
        branches: r.branches().unwrap(),
        locks: String::new(),
    };
    tokio::spawn(async move {
        let mut c = transport::accept(l.accept().await.unwrap().0, tls)
            .await
            .unwrap();
        let frame = |k, p| Frame::new(k, 1, p).unwrap();
        c.recv().await.unwrap().unwrap();
        let hello = sc::sync::Welcome {
            protocol: 1,
            who: None,
            expires: None,
            renews: None,
        };
        let hello = sc::sync::frame(Kind::Hello, 0, &hello).unwrap();
        c.send(&hello).await.unwrap();
        c.recv().await.unwrap().unwrap();
        let first = Fetched {
            refs,
            objects: h.objects,
            bytes: h.bytes,
        };
        let first = sc::sync::frame(Kind::Answer, 1, &first).unwrap();
        c.send(&first).await.unwrap();
        for o in &h.offers {
            let list = packet::id_list(o).unwrap();
            c.send(&frame(Kind::Offer, list)).await.unwrap();
            if !matches!(c.recv().await, Ok(Some(_))) {
                return; // It had enough.
            }
        }
        let _ = c.send(&frame(Kind::End, vec![])).await;
        for p in h.parts {
            let _ = c.send(&frame(Kind::Part, p)).await;
        }
        let none = sc::sync::frame(Kind::Answer, 1, &serde_json::json!({})).unwrap();
        let _ = c.send(&none).await;
        let _ = c.recv().await;
    });
    port
}

#[test]
fn t347_a_client_takes_only_what_it_asked_for_and_the_host_announced() {
    let w = World::new(|_| {});
    let a = fresh(&w.work.join("a"), "bob");
    let object = |n: usize| {
        let raw = format!("sc-blob\n{}", "x".repeat(n));
        let id = blake3::hash(raw.as_bytes());
        let mut p = Vec::new();
        Piece {
            id: *id.as_bytes(),
            total: raw.len() as u64,
            from: 0,
            bytes: raw.as_bytes(),
        }
        .put(&mut p);
        (id.to_hex().to_string(), p, raw.len() as u64)
    };
    let (x, y) = (object(100), object(200));
    let all = x.2 + y.2;
    // Of one that was wanted from its beginning, only the end.
    let mut tail = Vec::new();
    Piece {
        id: packet::id_list(std::slice::from_ref(&x.0))
            .unwrap()
            .try_into()
            .unwrap(),
        total: x.2,
        from: 50,
        bytes: &[b'x'; 10],
    }
    .put(&mut tail);
    let ids = |l: &[&(String, Vec<u8>, u64)]| l.iter().map(|o| o.0.clone()).collect::<Vec<_>>();
    // What it does, what is said of it, and how much may be stored by then.
    type Case<'a> = (&'a str, u64, u64, Vec<Vec<String>>, Vec<&'a Vec<u8>>, u64);
    let cases: [Case; 8] = [
        ("not asked for", 1, 9000, vec![ids(&[&x])], vec![&y.1], 0),
        (
            "not asked for",
            1,
            9000,
            vec![ids(&[&x])],
            vec![&x.1, &x.1],
            x.2,
        ),
        (
            "end of something it was not asked for",
            1,
            9000,
            vec![ids(&[&x])],
            vec![&tail],
            0,
        ),
        (
            "more bytes than",
            2,
            all - 1,
            vec![ids(&[&x, &y])],
            vec![&x.1, &y.1],
            x.2,
        ),
        (
            "had not announced",
            1,
            9000,
            vec![ids(&[&x, &y])],
            vec![],
            0,
        ),
        (
            "had not announced",
            1,
            9000,
            vec![ids(&[&x]), vec![]],
            vec![],
            0,
        ),
        (
            "offer twice",
            9,
            9000,
            vec![ids(&[&x]), ids(&[&x])],
            vec![],
            0,
        ),
        ("less than", 2, 9000, vec![ids(&[&x, &y])], vec![&x.1], x.2),
    ];
    for (what, objects, bytes, offers, parts, most) in cases {
        let h = Hostile {
            objects,
            bytes,
            offers,
            parts: parts.into_iter().cloned().collect(),
        };
        let port = w.rt.block_on(hostile(w.h.tmp.path(), &a, h));
        let url = format!("sc://localhost:{port}/game");
        let r = Remote::new(&url, w.h.at.ca.clone(), "sct_x")
            .unwrap()
            .with_pauses(vec![])
            .pull(&a, "main", false, &by("bob"), None);
        let e = r.map(|r| r.outcome).unwrap_err().to_string();
        assert!(e.contains(what), "{what}: {e}");
        let stored = uploads::size_of(&a.parcel_dir().join(".sc/objects")).unwrap();
        let n = u64::from(most > 0);
        assert_eq!(stored, most + n * uploads::EACH, "{what}");
        std::fs::remove_dir_all(a.parcel_dir()).unwrap();
    }
    // The same without a lie gets to the end.
    let h = Hostile {
        objects: 2,
        bytes: all,
        offers: vec![ids(&[&x]), ids(&[&y])],
        parts: vec![[x.1, y.1].concat()],
    };
    let port = w.rt.block_on(hostile(w.h.tmp.path(), &a, h));
    let r = Remote::new(
        &format!("sc://localhost:{port}/game"),
        w.h.at.ca.clone(),
        "sct_x",
    )
    .unwrap()
    .pull(&a, "main", false, &by("bob"), None)
    .unwrap();
    assert_eq!(r.outcome, "up-to-date");
    w.end();
}

#[test]
fn t333_a_repository_opens_only_for_who_may() {
    let w = World::new(|_| {});
    let (ada, bob) = (w.h.token("ada").1, w.h.token("bob").1);
    let a = fresh(&w.work.join("a"), "ada");
    w.remote(&ada, "game").push(&a, "main").unwrap();
    for name in ["hidden", "no-such-thing"] {
        let f = said(w.remote(&bob, name).push(&a, "main"));
        assert_eq!(f.kind, FaultKind::Unknown);
        assert!(f.message.contains("no such repository"));
        let url = w.url(name);
        assert_eq!(
            said(
                w.remote(&bob, name)
                    .clone_to(&url, &w.work.join("x"), &by("bob"), None)
            )
            .kind,
            FaultKind::Unknown
        );
    }
    w.h.db
        .write("less", LONG, |tx| {
            accounts::set_grant(tx, "bob", "game", Some(Read))
        })
        .unwrap();
    let b = w.clone(&bob, "b", "bob");
    put(&b, "b", "b");
    commit(&b, &by("bob"), "b");
    assert_eq!(
        said(w.remote(&bob, "game").push(&b, "main")).kind,
        FaultKind::NotAllowed
    );
    let begun = w.h.db.read("begun", |v| {
        v.one("SELECT max(id) FROM uploads", [], |r| {
            r.get::<_, Option<i64>>(0)
        })
    });
    assert_eq!(
        begun.unwrap().flatten(),
        None,
        "refused before it was stored"
    );
    // Only what was offered can be asked for.
    w.rt.block_on(async {
        let mut c = raw_hello(&w, &bob).await;
        let ask = Ask::Fetch {
            also: vec![],
            branches: Vec::new(),
            sealed: false,
            repository: "game".into(),
            have: vec![],
        };
        c.send(&sc::sync::frame(Kind::Ask, 1, &ask).unwrap())
            .await
            .unwrap();
        let refs: Refs = sc::sync::read(&c.recv().await.unwrap().unwrap()).unwrap();
        assert_eq!(refs.branches.len(), 1);
        assert_eq!(c.recv().await.unwrap().unwrap().kind, Kind::Offer);
        c.send(&Frame::new(Kind::Want, 1, vec![7; 40]).unwrap())
            .await
            .unwrap();
        assert_eq!(c.recv().await.unwrap().unwrap().kind, Kind::Error);
    });
    w.end();
}

/// Wants all that `offer` offers, from byte `from` on.
fn want_all(offer: &Frame, from: u64) -> Frame {
    let ids = packet::ids(&offer.payload).unwrap().into_iter();
    let wants: Vec<_> = ids.map(|i| (i, from)).collect();
    Frame::new(Kind::Want, 1, packet::want_list(&wants).unwrap()).unwrap()
}

#[test]
fn t347_a_place_no_object_has_is_refused() {
    let w = World::new(|_| {});
    let ada = w.h.token("ada").1;
    let a = fresh(&w.work.join("a"), "ada");
    w.remote(&ada, "game").push(&a, "main").unwrap();
    for from in [1 << 20, 1 << 62, u64::MAX] {
        w.rt.block_on(async {
            let mut c = raw_hello(&w, &ada).await;
            let ask = Ask::Fetch {
                also: vec![],
                branches: Vec::new(),
                sealed: false,
                repository: "game".into(),
                have: vec![],
            };
            let ask = sc::sync::frame(Kind::Ask, 1, &ask).unwrap();
            c.send(&ask).await.unwrap();
            c.recv().await.unwrap().unwrap();
            let offer = c.recv().await.unwrap().unwrap();
            c.send(&want_all(&offer, from)).await.unwrap();
            assert_eq!(c.recv().await.unwrap().unwrap().kind, Kind::End);
            let f = c.recv().await.unwrap().unwrap();
            assert_eq!(f.kind, Kind::Error, "{from}");
        });
    }
    w.end();
}

#[test]
fn t336_a_push_that_does_not_fit_is_refused_before_it_is_sent() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    let max = |n: i64| {
        w.h.db
            .write("max", LONG, move |tx| {
                tx.run("UPDATE repositories SET max_bytes = ?1", [n])
            })
            .unwrap()
    };
    max(5000);
    let f = said(w.remote(&bob, "game").push(&a, "main"));
    assert_eq!(f.kind, FaultKind::Refused);
    assert!(f.message.contains("bytes left"), "{}", f.message);
    max(1 << 30);
    w.remote(&bob, "game").push(&a, "main").unwrap();
    w.clean();
    let used = w.h.db.read("used", |v| {
        v.one("SELECT (SELECT used_bytes FROM repositories WHERE id = 1), (SELECT used_bytes FROM accounts WHERE name = 'bob')", [], |r| {
            Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?))
        })
    });
    let (repo, person) = used.unwrap().unwrap();
    assert_eq!(repo, person);
    assert!((4 * 4096..60_000).contains(&repo), "{repo}");
    w.end();
}

/// Two people who may push to one repository of `cap` bytes, on a large disk.
struct Shared {
    _tmp: tempfile::TempDir,
    db: Arc<Db>,
    who: Vec<accounts::Who>,
}

impl Shared {
    const DISK: (u64, u64) = (1 << 50, 0);

    fn new(cap: u64) -> Shared {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let d = DataDir::open(&root.join("data"), Use::Host).unwrap();
        let db = Arc::new(Db::open(&d, db::Settings::default()).unwrap());
        let who = db.write("people", LONG, move |tx| {
            accounts::add_repository(tx, "game", cap)?;
            ["mal", "vic"]
                .into_iter()
                .map(|p| {
                    accounts::add_account(tx, p, None, false, 1 << 40)?;
                    accounts::set_grant(tx, p, "game", Some(Push))?;
                    let t = accounts::Token::random()?;
                    accounts::make_token(tx, &t, p, "", None, &[])?;
                    Ok::<_, accounts::AccountError>(accounts::sign_in(tx, &t)?.unwrap())
                })
                .collect()
        });
        Shared {
            _tmp: tmp,
            db,
            who: who.unwrap(),
        }
    }

    /// `who` announces one object of `bytes` with its overhead.
    fn announce(&self, who: usize, branch: &str, bytes: u64) -> Result<uploads::Upload, NoRoom> {
        let (who, place) = (
            self.who[who].clone(),
            accounts::Place {
                id: 1,
                name: "game".into(),
            },
        );
        let a = Announced {
            of: "a".repeat(32),
            branch: branch.into(),
            tip: "b".repeat(64),
            objects: 1,
            bytes: bytes - uploads::EACH,
            records: 0,
        };
        self.db.write("announce", LONG, move |tx| {
            uploads::begin(tx, &who, &place, &a, Self::DISK)
        })
    }

    fn grow(&self, u: &uploads::Upload, came: u64, all: u64) -> Result<u64, NoRoom> {
        let u = u.clone();
        self.db.write("grow", LONG, move |tx| {
            uploads::grow(tx, &u, came, all, Self::DISK)
        })
    }

    /// Bytes promised, and for how many more ms the last upload lives.
    fn held(&self) -> (u64, i64) {
        let r = self.db.read("held", |v| {
            v.one(
                "SELECT (SELECT coalesce(sum(bytes), 0) FROM holds), (SELECT max(until) FROM uploads)",
                [],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)?)),
            )
        });
        let (bytes, until) = r.unwrap().unwrap();
        (bytes, until - sc_host::clock::now_ms())
    }
}

#[test]
fn t336_announcing_without_sending_takes_little_room_and_not_for_long() {
    let cap = 1_000_000_000;
    let w = Shared::new(cap);
    // As much as there is: honest or not, that may be announced.
    w.announce(0, "main", cap).unwrap();
    let (held, life) = w.held();
    assert!(held <= cap / 16, "{held} for one that sent nothing");
    assert!((0..=600_000).contains(&life), "{life} ms");
    // Again and again, the same and others.
    for _ in 0..3 {
        w.announce(0, "main", cap).unwrap();
    }
    assert_eq!(w.held().0, held);
    let more = (0..99)
        .map(|i| w.announce(0, &format!("b{i}"), cap / 2))
        .take_while(|r| match r {
            Err(NoRoom::Many) => false,
            r => r.is_ok(),
        })
        .count();
    assert!(more >= 2 && w.held().0 <= cap / 4, "{:?}", w.held());
    // Whoever comes after that finds room for a large one and a small one.
    let u = w.announce(1, "main", cap / 2).unwrap();
    w.announce(1, "small", 5000).unwrap();
    assert_eq!(w.grow(&u, cap / 2, cap / 2).unwrap(), cap / 2);
}

#[test]
fn t336_one_person_has_only_so_many_uploads_under_way() {
    let w = Shared::new(1 << 40);
    let open = (0..99)
        .take_while(|i| w.announce(0, &format!("b{i}"), 5000).is_ok())
        .count();
    assert_eq!(open, 32);
    assert!(matches!(w.announce(0, "x", 5000), Err(NoRoom::Many)));
    w.announce(0, "b1", 5000).unwrap();
    w.announce(1, "x", 5000).unwrap();
    // Those that broke off half way do not keep their person out.
    w.db.write("hours later", LONG, |tx| {
        tx.run(
            "UPDATE uploads SET until = until + 36000000, bytes = 10",
            [],
        )
    })
    .unwrap();
    w.announce(0, "x", 5000).unwrap();
}

#[test]
fn t336_room_is_promised_before_it_is_taken_and_only_while_there_is_some() {
    let cap = 1_000_000_000;
    let w = Shared::new(cap);
    let all = 900_000_000;
    let u = w.announce(0, "main", all).unwrap();
    let v = w.announce(1, "main", 600_000_000).unwrap();
    // What arrived is promised, with some for what follows, and for a day.
    let to = w.grow(&u, 500_000_000, all).unwrap();
    assert!((500_000_001..=520_000_000).contains(&to));
    assert!(w.held().0 > 500_000_000 && w.held().1 > 86_000_000);
    assert!(matches!(
        w.grow(&v, 550_000_000, 600_000_000),
        Err(NoRoom::Repository { .. })
    ));
    assert!(matches!(
        w.announce(1, "other", 550_000_000),
        Err(NoRoom::Repository { .. })
    ));
    // Announced again by another connection: the first one is over.
    let again = w.announce(0, "main", all).unwrap();
    assert_eq!((again.id, again.came), (u.id, 500_000_000));
    assert!(matches!(w.grow(&u, 510_000_000, all), Err(NoRoom::Over)));
    w.grow(&again, 510_000_000, all).unwrap();
}

/// The machine's clock was a year ahead for a while, then was put right.
#[test]
fn t336_an_upload_from_a_wrong_clock_ends_like_any_other() {
    let w = Shared::new(1 << 30);
    let u = w.announce(0, "main", 1 << 30).unwrap();
    w.grow(&u, 1000, 1 << 30).unwrap();
    w.db.write("a year ahead", LONG, |tx| {
        for t in ["holds", "uploads"] {
            tx.run(&format!("UPDATE {t} SET until = until + 31536000000"), [])?;
        }
        uploads::sweep(tx, &jobs::Limits::default(), &[])
    })
    .unwrap();
    assert!(w.held().1 <= 86_400_000, "{:?}", w.held());
    // It keeps no room meanwhile, and its client can still go on with it.
    w.announce(1, "main", 1 << 30).unwrap();
    assert_eq!(w.held().0, 16 << 20);
    assert_eq!(w.announce(0, "main", 9000).unwrap().id, u.id);
}

/// The disk's free space shrinks as an upload arrives. That must not count
/// twice, or a push of more than half of it would stop half way.
#[test]
fn t336_what_has_arrived_does_not_count_twice_against_the_disk() {
    const ALL: u64 = 900_000_000;
    let w = Shared::new(1 << 40);
    let u = w.announce(0, "main", ALL).unwrap();
    let mut free = 1_000_000_000;
    let mut came = 0;
    while came < ALL {
        let (n, u) = ((ALL - came).min(10_000_000), u.clone());
        came += n;
        w.db.write("grow", LONG, move |tx| {
            uploads::grow(tx, &u, came, ALL, (free, 50_000_000))
        })
        .unwrap_or_else(|e| panic!("after {came}: {e}"));
        free -= n;
    }
}

#[test]
fn t336_a_large_push_fills_an_empty_repository_and_gets_its_room() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    let noise: Vec<u8> = (0..10_000_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    put(&a, "f", &noise);
    commit(&a, &by("bob"), "40 MB");
    w.h.db
        .write("max", LONG, |tx| {
            tx.run("UPDATE repositories SET max_bytes = 40050000", [])
        })
        .unwrap();
    w.remote(&bob, "game").push(&a, "main").unwrap();
    w.clean();
    let used = w.h.db.read("used", |v| {
        v.one(
            "SELECT used_bytes FROM repositories WHERE id = 1",
            [],
            |r| r.get::<_, u64>(0),
        )
    });
    assert!((40_000_000..40_050_000).contains(&used.unwrap().unwrap()));
    w.end();
}

/// Else each of a hundred connections could store all that one promise is for.
#[test]
fn t336_only_the_last_connection_of_an_upload_can_store_objects() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    let bytes = b"sc-blob\nhello";
    let part = |n: u8| {
        let mut all = bytes.to_vec();
        all.push(n);
        let mut p = Vec::new();
        Piece {
            id: *blake3::hash(&all).as_bytes(),
            total: all.len() as u64,
            from: 0,
            bytes: &all,
        }
        .put(&mut p);
        Frame::new(Kind::Part, 1, p).unwrap()
    };
    let ask = Ask::Push {
        repository: "game".into(),
        id: a.id().into(),
        branch: "main".into(),
        tip: a.head().unwrap().unwrap(),
        objects: 9,
        bytes: 9000,
        records: 0,
    };
    let ask = sc::sync::frame(Kind::Ask, 1, &ask).unwrap();
    w.rt.block_on(async {
        let mut old = raw_hello(&w, &bob).await;
        old.send(&ask).await.unwrap();
        old.recv().await.unwrap().unwrap();
        old.send(&part(1)).await.unwrap();
        // An offer is answered after the part before it was stored.
        old.send(&Frame::new(Kind::Offer, 1, vec![7; 32]).unwrap())
            .await
            .unwrap();
        assert_eq!(old.recv().await.unwrap().unwrap().kind, Kind::Want);
        let mut new = raw_hello(&w, &bob).await;
        new.send(&ask).await.unwrap();
        assert_eq!(new.recv().await.unwrap().unwrap().kind, Kind::Answer);
        old.send(&part(2)).await.unwrap();
        let f: Fault = sc::sync::read(&old.recv().await.unwrap().unwrap()).unwrap();
        assert!(f.message.contains("over"), "{}", f.message);
    });
    let stored = uploads::size_of(&data(&w.h.tmp).join("uploads/1/.sc/objects")).unwrap();
    assert_eq!(stored, 14 + uploads::EACH, "only what came before");
    w.end();
}

/// Passes bytes on to a host and breaks each connection after some of them.
fn breaks_after(port: u16, bytes: Arc<AtomicU64>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let (mut c, mut h) = (c.unwrap(), TcpStream::connect(("127.0.0.1", port)).unwrap());
            let (mut c2, mut h2) = (c.try_clone().unwrap(), h.try_clone().unwrap());
            let left = bytes.clone();
            std::thread::spawn(move || drop(std::io::copy(&mut h2, &mut c2)));
            std::thread::spawn(move || {
                let mut b = [0u8; 4096];
                while let Ok(n @ 1..) = c.read(&mut b) {
                    let had = left.load(SeqCst);
                    if had < n as u64 {
                        // The next connection gets further.
                        left.store(600_000, SeqCst);
                        break;
                    }
                    left.store(had - n as u64, SeqCst);
                    if h.write_all(&b[..n]).is_err() {
                        break;
                    }
                }
                let _ = c.shutdown(std::net::Shutdown::Both);
                let _ = h.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    at
}

#[test]
fn t349_a_push_goes_on_after_a_break_without_sending_twice() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    for i in 0..12u32 {
        let noise: Vec<u8> = (0..20_000u32)
            .flat_map(|n| (n * 31 + i).wrapping_mul(2_654_435_761).to_le_bytes())
            .collect();
        put(&a, &format!("f{i}"), noise);
    }
    commit(&a, &by("bob"), "a megabyte");
    // Each connection lives for 600 KB, and all of it is a megabyte.
    let port = breaks_after(w.h.at.port, Arc::new(AtomicU64::new(600_000)));
    let url = format!("sc://localhost:{port}/game");
    let shaky = Remote::new(&url, w.h.at.ca.clone(), &bob).unwrap();
    let r = shaky
        .with_pauses(vec![Duration::from_millis(20); 8])
        .push(&a, "main")
        .unwrap();
    assert!(matches!(r.outcome, "created" | "up-to-date"));
    assert!(w.hosted().fsck().unwrap().is_empty());
    w.clean();
    w.end();
}

/// Part of a push that broke off lands on another branch: the rest still fits
/// into what is announced then.
#[test]
fn t349_a_push_goes_on_when_part_of_it_landed_another_way() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    let noise = |i: u32| -> Vec<u8> {
        (0..100_000u32)
            .flat_map(|n| (n * 31 + i).wrapping_mul(2_654_435_761).to_le_bytes())
            .collect()
    };
    (0..2).for_each(|i| put(&a, &format!("f{i}"), noise(i)));
    let part = commit(&a, &by("bob"), "a fifth of it");
    a.create_branch("part", Some(&part), &by("bob")).unwrap();
    (2..10).for_each(|i| put(&a, &format!("f{i}"), noise(i)));
    commit(&a, &by("bob"), "the rest");
    let all = Arc::new(AtomicU64::new(2_800_000));
    let port = breaks_after(w.h.at.port, all);
    let url = format!("sc://localhost:{port}/game");
    let shaky = Remote::new(&url, w.h.at.ca.clone(), &bob).unwrap();
    shaky.with_pauses(vec![]).push(&a, "main").unwrap_err();
    let parcel = data(&w.h.tmp).join("uploads/1/.sc/objects");
    let until = Instant::now() + LONG;
    while !uploads::size_of(&parcel).is_ok_and(|n| n > 1_200_000) {
        assert!(Instant::now() < until, "too little came");
        std::thread::sleep(Duration::from_millis(10));
    }
    w.remote(&bob, "game").push(&a, "part").unwrap();
    let r = w.remote(&bob, "game").push(&a, "main").unwrap();
    assert_eq!(r.outcome, "created");
    assert!(w.hosted().fsck().unwrap().is_empty());
    w.clean();
    w.end();
}

#[test]
fn t349_the_same_push_again_after_a_lost_answer_is_done_once() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    let tip = a.head().unwrap().unwrap();
    let first =
        w.rt.block_on(raw_push(&w, &bob, &a, "main", &tip, |_| {}))
            .unwrap();
    assert_eq!(first.outcome, "created");
    // `raw_push` always gives the same attempt; the branch moved on since.
    put(&a, "later", "x");
    commit(&a, &by("bob"), "later");
    w.remote(&bob, "game").push(&a, "main").unwrap();
    let again =
        w.rt.block_on(raw_push(&w, &bob, &a, "main", &tip, |_| {}))
            .unwrap();
    assert_eq!(again, first, "the answer of then");
    let pushes = w
        .hosted()
        .journal_entries()
        .unwrap()
        .iter()
        .filter(|e| e.action == "push")
        .count();
    assert_eq!(pushes, 2);
    w.clean();
    // Somebody else's push under the same word is their own.
    let ada = w.h.token("ada").1;
    let other = w.rt.block_on(raw_push(&w, &ada, &a, "main", &tip, |_| {}));
    assert!(other.is_err(), "the branch is past that commit: {other:?}");
    w.end();
}

/// T349: whoever comes back while the first connection's push is taken in is
/// told that nothing is missing. What they did to its files got in its way, and
/// what they sent came too late: "this upload is over".
#[test]
fn t349_who_comes_back_while_a_push_lands_waits_for_it() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    let tip = a.head().unwrap().unwrap();
    let all = a.outgoing(std::slice::from_ref(&tip), &[]).unwrap().objects;
    let held = sc::lockfile::lock(&w.hosted().root().join(".sc/lock"), LONG);
    let held = held.unwrap().unwrap();
    let running = || {
        let sql = "SELECT count(*) FROM jobs WHERE kind = 'push' AND ended IS NULL";
        w.h.db
            .read("jobs", |v| v.one(sql, [], |r| r.get::<_, i64>(0)))
            .unwrap()
    };
    let ask = Ask::Push {
        repository: "game".into(),
        id: a.id().into(),
        branch: "main".into(),
        tip: tip.clone(),
        objects: 9,
        bytes: 9000,
        records: 9000,
    };
    w.rt.block_on(async {
        let first = raw_push(&w, &bob, &a, "main", &tip, |_| {});
        let back = async {
            while running() == Some(0) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let mut c = raw_hello(&w, &bob).await;
            let mut say = async |f: Frame| {
                c.send(&f).await.unwrap();
                c.recv().await.unwrap().unwrap()
            };
            let up = say(sc::sync::frame(Kind::Ask, 1, &ask).unwrap()).await;
            let up: Upload = sc::sync::read(&up).unwrap();
            let offer = packet::id_list(&all).unwrap();
            // No approval and no result, as the first one had.
            let none = blake3::hash(b"").to_hex().to_string();
            let told = packet::told_list(&[(tip.clone(), none)]).unwrap();
            for f in [(Kind::Offer, offer), (Kind::Told, told)] {
                let want = say(Frame::new(f.0, 1, f.1).unwrap()).await;
                assert_eq!((want.kind, want.payload.len()), (Kind::Want, 0));
            }
            // Under another word, as `sc push` once more gives.
            let finish = Ask::Finish {
                upload: up.upload,
                attempt: "b".repeat(32),
            };
            let finish = sc::sync::frame(Kind::Ask, 1, &finish).unwrap();
            c.send(&finish).await.unwrap();
            drop(held);
            c.recv().await.unwrap().unwrap()
        };
        let (first, back) = tokio::join!(first, back);
        assert_eq!(first.unwrap().tip, tip);
        // The answer of the first, or that has ended meanwhile: once more, then.
        match back.kind {
            Kind::Answer => assert_eq!(sc::sync::read::<Pushed>(&back).unwrap().tip, tip),
            _ => assert_eq!(
                sc::sync::read::<Fault>(&back).unwrap().kind,
                FaultKind::Busy
            ),
        }
    });
    assert_eq!(w.hosted().branches().unwrap()["main"], tip);
    w.clean();
    w.end();
}

/// T349: and who has an approval by now that the first connection did not
/// bring is not told that nothing is missing: it stayed behind until the next
/// push, and nobody said so. They wait, and it comes with that one command.
#[test]
fn t349_an_approval_given_while_a_push_lands_is_not_left_behind() {
    let w = World::new(|_| {});
    let ada = w.h.token("ada").1;
    let key = sc::crypto::Key::generate().unwrap();
    let public = sc::gov::public_key_hex(&key).unwrap();
    let a = fresh(&w.work.join("a"), "ada");
    let rules = format!("branch main\nprotect core/\napprover carol {public}\n");
    put(&a, ".sc-governance", &rules);
    commit(&a, &by("ada"), "rules");
    w.remote(&ada, "game").push(&a, "main").unwrap();
    a.switch("core", None, true, &by("ada")).unwrap();
    put(&a, "core/a.txt", "x");
    let tip = commit(&a, &by("ada"), "the core");
    let root = a.root().to_path_buf();
    let push = || {
        let (far, root) = (w.remote(&ada, "game"), root.clone());
        move || far.push(&Repo::open(&root).unwrap(), "core").unwrap()
    };
    let (first, second) = (push(), push());
    let held = sc::lockfile::lock(&w.hosted().root().join(".sc/lock"), LONG);
    let held = held.unwrap().unwrap();
    std::thread::scope(|s| {
        // Let go when this ends, however it does.
        let held = held;
        let first = s.spawn(first);
        let sql = "SELECT count(*) FROM jobs WHERE kind = 'push' AND ended IS NULL";
        let count = |v: &sc_host::db::View<'_>| v.one(sql, [], |r| r.get::<_, i64>(0));
        while w.h.db.read("jobs", count).unwrap() == Some(0) {
            std::thread::sleep(Duration::from_millis(5));
        }
        a.approve(&tip, "main", &key, "carol", false, "read it", &by("carol"))
            .unwrap();
        let names = a.record_names(std::slice::from_ref(&tip), true).unwrap();
        let names: Vec<_> = names.into_iter().map(|n| (n.commit, n.name)).collect();
        assert_eq!(names.len(), 1);
        let answer = w.rt.block_on(async {
            let mut c = raw_hello(&w, &ada).await;
            let mut say = async |f: Frame| {
                c.send(&f).await.unwrap();
                c.recv().await.unwrap().unwrap()
            };
            let ask = Ask::Push {
                repository: "game".into(),
                id: a.id().into(),
                branch: "core".into(),
                tip: tip.clone(),
                objects: 9,
                bytes: 9000,
                records: 9000,
            };
            let up = say(sc::sync::frame(Kind::Ask, 1, &ask).unwrap()).await;
            assert_eq!(up.kind, Kind::Answer);
            let told = packet::told_list(&names).unwrap();
            say(Frame::new(Kind::Told, 1, told).unwrap()).await
        });
        assert_eq!(answer.kind, Kind::Error, "told that nothing is missing");
        let f: Fault = sc::sync::read(&answer).unwrap();
        assert!(f.kind == FaultKind::Busy && f.retry_ms.is_some(), "{f:?}");
        let second = s.spawn(second);
        drop(held);
        assert_eq!(first.join().unwrap().tip.as_ref(), Some(&tip));
        assert_eq!(second.join().unwrap().tip.as_ref(), Some(&tip));
        // A parcel that is gone has nothing: what counts is what landed.
        let gone = w.work.join("gone");
        assert!(w.hosted().has_records(&gone, &names) && !gone.exists());
        let other = [(tip.clone(), "0".repeat(64))];
        assert!(!w.hosted().has_records(&gone, &other));
    });
    assert_eq!(w.hosted().approvals(&tip).unwrap().len(), 1);
    w.clean();
    w.end();
}

/// A person approves what was pushed before: the branch stays where it is, and
/// the approval has to get there all the same.
#[test]
fn an_approval_given_after_the_push_comes_with_the_next_one() {
    let w = World::new(|_| {});
    let ada = w.h.token("ada").1;
    let key = sc::crypto::Key::generate().unwrap();
    let public = sc::gov::public_key_hex(&key).unwrap();
    let a = fresh(&w.work.join("a"), "ada");
    let rules = format!("branch main\nprotect core/\napprover carol {public}\n");
    put(&a, ".sc-governance", &rules);
    commit(&a, &by("ada"), "rules");
    let far = w.remote(&ada, "game");
    far.push(&a, "main").unwrap();
    a.switch("core", None, true, &by("ada")).unwrap();
    put(&a, "core/a.txt", "x");
    let tip = commit(&a, &by("ada"), "the core");
    far.push(&a, "core").unwrap();
    a.approve(&tip, "main", &key, "carol", false, "read it", &by("carol"))
        .unwrap();
    assert!(w.hosted().approvals(&tip).unwrap().is_empty());
    assert_eq!(far.push(&a, "core").unwrap().outcome, "up-to-date");
    assert_eq!(w.hosted().approvals(&tip).unwrap().len(), 1);
    w.clean();
    w.end();
}

#[test]
fn t344_a_token_revoked_during_a_push_ends_it() {
    let w = World::new(|_| {});
    let (id, bob) = w.h.token("bob");
    let a = fresh(&w.work.join("a"), "bob");
    let tip = a.head().unwrap().unwrap();
    let db = w.h.db.clone();
    let f =
        w.rt.block_on(raw_push(&w, &bob, &a, "main", &tip, move |_| {
            // Everything is announced and allowed; now, before it is sent.
            db.write("revoke", LONG, move |tx| accounts::revoke(tx, id))
                .unwrap();
        }))
        .unwrap_err();
    assert_eq!(f.kind, FaultKind::SignIn);
    assert!(w.hosted().branches().unwrap().is_empty());
    w.end();
}

/// Not only at the end: a long transfer must not outlive its token.
#[test]
fn t344_a_token_revoked_during_a_transfer_ends_it_there() {
    let w = World::new(|s| {
        s.rates.bytes = [Rate {
            burst: 300_000.0,
            each_second: 500_000.0,
        }; 4]
    });
    let (id, bob) = w.h.token("bob");
    let a = fresh(&w.work.join("a"), "ada");
    let noise: Vec<u8> = (0..350_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    put(&a, "f", &noise);
    commit(&a, &by("ada"), "1.4 MB");
    // Straight into it, so that this does not wait for the rate.
    a.push(w.hosted().root(), "main", &by("ada"), None, None)
        .unwrap();
    let revoke = |id: i64| {
        w.h.db
            .write("revoke", LONG, move |tx| accounts::revoke(tx, id))
            .unwrap()
    };
    let name = || "game".to_string();
    w.rt.block_on(async {
        // A pull: the first part comes, the next ones take seconds.
        let mut c = raw_hello(&w, &bob).await;
        let ask = Ask::Fetch {
            also: vec![],
            branches: Vec::new(),
            sealed: false,
            repository: name(),
            have: vec![],
        };
        c.send(&sc::sync::frame(Kind::Ask, 1, &ask).unwrap())
            .await
            .unwrap();
        let mut parts = 0;
        let end = loop {
            let f = c.recv().await.unwrap().unwrap();
            match f.kind {
                Kind::Offer => c.send(&want_all(&f, 0)).await.unwrap(),
                Kind::Part => {
                    parts += 1;
                    if parts == 1 {
                        revoke(id);
                    }
                }
                Kind::Error => break sc::sync::read::<Fault>(&f).unwrap(),
                Kind::Answer if parts > 0 => panic!("all of it came"),
                _ => {}
            }
        };
        assert_eq!(end.kind, FaultKind::SignIn);
        // A push: the part itself is answered with the fault, with no
        // request to finish.
        let (id, bob) = w.h.token("bob");
        let mut c = raw_hello(&w, &bob).await;
        let ask = Ask::Push {
            repository: name(),
            id: a.id().into(),
            branch: "more".into(),
            tip: "a".repeat(64),
            objects: 1,
            bytes: 100,
            records: 0,
        };
        c.send(&sc::sync::frame(Kind::Ask, 1, &ask).unwrap())
            .await
            .unwrap();
        assert_eq!(c.recv().await.unwrap().unwrap().kind, Kind::Answer);
        revoke(id);
        let bytes = b"sc-blob\nhello";
        let mut p = Vec::new();
        Piece {
            id: *blake3::hash(bytes).as_bytes(),
            total: bytes.len() as u64,
            from: 0,
            bytes,
        }
        .put(&mut p);
        c.send(&Frame::new(Kind::Part, 1, p).unwrap())
            .await
            .unwrap();
        let f = c.recv().await.unwrap().unwrap();
        assert_eq!(sc::sync::read::<Fault>(&f).unwrap().kind, FaultKind::SignIn);
    });
    w.end();
}

/// A list of objects makes the host look for each on its disk.
#[test]
fn t369_offers_without_end_are_slowed_and_end_with_the_token() {
    let w = World::new(|s| {
        s.rates.heavy = [Rate {
            burst: 3.0,
            each_second: 1.0,
        }; 4]
    });
    let (id, bob) = w.h.token("bob");
    let a = fresh(&w.work.join("a"), "bob");
    w.remote(&bob, "game").push(&a, "main").unwrap();
    w.rt.block_on(async {
        let mut c = raw_hello(&w, &bob).await;
        let ask = Ask::Push {
            repository: "game".into(),
            id: a.id().into(),
            branch: "more".into(),
            tip: "a".repeat(64),
            objects: 1,
            bytes: 100,
            records: 0,
        };
        c.send(&sc::sync::frame(Kind::Ask, 1, &ask).unwrap())
            .await
            .unwrap();
        assert_eq!(c.recv().await.unwrap().unwrap().kind, Kind::Answer);
        let mut offer = async |objects: usize| {
            let ids: Vec<u8> = (0..objects as u32)
                .flat_map(|n| *blake3::hash(&n.to_le_bytes()).as_bytes())
                .collect();
            c.send(&Frame::new(Kind::Offer, 1, ids).unwrap())
                .await
                .unwrap();
            c.recv().await.unwrap().unwrap()
        };
        // Small ones are next to nothing.
        let t = Instant::now();
        for _ in 0..20 {
            assert_eq!(offer(3).await.kind, Kind::Want);
        }
        let small = t.elapsed();
        let t = Instant::now();
        for _ in 0..6 {
            assert_eq!(offer(sc::sync::OFFER).await.kind, Kind::Want);
        }
        let large = t.elapsed();
        assert!(large >= Duration::from_millis(2500), "{large:?}");
        assert!(small < large, "{small:?}, {large:?}");
        w.h.db
            .write("revoke", LONG, move |tx| accounts::revoke(tx, id))
            .unwrap();
        let f = offer(3).await;
        assert_eq!(f.kind, Kind::Error);
        assert_eq!(sc::sync::read::<Fault>(&f).unwrap().kind, FaultKind::SignIn);
    });
    w.end();
}

/// Nor does a pull go on: not even with what else there is to have.
#[test]
fn t369_a_pull_ends_with_its_token_while_it_is_asked_what_it_wants() {
    let w = World::new(|_| {});
    let (id, bob) = w.h.token("bob");
    let a = fresh(&w.work.join("a"), "bob");
    w.remote(&bob, "game").push(&a, "main").unwrap();
    w.rt.block_on(async {
        let mut c = raw_hello(&w, &bob).await;
        let ask = Ask::Fetch {
            branches: Vec::new(),
            sealed: false,
            repository: "game".into(),
            have: Vec::new(),
            also: Vec::new(),
        };
        c.send(&sc::sync::frame(Kind::Ask, 1, &ask).unwrap())
            .await
            .unwrap();
        assert_eq!(c.recv().await.unwrap().unwrap().kind, Kind::Answer);
        assert_eq!(c.recv().await.unwrap().unwrap().kind, Kind::Offer);
        w.h.db
            .write("revoke", LONG, move |tx| accounts::revoke(tx, id))
            .unwrap();
        c.send(&Frame::new(Kind::Want, 1, Vec::new()).unwrap())
            .await
            .unwrap();
        let f = c.recv().await.unwrap().unwrap();
        assert_eq!(f.kind, Kind::Error);
        assert_eq!(sc::sync::read::<Fault>(&f).unwrap().kind, FaultKind::SignIn);
    });
    w.end();
}

#[test]
fn t335_transfers_are_slowed_to_their_rate_and_not_refused() {
    let w = World::new(|s| {
        s.rates.bytes = [Rate {
            burst: 100_000.0,
            each_second: 1_000_000.0,
        }; 4]
    });
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    let noise: Vec<u8> = (0..100_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    put(&a, "f", &noise);
    commit(&a, &by("bob"), "400 KB");
    w.remote(&bob, "game").push(&a, "main").unwrap();
    let t = Instant::now();
    let b = w.clone(&bob, "b", "bob");
    assert!(
        t.elapsed() >= Duration::from_millis(250),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(std::fs::read(b.root().join("f")).unwrap(), noise);
    w.end();
}

#[test]
fn t349_many_people_push_at_once_and_nothing_is_lost() {
    let w = World::new(|s| s.places.each_known = 200);
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    w.remote(&bob, "game").push(&a, "main").unwrap();
    let n = 12;
    let clones: Vec<Repo> = (0..n)
        .map(|i| w.clone(&bob, &format!("c{i}"), "bob"))
        .collect();
    let gate = std::sync::Barrier::new(n);
    let tips: Vec<(String, String)> = std::thread::scope(|s| {
        let ts: Vec<_> = clones
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let (w, gate, bob) = (&w, &gate, &bob);
                s.spawn(move || {
                    let branch = format!("b{i}");
                    c.switch(&branch, None, true, &by("bob")).unwrap();
                    put(c, "same.txt", "the same object from everyone");
                    put(c, &format!("own{i}.txt"), format!("{i}"));
                    let tip = commit(c, &by("bob"), "mine");
                    gate.wait();
                    w.remote(bob, "game").push(c, &branch).unwrap();
                    (branch, tip)
                })
            })
            .collect();
        ts.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let have = w.hosted().branches().unwrap();
    for (b, tip) in &tips {
        assert_eq!(have.get(b), Some(tip));
    }
    assert!(w.hosted().fsck().unwrap().is_empty());
    let dead =
        w.h.db
            .read("dead", |v| jobs::list(v, Some(State::Dead), 10))
            .unwrap();
    assert!(dead.is_empty(), "{dead:?}");
    w.clean();
    w.end();
}

#[test]
fn t347_an_upload_nobody_ends_is_cleaned_up() {
    let w = World::new(|s| s.reload = Duration::from_millis(50));
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    w.rt.block_on(async {
        let mut c = Client::connect(&w.h.at, Some(bob.clone())).await.unwrap();
        let ask = Ask::Push {
            repository: "game".into(),
            id: a.id().into(),
            branch: "main".into(),
            tip: a.head().unwrap().unwrap(),
            objects: 9,
            bytes: 9000,
            records: 0,
        };
        let u: Upload = c.ask(&ask).await.unwrap();
        // The same again goes on with the same one.
        let mut c = Client::connect(&w.h.at, Some(bob.clone())).await.unwrap();
        let v: Upload = c.ask(&ask).await.unwrap();
        assert_eq!(u, v);
    });
    let held = || {
        w.h.db
            .read("held", |v| {
                v.one("SELECT sum(bytes) FROM holds", [], |r| {
                    r.get::<_, Option<i64>>(0)
                })
            })
            .unwrap()
    };
    assert_eq!(
        held(),
        Some(Some(9000 + 9 * uploads::EACH as i64)),
        "one promise, not two"
    );
    w.h.db
        .write("a day later", LONG, |tx| {
            tx.run("UPDATE uploads SET until = 1", [])
        })
        .unwrap();
    // A directory without an upload, as a crash can leave one.
    std::fs::create_dir_all(data(&w.h.tmp).join("uploads").join("777")).unwrap();
    w.clean();
    w.end();
}

/// A client that lost its connection asks again while the job of its first
/// try still runs: that one is its push, and ends the promise.
#[test]
fn t349_a_push_asked_for_again_while_it_runs_leaves_no_promise() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let d = DataDir::open(&root.join("data"), Use::Host).unwrap();
    let db = Arc::new(Db::open(&d, db::Settings::default()).unwrap());
    let a = fresh(&root.join("a"), "bob");
    let tip = a.head().unwrap().unwrap();
    let what = Announced {
        of: a.id().into(),
        branch: "main".into(),
        tip: tip.clone(),
        objects: 9,
        bytes: 9000,
        records: 0,
    };
    let limits = jobs::Limits::default();
    let (l, ask) = (limits.clone(), what.clone());
    let (up, job) = db
        .write("first try", LONG, move |tx| {
            accounts::add_account(tx, "bob", None, false, 1 << 30)?;
            let id = accounts::add_repository(tx, "game", 1 << 30)?;
            accounts::set_grant(tx, "bob", "game", Some(Push))?;
            let t = accounts::Token::random()?;
            accounts::make_token(tx, &t, "bob", "", None, &[])?;
            let who = accounts::sign_in(tx, &t)?.unwrap();
            let place = accounts::Place {
                id,
                name: "game".into(),
            };
            let up = uploads::begin(tx, &who, &place, &ask, (1 << 40, 0)).unwrap();
            uploads::hand_over(tx, &l, &who, &place, false, "::1".into(), up.id, "x").unwrap();
            let job = jobs::claim(tx, &l, b"me")?.unwrap();
            let again = uploads::begin(tx, &who, &place, &ask, (1 << 40, 0)).unwrap();
            assert_eq!(again.id, up.id);
            assert!(again.landing && again.hold == up.hold);
            let twice =
                uploads::hand_over(tx, &l, &who, &place, false, "::1".into(), up.id, "y").unwrap();
            assert_eq!(twice, job.id, "one is enough");
            Ok::<_, accounts::AccountError>((up, job))
        })
        .unwrap();
    // Its objects, put there by hand.
    let into = places::open(&d, up.repository).unwrap();
    let p = uploads::parcel(&d, &up).unwrap();
    let out = a.outgoing(&[tip], &[]).unwrap();
    for id in &out.objects {
        let (total, bytes) = a.object_piece(id, 0, MAX_PAYLOAD).unwrap();
        let mut o = p.incoming(id, total).unwrap();
        o.add(&bytes).unwrap();
        o.finish().unwrap();
    }
    uploads::seal(&d, &up).unwrap();
    let did = uploads::push(&d, &db, &limits, &job, &Handle::new(false));
    assert!(matches!(did.end, jobs::End::Done(_)), "{:?}", did.end);
    let l = limits.clone();
    let left = db
        .write("end", LONG, move |tx| {
            assert!(jobs::end(tx, &l, job.id, b"me", did.end)?);
            did.also.unwrap()(tx)?;
            tx.one("SELECT count(*) FROM holds", [], |r| r.get::<_, i64>(0))
        })
        .unwrap();
    assert_eq!(left, Some(0));
    assert_eq!(into.branches().unwrap().len(), 1);
}

/// A push that was handed over and waits in the queue: its job.
struct Queued {
    _tmp: tempfile::TempDir,
    d: DataDir,
    db: Arc<Db>,
    job: i64,
}

impl Queued {
    fn new() -> Queued {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let d = DataDir::open(&root.join("data"), Use::Host).unwrap();
        let db = Arc::new(Db::open(&d, db::Settings::default()).unwrap());
        let a = fresh(&root.join("a"), "bob");
        let tip = a.head().unwrap().unwrap();
        let what = Announced {
            of: a.id().into(),
            branch: "main".into(),
            tip: tip.clone(),
            objects: 9,
            bytes: 9000,
            records: 0,
        };
        let l = jobs::Limits::default();
        let (up, job) = db
            .write("hand over", LONG, move |tx| {
                accounts::add_account(tx, "bob", None, false, 1 << 30)?;
                let id = accounts::add_repository(tx, "game", 1 << 30)?;
                accounts::set_grant(tx, "bob", "game", Some(Push))?;
                let t = accounts::Token::random()?;
                accounts::make_token(tx, &t, "bob", "", None, &[])?;
                let who = accounts::sign_in(tx, &t)?.unwrap();
                let place = accounts::Place {
                    id,
                    name: "game".into(),
                };
                let up = uploads::begin(tx, &who, &place, &what, (1 << 40, 0)).unwrap();
                let job = uploads::hand_over(tx, &l, &who, &place, false, "::1".into(), up.id, "x")
                    .unwrap();
                Ok::<_, accounts::AccountError>((up, job))
            })
            .unwrap();
        places::open(&d, up.repository).unwrap();
        let p = uploads::parcel(&d, &up).unwrap();
        for id in &a.outgoing(&[tip], &[]).unwrap().objects {
            let (total, bytes) = a.object_piece(id, 0, MAX_PAYLOAD).unwrap();
            let mut o = p.incoming(id, total).unwrap();
            o.add(&bytes).unwrap();
            o.finish().unwrap();
        }
        uploads::seal(&d, &up).unwrap();
        Queued {
            _tmp: tmp,
            d,
            db,
            job,
        }
    }

    /// Promises, uploads and acts in the record that are still open, and how
    /// the push ended there.
    fn left(&self) -> (i64, Option<(Outcome, Option<String>)>) {
        let open = self.db.read("left", |v| {
            v.one(
                "SELECT (SELECT count(*) FROM holds) + (SELECT count(*) FROM uploads)
                     + (SELECT count(*) FROM record AS s WHERE result = 'started'
                        AND NOT EXISTS (SELECT 1 FROM record WHERE ends = s.seq))",
                [],
                |r| r.get(0),
            )
        });
        let l = self.db.read("record", |v| record::latest(v, 9)).unwrap();
        let end = l.into_iter().find(|l| l.ends.is_some());
        (open.unwrap().unwrap(), end.map(|l| (l.result, l.note)))
    }
}

#[test]
fn t336_a_push_that_is_cancelled_or_given_up_leaves_nothing_open() {
    let failed = |why: &str| (0, Some((Outcome::Failed, Some(why.to_string()))));
    // Cancelled while it waits.
    let q = Queued::new();
    assert_eq!(q.left(), (3, None));
    let id = q.job;
    q.db.write("cancel", LONG, move |tx| jobs::cancel(tx, id))
        .unwrap();
    assert_eq!(q.left(), failed("cancelled"));

    // Given up because the host died in every try.
    let q = Queued::new();
    let l = jobs::Limits {
        longest: Duration::ZERO,
        ..jobs::Limits::default()
    };
    for left in (0..5).rev() {
        let l = l.clone();
        let taken = q.db.write("die", LONG, move |tx| {
            let taken = jobs::claim(tx, &l, b"me")?.is_some();
            jobs::recover(tx, &l)?;
            Ok::<_, sc_host::DbError>(taken)
        });
        assert!(taken.unwrap());
        std::thread::sleep(Duration::from_millis(5));
        if left > 0 {
            assert_eq!(q.left(), (3, None), "it can still be done");
        }
    }
    assert_eq!(q.left(), failed("given up"));

    // Cancelled while it runs: its code hears of it before it lands.
    let q = Queued::new();
    let l = jobs::Limits::default();
    let id = q.job;
    let job =
        q.db.write("take", LONG, move |tx| {
            let j = jobs::claim(tx, &l, b"me")?.unwrap();
            jobs::cancel(tx, id)?;
            Ok::<_, sc_host::DbError>(j)
        })
        .unwrap();
    let did = uploads::push(
        &q.d,
        &q.db,
        &jobs::Limits::default(),
        &job,
        &Handle::new(true),
    );
    assert!(matches!(did.end, jobs::End::NotNow(..)), "{:?}", did.end);
    let into = places::open(&q.d, 1).unwrap();
    assert!(
        into.branches().unwrap().is_empty(),
        "it landed all the same"
    );
}

/// The host stopped after the branch moved and before it noted that. Its
/// client asks again meanwhile, finds nothing to send, and so its upload may
/// begin anew before the push is looked at a second time.
#[test]
fn t349_a_push_that_got_there_before_the_host_stopped_is_done() {
    let l = jobs::Limits::default;
    for state in ["whole", "begun anew", "half gone", "gone"] {
        let q = Queued::new();
        let job =
            q.db.write("take", LONG, move |tx| jobs::claim(tx, &l(), b"me"))
                .unwrap()
                .unwrap();
        let again = || match uploads::push(&q.d, &q.db, &l(), &job, &Handle::new(false)).end {
            jobs::End::Done(said) => serde_json::from_str::<Pushed>(&said).unwrap().outcome,
            other => panic!("{state}: {other:?}"),
        };
        assert_eq!(again(), "created");
        let into = places::open(&q.d, 1).unwrap();
        let at = uploads::dir(&q.d, 1).unwrap();
        match state {
            "whole" => {}
            "half gone" => std::fs::remove_dir_all(at.join(".sc/objects")).unwrap(),
            _ => std::fs::remove_dir_all(&at).unwrap(),
        }
        if state == "begun anew" {
            Repo::parcel(&at, into.id(), &into).unwrap();
        }
        assert_eq!(again(), "up-to-date", "{state}");
    }
}

/// The same contents from two people are there once, and paid for once: by
/// whoever's push landed first. Both had to send them, since neither had
/// landed when the other began.
#[test]
fn what_two_people_send_at_once_is_paid_for_once() {
    let q = Queued::new();
    let root = q._tmp.path().join("cy");
    let from = Repo::open(&q._tmp.path().join("a")).unwrap();
    let (cy, _) = Repo::clone_from(from.root(), &root, &by("cy"), None, None).unwrap();
    // One more file than bob's; all the others are the same.
    put(&cy, "own.txt", "cy's");
    let tip = commit(&cy, &by("cy"), "cy's");
    let out = cy.outgoing(std::slice::from_ref(&tip), &[]).unwrap();
    let what = Announced {
        of: cy.id().into(),
        branch: "cy".into(),
        tip,
        objects: out.objects.len() as u64,
        bytes: out.bytes,
        records: 0,
    };
    let l = jobs::Limits::default();
    let up = (q.db)
        .write("cy too", LONG, move |tx| {
            accounts::add_account(tx, "cy", None, false, 1 << 30)?;
            accounts::set_grant(tx, "cy", "game", Some(Admin))?;
            let t = accounts::Token::random()?;
            accounts::make_token(tx, &t, "cy", "", None, &[])?;
            let who = accounts::sign_in(tx, &t)?.unwrap();
            let place = accounts::Place {
                id: 1,
                name: "game".into(),
            };
            let up = uploads::begin(tx, &who, &place, &what, (1 << 40, 0)).unwrap();
            uploads::hand_over(tx, &l, &who, &place, true, "::1".into(), up.id, "y").unwrap();
            Ok::<_, accounts::AccountError>(up)
        })
        .unwrap();
    let p = uploads::parcel(&q.d, &up).unwrap();
    for id in &out.objects {
        let (total, bytes) = cy.object_piece(id, 0, MAX_PAYLOAD).unwrap();
        let mut o = p.incoming(id, total).unwrap();
        o.add(&bytes).unwrap();
        o.finish().unwrap();
    }
    uploads::seal(&q.d, &up).unwrap();
    while work_once(&q).is_some() {}
    assert_eq!(places::open(&q.d, 1).unwrap().branches().unwrap().len(), 2);
    let of = |who: &'static str| -> u64 {
        let sql = "SELECT used_bytes FROM accounts WHERE name = ?1";
        let n = q.db.read("used", |v| v.one(sql, [who], |r| r.get(0)));
        n.unwrap().unwrap()
    };
    let (bob, cy) = (of("bob"), of("cy"));
    assert_eq!(bob + cy, there(&q));
    // Her commit, its list of files and the file.
    assert!(cy < 4 * (uploads::EACH + 1000) && bob > cy, "{bob} {cy}");
}

const LATER: i64 = 1 << 60;

/// The files of a push that is over are counted to nobody any more, so they go
/// with it: the job that cleans up has its turn when all else is done, and
/// whoever sends rubbish on purpose could send more before.
#[test]
fn t421_the_files_of_a_refused_push_go_with_it() {
    for ends in ["refused", "lands"] {
        let q = Queued::new();
        let at = uploads::dir(&q.d, 1).unwrap();
        if ends == "refused" {
            // Every file in it another one than its name says.
            for (p, was) in files(&at.join(".sc/objects")) {
                if was.starts_with(b"sc-blob") {
                    std::fs::write(p, [&*was, b"more"].concat()).unwrap();
                }
            }
        }
        let held = "SELECT sum(bytes) FROM holds";
        let held = |db: &Db| db.read("held", |v| v.one(held, [], |r| r.get::<_, Option<i64>>(0)));
        assert!(
            held(&q.db).unwrap().flatten() > Some(0),
            "counted until then"
        );
        let sql = format!(
            "CREATE TRIGGER no_turn AFTER INSERT ON jobs WHEN new.kind = 'clean'
             BEGIN UPDATE jobs SET not_before = {LATER} WHERE id = new.id; END"
        );
        q.db.write("no turn", LONG, move |tx| tx.run(&sql, []))
            .unwrap();
        let Queued { _tmp, d, db, job } = q;
        let (d, db) = (Arc::new(d), db);
        let ws = uploads::workers(d, db.clone(), jobs::Limits::default(), 1).unwrap();
        let until = Instant::now() + LONG;
        loop {
            let j = db.read("job", |v| jobs::get(v, job)).unwrap().unwrap();
            let want = match ends {
                "refused" => State::Dead,
                _ => State::Done,
            };
            if j.state == want && !at.exists() {
                break;
            }
            assert!(Instant::now() < until, "{ends}: {:?}, files stay", j.state);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(held(&db).unwrap().flatten(), None);
        assert_eq!(used(&db).0 > 0, ends == "lands");
        drop(ws);
    }
}

/// Does the job in the queue whose turn it is, as a worker does.
fn work_once(q: &Queued) -> Option<jobs::End> {
    let l = jobs::Limits::default();
    let (l2, l3) = (l.clone(), l.clone());
    let job =
        q.db.write("take", LONG, move |tx| {
            tx.run(
                "UPDATE jobs SET not_before = 0 WHERE not_before < ?1",
                [LATER],
            )?;
            jobs::claim(tx, &l2, b"me")
        })
        .unwrap()?;
    let did = match job.kind.as_str() {
        uploads::PUSH => uploads::push(&q.d, &q.db, &l, &job, &Handle::new(false)),
        _ => uploads::clean(&q.d, &l, &job),
    };
    let end = did.end.clone();
    q.db.write("end", LONG, move |tx| {
        assert!(jobs::end(tx, &l3, job.id, b"me", did.end)?);
        did.also.map_or(Ok(()), |also| also(tx))
    })
    .unwrap();
    Some(end)
}

/// Room of what is in the repository on the host.
fn there(q: &Queued) -> u64 {
    uploads::size_of(&q.d.root().join("repositories/1/.sc/objects")).unwrap()
}

/// A push needs its room once: what arrived gets a second name, or moves.
#[test]
fn t375_a_push_that_lands_takes_its_room_once() {
    let q = Queued::new();
    let l = jobs::Limits::default();
    let job =
        q.db.write("take", LONG, move |tx| jobs::claim(tx, &l, b"me"))
            .unwrap()
            .unwrap();
    uploads::push(
        &q.d,
        &q.db,
        &jobs::Limits::default(),
        &job,
        &Handle::new(false),
    );
    let into = places::open(&q.d, 1).unwrap();
    let parcel = uploads::dir(&q.d, 1).unwrap().join(".sc/objects");
    let ids = into.object_ids().unwrap();
    assert!(ids.len() >= 4);
    for id in ids {
        let here = parcel.join(&id[..2]).join(&id[2..]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let ino = |p: &Path| std::fs::metadata(p).unwrap().ino();
            let there = into.object_file(&id).unwrap();
            assert!(
                !here.exists() || ino(&here) == ino(&there),
                "{id} is there twice"
            );
        }
        #[cfg(not(unix))]
        let _ = here;
    }
    assert!(into.fsck().unwrap().is_empty());
}

/// A landing that stops halfway, here at its commit: what is there by then is
/// paid for once, however the push ends, and the next one goes on with it.
#[test]
fn t375_what_a_landing_that_stopped_put_there_is_counted_once() {
    for how in [
        "goes on",
        "is given up",
        "is cancelled",
        "killed before the database knew",
        "asked for under two names",
    ] {
        let q = Queued::new();
        let blocked = !matches!(
            how,
            "killed before the database knew" | "asked for under two names"
        );
        let into = places::open(&q.d, 1).unwrap();
        let tip = q._tmp.path().join("a");
        let tip = Repo::open(&tip).unwrap().head().unwrap().unwrap();
        // Something in the way of the commit, so that it cannot be stored.
        let shard = into.root().join(".sc/objects").join(&tip[..2]);
        let way = shard.join(&tip[2..]);
        let block = || std::fs::create_dir_all(way.join("x")).unwrap();
        let id = q.job;
        if blocked {
            block();
            assert!(matches!(work_once(&q), Some(jobs::End::Again(_))), "{how}");
            assert!(into.branches().unwrap().is_empty());
            assert!(there(&q) > 0, "its files are there");
            assert_eq!(used(&q.db), (0, 0));
        }
        match how {
            "goes on" => {
                std::fs::remove_dir_all(&way).unwrap();
                assert!(matches!(work_once(&q), Some(jobs::End::Done(_))));
            }
            "is given up" => while matches!(work_once(&q), Some(jobs::End::Again(_))) {},
            "is cancelled" => {
                q.db.write("cancel", LONG, move |tx| jobs::cancel(tx, id))
                    .unwrap();
            }
            "asked for under two names" => {
                q.db.write("again", LONG, move |tx| {
                    let t = accounts::Token::random()?;
                    accounts::make_token(tx, &t, "bob", "", None, &[])?;
                    let who = accounts::sign_in(tx, &t)?.unwrap();
                    let place = accounts::Place {
                        id: 1,
                        name: "game".into(),
                    };
                    let l = jobs::Limits::default();
                    let same =
                        uploads::hand_over(tx, &l, &who, &place, false, "::1".into(), 1, "y");
                    assert_eq!(same.unwrap(), id);
                    // A host of before made a second job of it.
                    let sql = "SELECT payload FROM jobs WHERE id = ?1";
                    let new = jobs::NewJob {
                        writes: true,
                        urgency: jobs::Urgency::Now,
                        payload: tx.one(sql, [id], |r| r.get(0))?.unwrap(),
                        ..jobs::NewJob::new("push:1:y", uploads::PUSH, 1)
                    };
                    jobs::submit(tx, &l, &new).unwrap();
                    Ok::<_, accounts::AccountError>(())
                })
                .unwrap();
                assert!(matches!(work_once(&q), Some(jobs::End::Done(_))));
                // The second comes before the first one's files are gone.
                let later = |at: i64| {
                    let sql = "UPDATE jobs SET not_before = ?1 WHERE kind = 'clean'";
                    let n = q.db.write("later", LONG, move |tx| tx.run(sql, [at]));
                    assert_eq!(n.unwrap(), 1);
                };
                later(LATER);
                assert!(matches!(work_once(&q), Some(jobs::End::Done(_))));
                later(0);
            }
            _ => {
                let l = jobs::Limits::default();
                let first =
                    q.db.write("take", LONG, move |tx| jobs::claim(tx, &l, b"me"));
                let job = first.unwrap().unwrap();
                uploads::push(
                    &q.d,
                    &q.db,
                    &jobs::Limits::default(),
                    &job,
                    &Handle::new(false),
                );
                let l = jobs::Limits::default();
                q.db.write("start again", LONG, move |tx| jobs::recover(tx, &l))
                    .unwrap();
                assert_eq!(used(&q.db), (0, 0));
                assert!(matches!(work_once(&q), Some(jobs::End::Done(_))));
            }
        }
        while work_once(&q).is_some() {}
        assert_eq!(q.left().0, 0, "{how}");
        assert!(!uploads::dir(&q.d, 1).unwrap().exists(), "{how}");
        let _ = std::fs::remove_dir_all(&way);
        assert!(there(&q) > 0);
        assert_eq!(used(&q.db), (there(&q), there(&q)), "{how}");
        // Whatever is there is whole.
        let bad = into.fsck().unwrap();
        assert!(bad.is_empty(), "{how}: {bad:?}");
    }
}

#[test]
fn t349_a_parcel_cut_off_while_it_was_made_is_made_again() {
    let tmp = tempfile::tempdir().unwrap();
    let into = fresh(&tmp.path().join("into"), "ada");
    let at = tmp.path().join("parcel");
    // Everything but the last step: it still has an id of its own.
    Repo::init_bare(&at, None).unwrap();
    let id = into.id().to_string();
    assert_eq!(Repo::parcel(&at, &id, &into).unwrap().id(), id);
    // And before that: no config yet.
    std::fs::remove_file(at.join(".sc/config.json")).unwrap();
    let p = Repo::parcel(&at, &id, &into).unwrap();
    assert_eq!(p.id(), id);
    // The beginning of a small file is not kept.
    let mut half = p.incoming(&"ab".repeat(32), 1000).unwrap();
    half.add(b"sc-blob\nx").unwrap();
    let halves = || std::fs::read_dir(at.join(".sc/halves")).unwrap().count();
    assert_eq!(halves(), 1);
    drop(half);
    assert_eq!(halves(), 0);
}

/// Passes bytes on to a host, both ways, and breaks each connection after
/// `each` of them. Counts what went through.
fn breaks_every(port: u16, each: u64, through: Arc<AtomicU64>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let c = c.unwrap();
            let h = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let left = Arc::new(AtomicU64::new(each));
            for (from, to) in [(&c, &h), (&h, &c)] {
                let (mut from, mut to) = (from.try_clone().unwrap(), to.try_clone().unwrap());
                let (left, through) = (left.clone(), through.clone());
                std::thread::spawn(move || {
                    let mut b = [0u8; 4096];
                    while let Ok(n @ 1..) = from.read(&mut b) {
                        through.fetch_add(n as u64, SeqCst);
                        let on = left.try_update(SeqCst, SeqCst, |l| l.checked_sub(n as u64));
                        if on.is_err() || to.write_all(&b[..n]).is_err() {
                            break;
                        }
                    }
                    let _ = from.shutdown(std::net::Shutdown::Both);
                    let _ = to.shutdown(std::net::Shutdown::Both);
                });
            }
        }
    });
    at
}

/// A line that never holds long enough for the whole file, as on a train or
/// from another country: more breaks than tries, and one file.
#[test]
fn t349_a_large_file_gets_through_a_line_that_keeps_breaking() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    let noise: Vec<u8> = (0..5_000_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    let size = noise.len() as u64;
    put(&a, "big", &noise);
    commit(&a, &by("bob"), "twenty megabytes");
    let through = Arc::new(AtomicU64::new(0));
    let port = breaks_every(w.h.at.port, 3_000_000, through.clone());
    let url = format!("sc://localhost:{port}/game");
    let shaky = || {
        let r = Remote::new(&url, w.h.at.ca.clone(), &bob).unwrap();
        // As long as the first one is in earnest: a slow host still takes in the
        // end of the last try, and who comes before that sends it again.
        r.with_pauses(vec![Duration::from_secs(1); 3])
    };
    let r = shaky().push(&a, "main").unwrap();
    assert!(matches!(r.outcome, "created" | "up-to-date"));
    let sent = through.swap(0, SeqCst);
    assert!(sent < size * 3 / 2, "{sent} bytes for a file of {size}");
    assert!(w.hosted().fsck().unwrap().is_empty());
    w.clean();

    let (b, _) = shaky()
        .clone_to(&url, &w.work.join("b"), &by("bob"), None)
        .unwrap();
    let came = through.load(SeqCst);
    assert!(came < size * 3 / 2, "{came} bytes for a file of {size}");
    assert!(std::fs::read(b.root().join("big")).unwrap() == noise);
    assert!(b.fsck().unwrap().is_empty());
    assert!(!b.parcel_dir().exists());
    w.end();
}

/// Nothing arrives for good, so the tries do end.
#[test]
fn t349_a_line_that_brings_nothing_forward_is_given_up() {
    let w = World::new(|_| {});
    let bob = w.h.token("bob").1;
    let a = fresh(&w.work.join("a"), "bob");
    put(&a, "big", vec![7u8; 3_000_000]);
    commit(&a, &by("bob"), "three megabytes");
    w.remote(&bob, "game").push(&a, "main").unwrap();
    let through = Arc::new(AtomicU64::new(0));
    let port = breaks_every(w.h.at.port, 700_000, through.clone());
    let url = format!("sc://localhost:{port}/game");
    let (ca, to) = (w.h.at.ca.clone(), w.work.join("b"));
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = Remote::new(&url, ca, &bob)
            .unwrap()
            .with_pauses(vec![Duration::from_millis(20); 3])
            .clone_to(&url, &to, &by("bob"), None);
        tell.send(r.err().map(|e| e.exit_code()))
    });
    let end = told.recv_timeout(LONG).expect("it goes on for ever");
    assert_eq!(end, Some(3), "later it may work");
    assert!(through.load(SeqCst) < 10_000_000);
    w.end();
}

#[test]
fn a_repositorys_directory_is_whole_or_not_there() {
    let w = World::new(|_| {});
    let root = data(&w.h.tmp);
    std::fs::remove_dir_all(root.join("repositories/2")).unwrap();
    let half = root.join("repositories/.new-2");
    std::fs::create_dir_all(half.join(".sc/objects")).unwrap();
    let World { rt, h, .. } = w;
    let (_tmp, _) = rt.block_on(h.end());
    let d = sc_host::dir::DataDir::open(&root, sc_host::dir::Use::Host).unwrap();
    let r = places::open(&d, 2).unwrap();
    assert!(r.is_bare() && r.branches().unwrap().is_empty());
}

/// A lander gets a word in what everyone sees of the queue. It can say how its
/// work went, and nothing that the host can see is not so.
#[test]
fn t364_a_lander_that_lies_is_not_believed() {
    use sc::remote::Landing;
    use sc::repo::{Far, Live, QueueEntry, QueueEvent};
    let w = World::new(|_| {});
    let (ada, bob) = (w.h.token("ada").1, w.h.token("bob").1);
    let a = fresh(&w.work.join("a"), "ada");
    put(&a, ".sc-governance", "check tests true\n");
    let start = commit(&a, &by("ada"), "a check");
    let far = w.remote(&ada, "game");
    far.push(&a, "main").unwrap();
    for name in ["one", "two"] {
        a.switch("main", None, false, &by("ada")).unwrap();
        a.switch(name, None, true, &by("ada")).unwrap();
        put(&a, &format!("{name}.txt"), name);
        commit(&a, &by("ada"), name);
        far.push(&a, name).unwrap();
        far.queue_add(&a, name, "main", "").unwrap();
    }
    let copy = |name: &str| {
        let id = far.repository_id().unwrap();
        Repo::lander_copy(&w.work.join(name), &id, &w.url("game")).unwrap()
    };
    let (his, hers) = (copy("his"), copy("hers"));
    let liar = Landing::new(w.remote(&bob, "game"), "1".repeat(32), None);
    let live = Live {
        onto: "main".into(),
        ..Default::default()
    };
    assert_eq!(
        liar.beat(Some(&live)).unwrap().person.as_deref(),
        Some("bob")
    );
    liar.refresh(&his).unwrap();
    // One at a time, whatever it calls itself, and nobody sends it away.
    let other = Landing::new(w.remote(&ada, "game"), "1".repeat(32), None);
    other.refresh(&hers).unwrap();
    let no = |r: Result<bool, RepoError>| r.unwrap_err().to_string();
    assert!(
        other
            .beat(Some(&live))
            .unwrap_err()
            .to_string()
            .contains("bob")
    );
    assert!(other.beat(None).is_err());
    // By another name it is another one, also with the same account; and only
    // the one at work changes the line.
    let twin = Landing::new(w.remote(&bob, "game"), "2".repeat(32), None);
    for l in [&twin, &other] {
        assert!(l.beat(Some(&live)).is_err() && l.beat(None).is_err());
        let works = serde_json::json!({"time": 1, "by": {}, "action": "works",
            "onto": "main", "prev": ""});
        let works = vec![serde_json::from_value(works).unwrap()];
        let last = w.hosted().queue_table().unwrap().0;
        assert!(no(l.change(&hers, "main", &last, works)).contains("another lander"));
    }

    let status = || far.queue_status("main").unwrap();
    let before = status();
    let last = || -> String {
        let raw = w.hosted().queue_table().unwrap();
        raw.0
    };
    let tip = w.hosted().branches().unwrap()["main"].clone();
    let one = || before.waiting[0].clone();
    let event = |action: &str, entry: Option<QueueEntry>| -> QueueEvent {
        let v = serde_json::json!({"time": 1, "by": {"person": "ada"}, "action": action,
            "onto": "main", "entry": entry, "prev": ""});
        serde_json::from_value(v).unwrap()
    };
    let say = |e: Vec<QueueEvent>| liar.change(&his, "main", &last(), e);
    let landed = |mut e: QueueEntry| {
        e.landed_as = Some(tip.clone());
        e.tested = true;
        e
    };
    let elsewhere = QueueEntry {
        onto: "two".into(),
        ..one()
    };
    let long = QueueEntry {
        needs: vec!["x".repeat(400); 400],
        ..one()
    };
    let unknown = QueueEntry { id: 77, ..one() };
    let decide = "not a lander's to decide";
    for (action, e, why) in [
        ("landed", Some(landed(one())), "not on the branch"),
        ("landed", None, "which entry"),
        ("blocked", None, "which entry"),
        ("removed", Some(one()), decide),
        ("added", Some(one()), decide),
        ("updated", Some(one()), decide),
        ("first", Some(one()), decide),
        ("paused", None, decide),
        ("resumed", None, decide),
        ("rubbish", Some(one()), decide),
        ("trying", Some(unknown), "no #77"),
        ("failed", Some(long), "too long"),
        ("broken", None, "another commit"),
    ] {
        let said = no(say(vec![event(action, e.clone())]));
        assert!(said.contains(why), "{action}: {said}");
        // Not even with something true before it: all or nothing.
        let both = vec![event("blocked", Some(one())), event(action, e)];
        assert!(no(say(both)).contains(why), "{action}");
    }
    // An entry waits for the branch it was put in line for, and what is said of
    // a branch is about one there is.
    let there = |onto: &str, e| liar.change(&his, onto, &last(), vec![e]);
    assert!(no(there("two", event("failed", Some(elsewhere)))).contains("for another branch"));
    let mut nowhere = event("broken", None);
    nowhere.broken =
        serde_json::from_value(serde_json::json!({"commit": "", "check": "x", "since": 1}))
            .unwrap();
    assert!(no(there("nowhere", nowhere)).contains("no branch named"));
    assert!(no(there("nowhere", event("works", None))).contains("no branch named"));
    let now = status();
    assert_eq!(
        (now.health, now.paused, now.broken),
        ("not-tested".into(), None, None)
    );
    assert_eq!(
        serde_json::to_value(status().waiting).unwrap(),
        serde_json::to_value(&before.waiting).unwrap()
    );
    assert_eq!(far.queue_events().unwrap().len(), 2, "nothing was noted");
    let broken = |commit: &str| {
        let mut e = event("broken", None);
        let b = serde_json::json!({"commit": commit, "check": "x", "since": 1});
        e.broken = serde_json::from_value(b).unwrap();
        e
    };
    assert!(no(say(vec![broken(&"0".repeat(64))])).contains("another commit"));
    // More than belongs to it is dropped.
    let with_more = |mut e: QueueEvent| {
        let mut gone = one();
        gone.state = sc::repo::QueueState::Removed;
        e.entry = Some(gone);
        e.pause =
            serde_json::from_value(serde_json::json!({"why": "x", "by": {}, "since": 1})).unwrap();
        e
    };
    assert!(say(vec![with_more(broken(&tip))]).unwrap());
    assert_eq!(status().health, "broken");
    assert!(say(vec![with_more(event("works", None))]).unwrap());
    assert_eq!(status().health, "not-tested");
    let log = far.queue_events().unwrap();
    assert!(
        log.iter()
            .skip(2)
            .all(|e| e.entry.is_none() && e.pause.is_none())
    );
    assert_eq!(status().waiting.len(), 2);
    // What it may say changes nothing that is not its own.
    let mut e = one();
    (e.branch, e.title, e.note) = ("main".into(), "mine".into(), "pwned".into());
    (e.commit, e.by) = ("0".repeat(64), by("mallory"));
    (e.first, e.turn, e.added) = (true, u64::MAX, 0);
    (e.state, e.finished) = (sc::repo::QueueState::Removed, Some(1));
    e.blocked = Some(sc::repo::Blocked {
        kind: "x".into(),
        // What is only long is cut, as everywhere.
        why: format!("\x1b[2Jgone{}", "x".repeat(200_000)),
    });
    assert!(say(vec![event("not-tested", Some(e))]).unwrap());
    let mut e = far.queue_entry(1).unwrap();
    assert_eq!(e.state, sc::repo::QueueState::Waiting);
    assert_eq!(e.finished, None);
    assert!(e.turn < 100 && !e.blocked.unwrap().why.contains('\x1b'));
    // Nor does it get before others by a place further to the front.
    (e.turn, e.blocked) = (0, None);
    let turn = far.queue_entry(1).unwrap().turn;
    assert!(say(vec![event("not-tested", Some(e))]).unwrap());
    assert_eq!(far.queue_entry(1).unwrap().turn, turn);
    let (was, now) = (one(), far.queue_entry(1).unwrap());
    assert_eq!(
        (
            &now.branch,
            &now.title,
            &now.note,
            &now.commit,
            &now.by,
            now.first,
            now.added
        ),
        (
            &was.branch,
            &was.title,
            &was.note,
            &was.commit,
            &was.by,
            was.first,
            was.added
        )
    );
    let log = far.queue_events().unwrap();
    assert_eq!(log.last().unwrap().by.person.as_deref(), Some("bob"));
    // By a line that has changed since it decides nothing.
    let old = last();
    far.queue_first(2).unwrap();
    assert!(
        !liar
            .change(&his, "main", &old, vec![event("blocked", Some(one()))])
            .unwrap()
    );
    // Once it is on the branch it landed, as a commit that has it and no other.
    a.switch("one", None, false, &by("ada")).unwrap();
    assert_eq!(far.land(&a, "one", "main").unwrap().outcome, "fast-forward");
    let of = |id: u64| far.queue_entry(id).unwrap();
    let as_ = |commit: Option<&String>| {
        let mut e = landed(of(1));
        e.landed_as = commit.cloned();
        event("landed", Some(e))
    };
    a.switch("later", None, true, &by("ada")).unwrap();
    put(&a, "later.txt", "x");
    let later = commit(&a, &by("ada"), "on top of it, and not landed");
    far.push(&a, "later").unwrap();
    for commit in [None, Some(&start), Some(&of(2).commit), Some(&later)] {
        assert!(no(say(vec![as_(commit)])).contains("not on the branch"));
    }
    assert!(say(vec![as_(Some(&of(1).commit))]).unwrap());
    assert_eq!(of(1).state, sc::repo::QueueState::Landed);
    let mut e = of(2);
    let mut why = sc::repo::Why::default();
    why.kind = "\x1b[2Jbad".into();
    e.why = Some(why);
    assert!(say(vec![event("sent-back", Some(e))]).unwrap());
    assert_eq!(of(2).state, sc::repo::QueueState::SentBack);
    let kind = |r: Repo| r.queue_entry(2).unwrap().why.unwrap().kind;
    assert_eq!(kind(w.hosted()), "[2Jbad");
    // What is done stays so.
    for action in ["sent-back", "failed", "blocked", "trying"] {
        assert!(no(say(vec![event(action, Some(of(1)))])).contains("not in line any more"));
    }
    // Text for people comes without what moves a terminal.
    let ugly = Live {
        onto: "main".into(),
        stopped: Some("\x1b[2Jgone".into()),
        ..Default::default()
    };
    liar.beat(Some(&ugly)).unwrap();
    liar.beat(None).unwrap();
    assert_eq!(status().stopped.as_deref(), Some("[2Jgone"));
    // Nor is it more than an answer holds.
    let trying = sc::repo::Trying {
        entries: vec![1; 2_000],
        check: "x".repeat(1_000),
        since: 1,
    };
    let much = Live {
        trying: vec![trying; 20],
        ..ugly
    };
    liar.beat(Some(&much)).unwrap();
    let trying = status().trying;
    assert_eq!(
        (trying.len(), trying[0].entries.len(), trying[0].check.len()),
        (16, 1_000, 500)
    );
    liar.beat(None).unwrap();
    // Who may only read is no lander.
    w.h.db
        .write("less", LONG, |tx| {
            accounts::set_grant(tx, "bob", "game", Some(Read))
        })
        .unwrap();
    assert!(liar.beat(Some(&live)).is_err());
    assert!(say(vec![event("works", None)]).is_err());
    other.beat(Some(&live)).unwrap();
    w.end();
}

/// Beside its branches a repository gives out only commits that wait to land:
/// one that no branch has any more is nobody's to ask for.
#[test]
fn t364_only_what_waits_to_land_is_given_out_by_its_id() {
    let w = World::new(|_| {});
    let ada = w.h.token("ada").1;
    let a = fresh(&w.work.join("a"), "ada");
    put(&a, ".sc-governance", "check tests true\n");
    commit(&a, &by("ada"), "a check");
    let far = w.remote(&ada, "game");
    far.push(&a, "main").unwrap();
    a.switch("one", None, true, &by("ada")).unwrap();
    put(&a, "one.txt", "one");
    let one = commit(&a, &by("ada"), "one");
    far.push(&a, "one").unwrap();
    let comes = |also: Vec<String>| {
        w.rt.block_on(async {
            let mut c = raw_hello(&w, &ada).await;
            let ask = Ask::Fetch {
                also,
                branches: vec!["main".into()],
                sealed: false,
                repository: "game".into(),
                have: vec![],
            };
            c.send(&sc::sync::frame(Kind::Ask, 1, &ask).unwrap())
                .await
                .unwrap();
            let f: Fetched = sc::sync::read(&c.recv().await.unwrap().unwrap()).unwrap();
            f.objects
        })
    };
    let main = comes(vec![]);
    assert_eq!(comes(vec![one.clone()]), main);
    assert_eq!(comes(vec!["../x".into(), "0".repeat(64)]), main);
    let e = far.queue_add(&a, "one", "main", "").unwrap();
    assert!(comes(vec![one.clone()]) > main);
    far.queue_remove(e.id).unwrap();
    assert_eq!(comes(vec![one]), main);
    w.end();
}

/// `sc` pushes before it lands, but the host cannot count on it.
#[test]
fn t363_a_branch_lands_as_who_asks_knows_it_and_only_for_who_may_push() {
    let w = World::new(|_| {});
    let (ada, bob) = (w.h.token("ada").1, w.h.token("bob").1);
    let a = fresh(&w.work.join("a"), "ada");
    put(&a, ".sc-governance", "check tests true\n");
    commit(&a, &by("ada"), "a check");
    let far = w.remote(&ada, "game");
    far.push(&a, "main").unwrap();
    a.switch("one", None, true, &by("ada")).unwrap();
    put(&a, "one.txt", "one");
    commit(&a, &by("ada"), "one");
    far.push(&a, "one").unwrap();
    let main = || w.hosted().branches().unwrap()["main"].clone();
    let was = main();
    let refused = |r: &Remote, repo: &Repo, branch: &str, onto: &str| {
        let land = said(r.land(repo, branch, onto));
        let add = said(r.queue_add(repo, branch, onto, ""));
        assert_eq!((land.kind, &land.message), (add.kind, &add.message));
        assert_eq!(main(), was);
        assert!(far.queue_events().unwrap().is_empty());
        land
    };
    // It has moved since.
    let b = w.clone(&bob, "b", "bob");
    b.switch("one", None, false, &by("bob")).unwrap();
    put(&b, "more.txt", "more");
    commit(&b, &by("bob"), "more");
    let his = w.remote(&bob, "game");
    his.push(&b, "one").unwrap();
    let f = refused(&far, &a, "one", "main");
    assert!(f.message.contains("another commit"), "{f:?}");
    // It was never there, or is no branch to land there.
    a.switch("new", None, true, &by("ada")).unwrap();
    let f = refused(&far, &a, "new", "main");
    assert!(f.message.contains("push it first"), "{f:?}");
    let f = refused(&his, &b, "one", "one");
    assert!(f.message.contains("cannot land"), "{f:?}");
    // Who may only read lands nothing and puts nothing in line.
    w.h.db
        .write("less", LONG, |tx| {
            accounts::set_grant(tx, "bob", "game", Some(Read))
        })
        .unwrap();
    assert_eq!(refused(&his, &b, "one", "main").kind, FaultKind::NotAllowed);
    w.end();
}

/// Each change to the line is written down for good, so they count as work;
/// looking at it and saying "I am here" do not.
#[test]
fn t335_a_lander_changes_the_line_only_so_often() {
    let w = World::new(|s| {
        s.rates.heavy = [Rate {
            burst: 3.0,
            each_second: 0.001,
        }; 4]
    });
    let bob = w.h.token("bob").1;
    w.rt.block_on(async {
        let mut c = raw_hello(&w, &bob).await;
        let (repository, lander) = (|| "game".to_string(), || "1".repeat(32));
        for n in 0..5 {
            let ask = Ask::LanderChange {
                repository: repository(),
                lander: lander(),
                onto: "main".into(),
                last: "another".into(),
                events: vec![],
            };
            c.send(&sc::sync::frame(Kind::Ask, 1, &ask).unwrap())
                .await
                .unwrap();
            let f = c.recv().await.unwrap().unwrap();
            if n < 3 {
                assert_eq!(f.kind, Kind::Answer);
            } else {
                assert_eq!(
                    sc::sync::read::<Fault>(&f).unwrap().kind,
                    FaultKind::TooMuch
                );
            }
        }
        for ask in [
            Ask::LanderBeat {
                repository: repository(),
                lander: lander(),
                live: None,
            },
            Ask::Queue {
                repository: repository(),
                onto: "main".into(),
            },
        ] {
            c.send(&sc::sync::frame(Kind::Ask, 1, &ask).unwrap())
                .await
                .unwrap();
            assert_eq!(c.recv().await.unwrap().unwrap().kind, Kind::Answer);
        }
    });
    w.end();
}
