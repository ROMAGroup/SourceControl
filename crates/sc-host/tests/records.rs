//! Approvals and check results over the network: as many as a history has,
//! and a place for each true one whatever others send.

mod hosted;

use hosted::*;
use sc::crypto::Key;
use sc::gov::{Approval, CheckRecord, CheckRun, public_key_hex};
use sc::packet::{Frame, Kind};
use sc::remote::Remote;
use sc::repo::{By, CommitOpts, Records, Repo};
use sc::sync::{Ask, Fault, FaultKind, Pushed, Upload};
use sc_host::accounts::{self, Permission::*};
use sc_host::uploads;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;
use tokio::runtime::Runtime;

fn by(person: &str) -> By {
    By {
        person: Some(person.into()),
        ..By::default()
    }
}

/// A host in the background with ada, its admin, and bob, who may push.
struct World {
    rt: Runtime,
    h: Host,
    work: PathBuf,
    ada: String,
    bob: String,
}

impl World {
    fn new() -> World {
        let rt = Runtime::new().unwrap();
        let h = rt.block_on(start(|_| {}));
        h.db.write("more", LONG, |tx| {
            accounts::set_grant(tx, "bob", "game", Some(Push))
        })
        .unwrap();
        let work = std::fs::canonicalize(h.tmp.path()).unwrap().join("work");
        std::fs::create_dir(&work).unwrap();
        let (ada, bob) = (h.token("ada").1, h.token("bob").1);
        World {
            rt,
            h,
            work,
            ada,
            bob,
        }
    }

    fn far(&self, token: &str) -> Remote {
        self.through(token, self.h.at.port)
    }

    fn through(&self, token: &str, port: u16) -> Remote {
        let url = format!("sc://localhost:{port}/game");
        Remote::new(&url, self.h.at.ca.clone(), token).unwrap()
    }

    fn clone(&self, name: &str) -> Repo {
        let url = format!("sc://localhost:{}/game", self.h.at.port);
        let to = self.work.join(name);
        let done = self
            .far(&self.bob)
            .clone_to(&url, &to, &by("bob"), None)
            .unwrap();
        done.0
    }

    /// The hosted repository itself.
    fn hosted(&self) -> Repo {
        Repo::open(&data(&self.h.tmp).join("repositories").join("1")).unwrap()
    }

    fn end(self) {
        self.rt.block_on(self.h.end());
    }
}

fn commit(r: &Repo, who: &str, file: &str, text: &str) -> String {
    std::fs::write(r.root().join(file), text).unwrap();
    let o = CommitOpts {
        message: text.into(),
        by: by(who),
        allow_exposure: true,
        skip_private: false,
    };
    r.commit(&o, None).unwrap().id
}

/// A repository with public files and `rules`.
fn fresh(at: &Path, rules: &str) -> Repo {
    std::fs::create_dir_all(at).unwrap();
    let r = Repo::init(at).unwrap();
    std::fs::write(at.join(".sc-visibility"), "public **\n").unwrap();
    commit(&r, "ada", ".sc-governance", rules);
    r
}

fn result(r: &Repo, commit: &str, time: u64) -> CheckRecord {
    CheckRecord {
        format: 1,
        repository: r.id().into(),
        commit: commit.into(),
        into: "main".into(),
        base: None,
        checks: vec![CheckRun {
            name: "tests".into(),
            command: "true".into(),
            ok: true,
            exit: Some(0),
            ms: 7,
            output_hash: String::new(),
            tail: String::new(),
        }],
        replay: "not-needed".into(),
        restored: vec![],
        held_out: 0,
        replay_checks: vec![],
        audits: vec![],
        time,
        runner: None,
        key: None,
        sig: None,
    }
}

fn now() -> u64 {
    std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()
}

fn line(v: &impl serde::Serialize) -> String {
    serde_json::to_string(v).unwrap()
}

/// Puts lines beside a commit, as `sc` does or somebody by hand.
fn write(r: &Repo, kind: &str, commit: &str, lines: &[String]) {
    let dir = r.root().join(".sc").join(kind);
    std::fs::create_dir_all(&dir).unwrap();
    let mut f = std::fs::File::options()
        .create(true)
        .append(true)
        .open(dir.join(format!("{commit}.jsonl")))
        .unwrap();
    for l in lines {
        writeln!(f, "{l}").unwrap();
    }
}

fn read(r: &Repo, kind: &str, commit: &str) -> Vec<String> {
    let at = r.root().join(".sc").join(kind);
    let text = std::fs::read_to_string(at.join(format!("{commit}.jsonl"))).unwrap_or_default();
    text.lines().map(String::from).collect()
}

/// `n` commits on top of `main`, each with a result of about `size` bytes, as
/// someone has them who worked without a network.
fn offline(r: &Repo, n: usize, size: usize) -> Vec<String> {
    let mut at = r.head().unwrap().unwrap();
    let tree = r.read_commit(&at).unwrap().tree;
    let mut all = Vec::new();
    for k in 0..n {
        let c = serde_json::json!({
            "format": sc::repo::FORMAT, "parents": [at], "tree": tree, "message": format!("{k}"),
            "by": { "person": "ada" }, "time": now() - 60,
        });
        let raw = format!("sc-commit\n{c}");
        at = blake3::hash(raw.as_bytes()).to_hex().to_string();
        let shard = r.root().join(".sc/objects").join(&at[..2]);
        std::fs::create_dir_all(&shard).unwrap();
        std::fs::write(shard.join(&at[2..]), raw).unwrap();
        let mut v = result(r, &at, now() - 60);
        v.checks[0].command = "x".repeat(size.saturating_sub(300));
        write(r, "checks", &at, &[line(&v)]);
        all.push(at.clone());
    }
    set_branch(r, "main", &at);
    all
}

fn set_branch(r: &Repo, branch: &str, tip: &str) {
    let p = r.root().join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    refs["branches"][branch] = tip.into();
    std::fs::write(&p, refs.to_string()).unwrap();
}

/// A push by hand of commits the host has, with `records` as they are.
fn push_records(
    w: &World,
    r: &Repo,
    branch: &str,
    tip: &str,
    records: &[Records],
) -> Result<Pushed, Fault> {
    w.rt.block_on(async {
        let mut c = w.h.raw().await;
        c.set_idle_timeout(LONG);
        let hello = sc::sync::Hello {
            protocol: 1,
            token: Some(w.bob.clone()),
        };
        let hello = sc::sync::frame(Kind::Hello, 0, &hello).unwrap();
        c.send(&hello).await.unwrap();
        c.recv().await.unwrap().unwrap();
        let ask = Ask::Push {
            repository: "game".into(),
            id: r.id().into(),
            branch: branch.into(),
            tip: tip.into(),
            objects: 0,
            bytes: 0,
            records: 64 << 20,
        };
        let ask = sc::sync::frame(Kind::Ask, 1, &ask).unwrap();
        c.send(&ask).await.unwrap();
        let up: Upload = sc::sync::read(&c.recv().await.unwrap().unwrap()).unwrap();
        for one in records {
            let one = serde_json::to_vec(&[one]).unwrap();
            let _ = c.send(&Frame::new(Kind::Records, 1, one).unwrap()).await;
        }
        let mut rnd = [0u8; 16];
        getrandom::fill(&mut rnd).unwrap();
        let end = Ask::Finish {
            upload: up.upload,
            attempt: sc::crypto::hex(&rnd),
        };
        let _ = c.send(&sc::sync::frame(Kind::Ask, 1, &end).unwrap()).await;
        let f = c.recv().await.unwrap().unwrap();
        match f.kind {
            Kind::Answer => Ok(sc::sync::read(&f).unwrap()),
            _ => Err(sc::sync::read(&f).unwrap()),
        }
    })
}

/// 1,080 checked commits were more than a clone could have, for good.
#[test]
fn t390_a_history_has_as_many_records_as_it_has() {
    let w = World::new();
    let a = fresh(&w.work.join("a"), "check tests true\n");
    w.far(&w.ada).push(&a, "main").unwrap();
    let b = w.clone("b");
    // Someone was offline for a while.
    let all = offline(&a, 1500, 600);
    w.far(&w.ada).push(&a, "main").unwrap();
    let same = |r: &Repo| {
        for c in &all {
            assert_eq!(read(r, "checks", c), read(&a, "checks", c), "{c}");
        }
    };
    same(&w.hosted());
    // They count as stored.
    let used = w.h.db.read("used", |v| {
        v.one(
            "SELECT used_bytes FROM repositories WHERE id = 1",
            [],
            |r| r.get::<_, u64>(0),
        )
    });
    let hosted = w.hosted();
    let (n, bytes) = hosted.record_room().unwrap();
    let objects = uploads::size_of(&hosted.root().join(".sc/objects")).unwrap();
    assert!(bytes > 800_000);
    assert_eq!(used.unwrap().unwrap(), objects + bytes + n * uploads::EACH);
    // Someone new, and someone who was away.
    same(&w.clone("c"));
    w.far(&w.bob)
        .pull(&b, "main", false, &by("bob"), None)
        .unwrap();
    same(&b);
    w.end();
}

/// Passes bytes on, and breaks every connection after `each` of them came from
/// the host or went to it.
fn breaks_every(port: u16, each: usize, broke: Arc<AtomicUsize>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let here = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for a in l.incoming() {
            let (Ok(a), Ok(b)) = (a, TcpStream::connect(("127.0.0.1", port))) else {
                return;
            };
            let left = Arc::new(AtomicUsize::new(each));
            for (mut from, mut to) in [(a.try_clone().unwrap(), b.try_clone().unwrap()), (b, a)] {
                let (left, broke) = (left.clone(), broke.clone());
                std::thread::spawn(move || {
                    let mut buf = [0; 8192];
                    while let Ok(n @ 1..) = from.read(&mut buf) {
                        let before =
                            left.fetch_update(SeqCst, SeqCst, |l| Some(l.saturating_sub(n)));
                        if before.unwrap() <= n {
                            broke.fetch_add(1, SeqCst);
                            break;
                        }
                        if to.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    let _ = from.shutdown(std::net::Shutdown::Both);
                    let _ = to.shutdown(std::net::Shutdown::Both);
                });
            }
        }
    });
    here
}

/// On a line that breaks all the time, what came is not sent again: otherwise
/// neither of these would ever end.
#[test]
fn t390_records_go_on_where_a_broken_connection_left_them() {
    let w = World::new();
    let a = fresh(&w.work.join("a"), "check tests true\n");
    w.far(&w.ada).push(&a, "main").unwrap();
    // In few commits, so that the objects take next to nothing.
    let all = offline(&a, 60, 60_000);
    let broke = Arc::new(AtomicUsize::new(0));
    let port = breaks_every(w.h.at.port, 1_300_000, broke.clone());
    let few = || vec![Duration::from_millis(5); 2];
    let far = w.through(&w.ada, port).with_pauses(few());
    far.push(&a, "main").unwrap();
    assert!(broke.load(SeqCst) >= 2, "it broke {broke:?} times");
    for c in &all {
        assert_eq!(read(&w.hosted(), "checks", c), read(&a, "checks", c));
    }
    broke.store(0, SeqCst);
    let far = w.through(&w.bob, port).with_pauses(few());
    let b = far.clone_to("sc://localhost/game", &w.work.join("b"), &by("bob"), None);
    let b = b.unwrap().0;
    assert!(broke.load(SeqCst) >= 2, "it broke {broke:?} times");
    for c in &all {
        assert_eq!(read(&b, "checks", c), read(&a, "checks", c));
    }
    w.end();
}

/// What is no approval or result of the commit it names is refused, and
/// nothing that came with it stays.
#[test]
fn t391_a_record_that_is_not_genuine_is_refused_with_all_that_came() {
    let w = World::new();
    let a = fresh(&w.work.join("a"), "check tests true\n");
    w.far(&w.ada).push(&a, "main").unwrap();
    let tip = a.head().unwrap().unwrap();
    let key = Key::generate().unwrap();
    let sign = |id: &str, commit: &str, branch: &str, name: &str| {
        Approval::sign(&key, id, commit, branch, name, now(), false, "").unwrap()
    };
    let good = sign(a.id(), &tip, "main", "carol");
    let mut late = good.clone();
    late.time += 1;
    let mut loud = good.clone();
    loud.sig = loud.sig.to_uppercase();
    let approvals = [
        ("does not verify", line(&late)),
        ("signature that read", line(&loud)),
        (
            "another commit",
            line(&sign(a.id(), &"0".repeat(64), "main", "carol")),
        ),
        (
            "another commit",
            line(&sign(&"0".repeat(32), &tip, "main", "carol")),
        ),
        (
            "names no branch",
            line(&sign(a.id(), &tip, "../up", "carol")),
        ),
        (
            "names no branch",
            line(&sign(a.id(), &tip, "main", "ca\u{1b}[2Jrol")),
        ),
        ("does not read", "{}".to_string()),
        ("does not read", "x".repeat(70_000)),
    ];
    let ok = result(&a, &tip, now());
    let mut signed = ok.clone();
    signed.sign(&key, "ci").unwrap();
    let mut half = signed.clone();
    half.sig = None;
    signed.checks[0].ok = false;
    let mut other = ok.clone();
    other.commit = "0".repeat(64);
    let checks = [
        ("does not verify", line(&signed)),
        ("half signed", line(&half)),
        ("another commit", line(&other)),
        ("does not read", "[]".to_string()),
    ];
    let one = |approvals: Vec<String>, checks: Vec<String>| Records {
        commit: tip.clone(),
        approvals,
        checks,
    };
    let bad = (approvals
        .iter()
        .map(|(why, l)| (*why, one(vec![line(&good), l.clone()], vec![]))))
    .chain(
        checks
            .iter()
            .map(|(why, l)| (*why, one(vec![line(&good)], vec![l.clone()]))),
    );
    let mut n = 0;
    for (why, records) in bad {
        let f = push_records(&w, &a, "side", &tip, &[records]).unwrap_err();
        assert_eq!(f.kind, FaultKind::Refused, "{why}");
        assert!(f.message.contains(why), "{why}: {}", f.message);
        assert!(read(&w.hosted(), "approvals", &tip).is_empty(), "{why}");
        assert!(read(&w.hosted(), "checks", &tip).is_empty(), "{why}");
        assert_eq!(w.hosted().branches().unwrap().len(), 1, "{why}");
        n += 1;
    }
    assert_eq!(n, 12);
    // More of one commit than there may be, in as many messages as they like.
    let long = |k: usize| {
        let mut r = result(&a, &tip, now() + k as u64);
        r.checks[0].command = "x".repeat(60_000);
        one(vec![], vec![line(&r)])
    };
    let many: Vec<Records> = (0..20).map(long).collect();
    let f = push_records(&w, &a, "side", &tip, &many).unwrap_err();
    assert!(
        f.message.contains("too many for one commit"),
        "{}",
        f.message
    );
    // What arrived of them is not in the way of the next try, which has others:
    // as many as there may be, and more here that stay here.
    a.switch("side", None, true, &by("ada")).unwrap();
    let mine: Vec<String> = (30..60).map(|k| long(k).checks[0].clone()).collect();
    write(&a, "checks", &tip, &mine);
    w.far(&w.bob).push(&a, "side").unwrap();
    assert_eq!(read(&w.hosted(), "checks", &tip).len(), 4, "in 256 KB");
    assert_eq!(read(&w.hosted(), "checks", &tip)[3], mine[29]);
    let p = w.hosted().root().join(format!(".sc/checks/{tip}.jsonl"));
    std::fs::remove_file(p).unwrap();
    // The same without a lie.
    push_records(
        &w,
        &a,
        "good",
        &tip,
        &[one(vec![line(&good)], vec![line(&ok)])],
    )
    .unwrap();
    assert_eq!(read(&w.hosted(), "approvals", &tip), [line(&good)]);
    assert_eq!(read(&w.hosted(), "checks", &tip), [line(&ok)]);
    w.end();
}

/// Someone who may push, an agent say, puts approvals by keys of their own and
/// copies of a true one beside a commit first. The true ones have places that
/// nobody else can fill.
#[test]
fn t391_nobody_fills_the_places_of_a_persons_approval() {
    let w = World::new();
    let (carol, ci) = (Key::generate().unwrap(), Key::generate().unwrap());
    let rules = format!(
        "branch main\nprotect core.txt\napprover carol {}\ncheck tests true\nrunner ci {}\n",
        public_key_hex(&carol).unwrap(),
        public_key_hex(&ci).unwrap()
    );
    let a = fresh(&w.work.join("a"), &rules);
    w.far(&w.ada).push(&a, "main").unwrap();
    a.switch("core", None, true, &by("ada")).unwrap();
    let tip = commit(&a, "ada", "core.txt", "new");
    w.far(&w.ada).push(&a, "core").unwrap();

    // For `main`, by keys no rules list, under her name too; and results by
    // runners nobody knows, dated as far ahead as counts.
    let mut n = 0;
    for part in 0..3 {
        let approvals = (0..50).map(|k| {
            let key = Key::generate().unwrap();
            let name = if k % 2 == 0 { "carol" } else { "mallory" };
            let a = Approval::sign(&key, a.id(), &tip, "main", name, now() + 50, false, "");
            line(&a.unwrap())
        });
        let checks = (0..50).map(|k| {
            let mut r = result(&a, &tip, now() + 50 + k % 5);
            r.checks[0].ms = 1000 * part + k;
            if k % 2 == 0 {
                r.sign(&Key::generate().unwrap(), "ci").unwrap();
            }
            line(&r)
        });
        let all = Records {
            commit: tip.clone(),
            approvals: approvals.collect(),
            checks: checks.collect(),
        };
        let branch = format!("junk-{part}");
        n += push_records(&w, &a, &branch, &tip, &[all])
            .unwrap()
            .no_place;
    }
    assert!(n >= 150 - 64, "they are told");
    for kind in ["approvals", "checks"] {
        assert_eq!(read(&w.hosted(), kind, &tip).len(), 64, "{kind}");
    }

    // Hers, and the runner's.
    let good = a.approve(
        &tip,
        "main",
        &carol,
        "carol",
        false,
        "read it",
        &by("carol"),
    );
    let good = good.unwrap();
    let mut passed = result(&a, &tip, now());
    passed.sign(&ci, "ci").unwrap();
    write(&a, "checks", &tip, &[line(&passed)]);
    let done = w.far(&w.ada).push(&a, "core").unwrap();
    assert_eq!((done.outcome, done.no_place), ("up-to-date", 0));
    assert!(read(&w.hosted(), "approvals", &tip).contains(&line(&good)));
    assert!(read(&w.hosted(), "checks", &tip).contains(&line(&passed)));

    // Copies of hers in another spelling are the same one.
    let spelled = (0..40).map(|k| line(&good).replacen(':', &format!(":{}", " ".repeat(k)), 1));
    let copies = Records {
        commit: tip.clone(),
        approvals: spelled.collect(),
        checks: vec![],
    };
    push_records(&w, &a, "copies", &tip, &[copies]).unwrap();
    assert_eq!(read(&w.hosted(), "approvals", &tip).len(), 65);
    // So she can still say more, and the change lands.
    for _ in 0..2 {
        a.approve(
            &tip,
            "main",
            &carol,
            "carol",
            true,
            "for the freeze",
            &by("carol"),
        )
        .unwrap();
    }
    a.switch("main", None, false, &by("ada")).unwrap();
    a.merge("core", &by("ada"), None).unwrap();
    assert_eq!(w.far(&w.ada).push(&a, "main").unwrap().outcome, "pushed");
    assert!(w.clone("c").evidence("main", 0, None).unwrap().ok);
    w.end();
}

/// Where the rules list no runner, everybody's result counts, and the newest
/// decides: a full place makes room for it.
#[test]
fn t391_a_newer_result_that_counts_finds_a_place() {
    let w = World::new();
    let a = fresh(&w.work.join("a"), "check tests true\n");
    w.far(&w.ada).push(&a, "main").unwrap();
    let tip = a.head().unwrap().unwrap();
    let send = |branch: &str, all: Vec<CheckRecord>| {
        let all = Records {
            commit: tip.clone(),
            approvals: vec![],
            checks: all.iter().map(line).collect(),
        };
        push_records(&w, &a, branch, &tip, &[all]).unwrap().no_place
    };
    let old = |k: u64| {
        let mut r = result(&a, &tip, now() - 5000 + k);
        r.checks[0].ok = false;
        r
    };
    assert_eq!(send("one", (0..70).map(old).collect()), 6);
    // Of other rules, or from the future: they count for nothing.
    let junk = |k: u64| {
        let mut r = result(&a, &tip, now() + 100_000 + k);
        if k % 2 == 0 {
            r.time = now();
            r.checks[0].ms = k;
            r.checks[0].command = "false".into();
        }
        r
    };
    assert_eq!(send("two", (0..70).map(junk).collect()), 70);
    let new = result(&a, &tip, now());
    assert_eq!(send("three", vec![new.clone()]), 0);
    let there = read(&w.hosted(), "checks", &tip);
    assert_eq!(there.len(), 64);
    assert_eq!(there.last(), Some(&line(&new)));
    assert!(!there.contains(&line(&old(6))), "the oldest made room");
    assert!(there.contains(&line(&old(7))));
    w.end();
}

/// What a host has from before, by another way, stops neither a clone nor a
/// push of whoever has it from there.
#[test]
fn t390_what_would_be_refused_now_stops_no_clone() {
    let w = World::new();
    let a = fresh(&w.work.join("a"), "check tests true\n");
    w.far(&w.ada).push(&a, "main").unwrap();
    let tip = a.head().unwrap().unwrap();
    let mut forged = result(&a, &tip, now());
    forged.sign(&Key::generate().unwrap(), "ci").unwrap();
    forged.checks[0].ms = 8;
    let ok = result(&a, &tip, now());
    let mut lines = vec!["not even JSON".into(), "x".repeat(100_000), line(&forged)];
    lines.push(line(&ok));
    lines.extend((0..200).map(|k| line(&result(&a, &tip, 1000 + k))));
    write(&w.hosted(), "checks", &tip, &lines);
    let c = w.clone("c");
    assert_eq!(read(&c, "checks", &tip).len(), 202);
    // Their next commit brings these along, less what is not genuine.
    let new = commit(&c, "bob", "b.txt", "more");
    let mine = result(&c, &new, now());
    write(&c, "checks", &new, &[line(&mine)]);
    write(&c, "checks", &tip, &[line(&result(&c, &tip, now()))]);
    let done = w.far(&w.bob).push(&c, "main").unwrap();
    assert_eq!((done.outcome, done.commits), ("pushed", 1));
    // Nothing went, but for the oldest where a newer one needed its place.
    assert_eq!(read(&w.hosted(), "checks", &tip)[..3], lines[..3]);
    assert_eq!(read(&w.hosted(), "checks", &new), [line(&mine)]);
    w.end();
}

/// Every message to a client has an end, but not what they say together.
#[test]
fn t393_a_repository_has_as_many_branches_as_it_has() {
    let w = World::new();
    let a = fresh(&w.work.join("a"), "check tests true\n");
    w.far(&w.ada).push(&a, "main").unwrap();
    let tip = a.head().unwrap().unwrap();
    let hosted = w.hosted();
    let p = hosted.root().join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    for k in 0..12_000 {
        refs["branches"][format!("agent/some-longer-name-{k}")] = tip.clone().into();
    }
    std::fs::write(&p, refs.to_string()).unwrap();
    let new = commit(&a, "ada", "b.txt", "more");
    assert_eq!(w.far(&w.ada).push(&a, "main").unwrap().outcome, "pushed");
    let b = w.work.join("b");
    std::fs::create_dir(&b).unwrap();
    let b = Repo::new_clone(&b, a.id(), "main", "sc://localhost/game").unwrap();
    let r = w.far(&w.bob).pull(&b, "main", false, &by("bob"), None);
    assert_eq!(r.unwrap().tip, Some(new));
    w.end();
}
