//! Agent runs that people start from another computer, as the host sees them:
//! who may, what a runner may do for one, when it ends, and the messages
//! (docs/runs.md; threats T460 to T466).

mod hosted;

use hosted::*;
use sc::host::{Client, HostError};
use sc::packet::{Frame, Kind};
use sc::remote::{Remote, RemoteError};
use sc::repo::{By, CommitOpts, Repo};
use sc::sync::{
    Ask, Fault, FaultKind, Hello, Refs, RunEnd, RunGone, RunIs, RunNext, RunNotes, RunOrder,
    RunOrders, RunSaid, RunWish, SAID, frame,
};
use sc_host::accounts::{self, Permission::*};
use sc_host::record::{self, Outcome};
use sc_host::runs;
use sc_host::server::Settings;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const SOON: Duration = Duration::from_secs(10);
/// For what a test waits for, and nothing else there: a slow computer can need
/// longer than that for a sign-in.
const SHORT: Duration = Duration::from_secs(3);

fn by(person: &str) -> By {
    By {
        person: Some(person.into()),
        ..By::default()
    }
}

/// A host with a repository that has something in it, a runner, and ada, who
/// may start runs.
struct World {
    h: Host,
    work: PathBuf,
    ada: (i64, String),
    box1: String,
}

fn wish(task: &str) -> RunWish {
    RunWish {
        task: task.into(),
        agent: "claude".into(),
        model: Some("a-model-1".into()),
        from: None,
        confined: false,
        web: None,
        github: None,
        hosts: vec![],
        minutes: None,
    }
}

fn commit(r: &Repo, who: &By, file: &str, text: &str) -> String {
    std::fs::write(r.root().join(file), text).unwrap();
    let o = CommitOpts {
        message: text.into(),
        by: who.clone(),
        allow_exposure: true,
        skip_private: false,
    };
    r.commit(&o, None).unwrap().id
}

impl World {
    async fn new(change: impl FnOnce(&mut Settings)) -> World {
        let h = start(change).await;
        h.db.write("more", LONG, |tx| {
            runs::add_runner(tx, "box1", &[])?;
            runs::add_runner(tx, "box2", &[])?;
            runs::set_starter(tx, "ada", "game", 2)
        })
        .unwrap();
        let work = std::fs::canonicalize(h.tmp.path()).unwrap().join("work");
        std::fs::create_dir(&work).unwrap();
        let (ada, box1) = (h.token("ada"), h.token("box1").1);
        let w = World { h, work, ada, box1 };
        let a = w.work.join("a");
        std::fs::create_dir(&a).unwrap();
        let r = Repo::init(&a).unwrap();
        commit(&r, &by("ada"), ".sc-visibility", "public **\n");
        w.push(w.remote(&w.ada.1), r, "main").await.unwrap();
        w
    }

    fn remote(&self, token: &str) -> Remote {
        let url = format!("sc://localhost:{}/game", self.h.at.port);
        Remote::new(&url, self.h.at.ca.clone(), token)
            .unwrap()
            .with_pauses(vec![Duration::from_millis(200); 5])
    }

    /// Off this thread: a [`Remote`] has a runtime of its own.
    async fn push(&self, to: Remote, r: Repo, branch: &'static str) -> Result<Repo, RemoteError> {
        tokio::task::spawn_blocking(move || to.push(&r, branch).map(|_| r))
            .await
            .unwrap()
    }

    async fn sign_in(&self, token: &str) -> Client {
        self.h.sign_in(token).await.unwrap()
    }

    async fn start(&self, attempt: &str) -> RunIs {
        let mut c = self.sign_in(&self.ada.1).await;
        c.ask(&begin("game", attempt, wish("mend it")))
            .await
            .unwrap()
    }

    async fn take(&self, have: &[i64]) -> RunOrders {
        let mut c = self.sign_in(&self.box1).await;
        c.ask(&take(4, have)).await.unwrap()
    }

    /// A run that box1 has and that works.
    async fn working(&self, attempt: &str) -> RunOrder {
        self.start(attempt).await;
        let o = self.take(&[]).await.take.unwrap();
        let mut c = self.sign_in(&self.box1).await;
        let _: Value = c.ask(&began(o.run)).await.unwrap();
        o
    }

    async fn look(&self, run: i64) -> RunIs {
        let mut c = self.sign_in(&self.h.token("ada").1).await;
        c.ask(&Ask::RunLook { run }).await.unwrap()
    }

    async fn until_over(&self, run: i64) {
        let end = Instant::now() + LONG;
        let all = || self.h.db.read("runs", runs::open).unwrap();
        while all().iter().any(|(_, r)| r.run == run) {
            assert!(Instant::now() < end, "it goes on");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Waits until `run` is in `state`.
    async fn until(&self, run: i64, state: &str) -> RunIs {
        let end = Instant::now() + LONG;
        loop {
            let open = self.h.db.read("runs", runs::open).unwrap();
            let found = open.into_iter().find(|(_, r)| r.run == run);
            let is = found.as_ref().map_or("over", |(_, r)| &r.state);
            if is == state {
                return self.look(run).await;
            }
            assert!(Instant::now() < end, "it is {is}, not {state}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn begin(repository: &str, attempt: &str, wish: RunWish) -> Ask {
    Ask::RunStart {
        repository: repository.into(),
        attempt: attempt.into(),
        wish,
    }
}

/// What box1's runner calls itself.
const HERE: &str = "the one";

fn take(room: u32, have: &[i64]) -> Ask {
    Ask::RunTake {
        here: HERE.into(),
        after: None,
        room,
        minutes: 60,
        have: have.to_vec(),
    }
}

fn began(run: i64) -> Ask {
    Ask::RunBegan {
        here: HERE.into(),
        run,
        more: vec![],
        facts: "do this\nand that".into(),
    }
}

fn say(run: i64, n: u64, text: &str) -> Ask {
    Ask::RunAsk {
        run,
        n,
        text: text.into(),
    }
}

fn work(run: i64, done: u64, text: &str) -> Ask {
    Ask::RunWork {
        here: HERE.into(),
        run,
        done,
        text: text.into(),
    }
}

fn read(run: i64, from: u64) -> Ask {
    Ask::RunRead { run, from }
}

fn note(run: i64, at: u64, text: &str) -> Ask {
    Ask::RunNoted {
        here: HERE.into(),
        run,
        at,
        text: text.into(),
    }
}

fn is_over(run: i64, end: &RunEnd) -> Ask {
    Ask::RunOver {
        here: HERE.into(),
        run,
        end: end.clone(),
    }
}

fn no<T>(r: Result<T, HostError>) -> (FaultKind, String) {
    match r {
        Err(HostError::Fault(f)) => (f.kind, f.message),
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("it was allowed"),
    }
}

/// T460: nobody can start a run before the host's owner said so for them, by
/// name, in that repository.
#[tokio::test(flavor = "multi_thread")]
async fn t460_nobody_starts_a_run_before_the_owner_says_so() {
    let w = World::new(|_| {}).await;
    w.h.db
        .write("people", LONG, |tx| {
            accounts::add_account(tx, "ada-bot", Some(("ada", "a-model-1")), false, 0)?;
            accounts::set_grant(tx, "ada-bot", "game", Some(Push))?;
            accounts::set_grant(tx, "ada", "hidden", Some(Admin))?;
            accounts::set_grant(tx, "bob", "game", Some(Push))
        })
        .unwrap();
    let limited =
        w.h.db
            .write("limited", LONG, |tx| {
                let t = accounts::Token::random()?;
                accounts::make_token(tx, &t, "ada", "", None, &[("game".into(), Admin)])?;
                Ok::<_, accounts::AccountError>(t.reveal().to_string())
            })
            .unwrap();
    let ask = async |token: &str, repo: &str| {
        let mut c = w.sign_in(token).await;
        c.ask::<RunIs>(&begin(repo, "one", wish("mend it"))).await
    };
    // May push, and that is not enough; nor is her agent, her token for less,
    // or another repository.
    for (token, repo) in [
        (&w.h.token("bob").1, "game"),
        (&w.h.token("ada-bot").1, "game"),
        (&limited, "game"),
        (&w.ada.1, "hidden"),
    ] {
        let (_, why) = no(ask(token, repo).await);
        assert!(
            why.contains("may not start") || why.contains("no branch"),
            "{why}"
        );
    }
    // Allowed, and cannot push.
    w.h.db
        .write("read", LONG, |tx| {
            accounts::set_grant(tx, "bob", "game", Some(Read))?;
            runs::set_starter(tx, "bob", "game", 1)
        })
        .unwrap();
    assert_eq!(
        no(ask(&w.h.token("bob").1, "game").await).0,
        FaultKind::NotAllowed
    );

    let first = ask(&w.ada.1, "game").await.unwrap();
    assert_eq!(
        (&first.state[..], &first.branch[..]),
        ("waiting", "agent/claude-r1")
    );
    // Asked again after a lost answer: the same one.
    assert_eq!(ask(&w.ada.1, "game").await.unwrap(), first);
    assert_eq!(w.start("two").await.run, 2);
    let mut c = w.sign_in(&w.ada.1).await;
    let more = c
        .ask::<RunIs>(&begin("game", "three", wish("mend it")))
        .await;
    assert!(no(more).1.contains("2 at once"));
    // What cannot be: no task, a name that is none, a branch that is not there.
    w.h.db
        .write("more", LONG, |tx| runs::set_starter(tx, "ada", "game", 9))
        .unwrap();
    for bad in [
        RunWish {
            task: " ".into(),
            ..wish("")
        },
        RunWish {
            agent: "Claude; rm".into(),
            ..wish("x")
        },
        RunWish {
            agent: "../x".into(),
            ..wish("x")
        },
        RunWish {
            from: Some("nowhere".into()),
            ..wish("x")
        },
    ] {
        assert_eq!(
            no(c.ask::<RunIs>(&begin("game", "bad", bad)).await).0,
            FaultKind::Refused
        );
    }
    // Nobody else sees them; the record says who, and nothing of the task.
    let mut bob = w.sign_in(&w.h.token("bob").1).await;
    for ask in [
        Ask::RunLook { run: 1 },
        Ask::RunStop {
            run: 1,
            discard: true,
        },
        say(1, 1, "{}"),
    ] {
        assert_eq!(no(bob.ask::<Value>(&ask).await).0, FaultKind::Unknown);
    }
    assert!(
        bob.ask::<Vec<RunIs>>(&Ask::Runs {})
            .await
            .unwrap()
            .is_empty()
    );
    let l = w.h.db.read("record", |v| record::latest(v, 100)).unwrap();
    let (yes, no): (Vec<_>, Vec<_>) = l
        .iter()
        .filter(|l| l.what == "run.start")
        .partition(|l| l.result == Outcome::Done);
    assert_eq!((yes.len(), &yes[0].who[..]), (2, "ada"));
    // Those that were refused are there too, with why.
    let why = no.iter().find(|l| l.who == "bob").unwrap();
    assert!(why.note.as_ref().unwrap().contains("may not start"));
    assert!(!format!("{l:?}").contains("mend"));
    w.h.end().await;
}

fn push(branch: &str) -> Ask {
    Ask::Push {
        repository: "game".into(),
        id: "a".repeat(32),
        branch: branch.into(),
        tip: "a".repeat(64),
        objects: 1,
        bytes: 1,
        records: 0,
    }
}

/// One of every kind of request. (`Finish` belongs to a push, and `Join` comes
/// before a sign-in.)
fn every_kind(branch: &str) -> Vec<Ask> {
    let (repository, onto) = (|| "game".to_string(), || "main".to_string());
    let token = accounts::Token::random().unwrap().reveal().to_string();
    let tip = || "a".repeat(64);
    vec![
        Ask::Health {},
        Ask::Ready {},
        Ask::Numbers {},
        Ask::Join {
            code: "x".into(),
            token: token.clone(),
            label: None,
        },
        Ask::Renew { token },
        Ask::Tokens {},
        Ask::Revoke { id: 999 },
        Ask::Repositories {},
        Ask::Refs {
            repository: repository(),
        },
        Ask::Locks {
            repository: repository(),
            after: String::new(),
        },
        Ask::LockLog {
            repository: repository(),
            from: 0,
        },
        Ask::Lock {
            repository: repository(),
            paths: vec!["a".into()],
            note: String::new(),
        },
        Ask::Unlock {
            repository: repository(),
            paths: vec!["a".into()],
            reason: None,
        },
        Ask::RemoveBranch {
            repository: repository(),
            branch: branch.into(),
            tip: tip(),
        },
        Ask::RestoreBranch {
            repository: repository(),
            branch: branch.into(),
            at: None,
        },
        Ask::Land {
            repository: repository(),
            branch: branch.into(),
            tip: tip(),
            onto: onto(),
        },
        Ask::Queue {
            repository: repository(),
            onto: onto(),
        },
        Ask::QueueEntry {
            repository: repository(),
            id: 1,
        },
        Ask::QueueAdd {
            repository: repository(),
            branch: branch.into(),
            commit: tip(),
            onto: onto(),
            note: String::new(),
            vouch: None,
        },
        Ask::QueueRemove {
            repository: repository(),
            id: 1,
        },
        Ask::QueueFirst {
            repository: repository(),
            id: 1,
        },
        Ask::QueuePause {
            repository: repository(),
            onto: onto(),
            why: None,
        },
        Ask::QueueLog {
            repository: repository(),
            from: 0,
        },
        Ask::QueueTable {
            repository: repository(),
            known: String::new(),
            from: 0,
        },
        Ask::LanderBeat {
            repository: repository(),
            lander: "x".into(),
            live: None,
        },
        Ask::LanderChange {
            repository: repository(),
            lander: "x".into(),
            onto: onto(),
            last: String::new(),
            events: vec![],
        },
        Ask::Fetch {
            repository: repository(),
            have: vec![],
            branches: vec![],
            sealed: false,
            also: vec![],
        },
        push(branch),
        Ask::Finish {
            upload: 1,
            attempt: "a".repeat(32),
        },
        begin("game", "x", wish("x")),
        Ask::RunLook { run: 1 },
        Ask::Runs {},
        Ask::RunStop {
            run: 1,
            discard: true,
        },
        say(1, 1, "{}"),
        read(1, 0),
        note(99, 0, ""),
        take(0, &[]),
        began(99),
        work(99, 0, ""),
        is_over(
            99,
            &RunEnd {
                outcome: "done".into(),
                words: String::new(),
                commit: None,
            },
        ),
    ]
}

/// The name of its kind. One that is added has no name here, and this file does
/// not compile: say in [`every_kind`] and in the tests who may ask it.
fn kind(a: &Ask) -> &'static str {
    macro_rules! names {
        ($($k:ident)*) => { match a { $(Ask::$k { .. } => stringify!($k),)* } };
    }
    names!(Health Ready Numbers Join Renew Tokens Revoke Repositories Refs Locks LockLog Lock
        Unlock RemoveBranch RestoreBranch Land Queue QueueEntry QueueAdd QueueRemove QueueFirst
        QueuePause QueueLog QueueTable LanderBeat LanderChange Fetch Push Finish RunStart RunLook
        Runs RunStop RunAsk RunTake RunBegan RunWork RunRead RunNoted
        RunOver)
}

/// Whoever `c` is signed in as is refused every kind of request but those named
/// in `may`, and by this rule: whatever rights somebody gave them.
async fn only(c: &mut Client, may: &[&str], branch: &str) {
    let all = every_kind(branch);
    let kinds: std::collections::HashSet<_> = all.iter().map(kind).collect();
    assert_eq!((all.len(), kinds.len()), (40, 40));
    for ask in all {
        let name = kind(&ask);
        // One that is allowed may begin something; this only tries the others.
        if may.contains(&name) {
            continue;
        }
        let (k, why) = no(c.ask::<Value>(&ask).await);
        assert_eq!(k, FaultKind::NotAllowed, "{name}: {why}");
        assert!(why.contains("nothing else"), "{name}: {why}");
    }
}

/// T461: a runner's sign-in is good for runs and nothing else, whatever
/// anybody gave it.
#[tokio::test(flavor = "multi_thread")]
async fn t461_a_runner_can_do_nothing_but_take_runs() {
    let w = World::new(|_| {}).await;
    let give = |f: fn(&sc_host::db::Tx<'_>) -> Result<(), accounts::AccountError>| {
        w.h.db.write("give", LONG, f).is_err()
    };
    assert!(give(|tx| accounts::set_grant(
        tx,
        "box1",
        "game",
        Some(Read)
    )));
    assert!(give(|tx| runs::set_starter(tx, "box1", "game", 1)));
    // Nor would the database take it, whatever asks.
    for sql in [
        "INSERT INTO grants SELECT ?1, * FROM (SELECT repository, permission FROM grants LIMIT 1)",
        "INSERT INTO run_starters SELECT ?1, repository, 1 FROM run_starters",
        "UPDATE accounts SET host_admin = 1 WHERE id = ?1",
        "INSERT INTO accounts (kind, name, person, model, max_bytes, created) VALUES ('agent', 'its', ?1, 'm', 0, 1)",
    ] {
        let set = move |tx: &sc_host::db::Tx<'_>| {
            let its = "SELECT id FROM accounts WHERE name = 'box1'";
            let its = tx.one(its, (), |r| r.get::<_, i64>(0))?.unwrap();
            tx.run(sql, [its])
        };
        let e = w.h.db.write("give", LONG, set).unwrap_err().to_string();
        assert!(e.contains("a runner "), "{sql}: {e}");
    }
    let mut c = w.sign_in(&w.box1).await;
    let own = [
        "Health", "Ready", "Renew", "Tokens", "Revoke", "RunTake", "RunBegan", "RunWork",
        "RunNoted", "RunOver",
    ];
    only(&mut c, &own, "main").await;
    // And people take no runs.
    let mut ada = w.sign_in(&w.ada.1).await;
    for ask in [take(1, &[]), began(1), work(1, 0, "")] {
        assert_eq!(no(ada.ask::<Value>(&ask).await).0, FaultKind::NotAllowed);
    }
    w.h.end().await;
}

/// T462: for a run, its runner reads that repository and moves that run's
/// branch, as the agent of whoever started it.
#[tokio::test(flavor = "multi_thread")]
async fn t462_a_run_moves_its_own_branch_and_nothing_else() {
    let w = World::new(|_| {}).await;
    let o = w.working("one").await;
    assert_eq!(
        (&o.person[..], &o.from[..], &o.repository[..]),
        ("ada", "main", "game")
    );
    assert_eq!(o.wish, wish("mend it"));
    let mut c = w.sign_in(&o.pass).await;
    let refs: Refs = c
        .ask(&Ask::Refs {
            repository: "game".into(),
        })
        .await
        .unwrap();
    assert!(refs.branches.contains_key("main"));
    // Not even another one in which ada may do all.
    w.h.db
        .write("hers", LONG, |tx| {
            accounts::set_grant(tx, "ada", "hidden", Some(Admin))
        })
        .unwrap();
    let hidden = Ask::Refs {
        repository: "hidden".into(),
    };
    let mut ada = w.sign_in(&w.ada.1).await;
    let _: Refs = ada.ask(&hidden).await.unwrap();
    assert_eq!(no(c.ask::<Refs>(&hidden).await).0, FaultKind::Unknown);
    only(
        &mut c,
        &["Health", "Ready", "Refs", "Fetch", "Push"],
        &o.branch,
    )
    .await;
    let sealed = Ask::Fetch {
        repository: "game".into(),
        have: vec![],
        branches: vec![],
        sealed: true,
        also: vec![],
    };
    for ask in [sealed, push("main"), push("agent/claude-r2")] {
        assert_eq!(
            no(c.ask::<Value>(&ask).await).0,
            FaultKind::NotAllowed,
            "{ask:?}"
        );
    }

    let agent = By {
        person: Some("ada".into()),
        agent: Some("claude".into()),
        model: Some("a-model-1".into()),
    };
    let make = |name: &str, who: &By| {
        let r = Repo::clone_from(
            &w.work.join("a"),
            &w.work.join(name),
            &by("ada"),
            None,
            None,
        )
        .unwrap()
        .0;
        r.create_branch("agent/claude-r1", None, who).unwrap();
        r.switch("agent/claude-r1", None, false, who).unwrap();
        commit(&r, who, "a.txt", "work");
        r
    };
    let as_run = || w.remote(&o.pass);
    // On another branch, and in the person's own name.
    let r = make("b", &agent);
    r.switch("main", None, false, &agent).unwrap();
    commit(&r, &agent, "a.txt", "on main");
    assert!(w.push(as_run(), r, "main").await.is_err());
    let e = w
        .push(as_run(), make("c", &by("ada")), "agent/claude-r1")
        .await;
    let e = e.err().unwrap().to_string();
    assert!(e.contains("ada"), "{e}");
    w.push(as_run(), make("d", &agent), "agent/claude-r1")
        .await
        .unwrap();
    // It cannot say either that somebody approved something.
    let mut raw = w.h.raw().await;
    let hello = Hello {
        protocol: 1,
        token: Some(o.pass.clone()),
    };
    let mut frames = vec![frame(Kind::Hello, 0, &hello).unwrap()];
    let id = Repo::open(&w.work.join("a")).unwrap().id().to_string();
    let Ask::Push {
        repository,
        tip,
        objects,
        bytes,
        ..
    } = push("")
    else {
        unreachable!()
    };
    let announced = Ask::Push {
        repository,
        id,
        branch: o.branch.clone(),
        tip: refs.branches["main"].clone(),
        objects,
        bytes,
        records: 1000,
    };
    assert_eq!(tip.len(), 64);
    frames.push(frame(Kind::Ask, 1, &announced).unwrap());
    for f in frames {
        raw.send(&f).await.unwrap();
        let k = raw.recv().await.unwrap().unwrap().kind;
        assert!(matches!(k, Kind::Hello | Kind::Answer), "{k:?}");
    }
    // Asked, the host wants none, though it has none of that name.
    let told = [(refs.branches["main"].clone(), "b".repeat(64))];
    let told = sc::packet::told_list(&told).unwrap();
    raw.send(&Frame::new(Kind::Told, 1, told).unwrap())
        .await
        .unwrap();
    let f = raw.recv().await.unwrap().unwrap();
    assert_eq!((f.kind, f.payload.len()), (Kind::Want, 0));
    let some = Frame::new(Kind::Records, 1, b"[]".to_vec()).unwrap();
    raw.send(&some).await.unwrap();
    let f = raw.recv().await.unwrap().unwrap();
    let f: Fault = sc::sync::read(&f).unwrap();
    assert!(f.message.contains("nothing else"), "{f:?}");
    // Over: nothing more, not even to look.
    let end = RunEnd {
        outcome: "done".into(),
        words: "all good".into(),
        commit: Some(refs.branches["main"].clone()),
    };
    let mut box1 = w.sign_in(&w.box1).await;
    let _: Value = box1.ask(&is_over(o.run, &end)).await.unwrap();
    // Its person hears of no work but what is on that branch.
    let end = RunEnd {
        commit: None,
        ..end
    };
    let is = w.look(o.run).await;
    assert_eq!((&is.state[..], is.end), ("over", Some(end)));
    assert!(w.h.sign_in(&o.pass).await.is_err());
    assert_eq!(
        no(c.ask::<Refs>(&Ask::Refs {
            repository: "game".into()
        })
        .await)
        .0,
        FaultKind::SignIn
    );
    w.h.end().await;
}

/// T463: a run lives from the rights of whoever started it.
#[tokio::test(flavor = "multi_thread")]
async fn t463_a_run_ends_with_the_right_to_it() {
    type Change = fn(&sc_host::db::Tx<'_>, i64) -> Result<(), accounts::AccountError>;
    let takes: [(&str, Change); 7] = [
        ("off", |tx, _| accounts::set_active(tx, "ada", false)),
        ("read", |tx, _| {
            accounts::set_grant(tx, "ada", "game", Some(Read))
        }),
        ("nothing", |tx, _| {
            accounts::set_grant(tx, "ada", "game", None)
        }),
        ("forbid", |tx, _| runs::set_starter(tx, "ada", "game", 0)),
        ("runs off", |tx, _| runs::off(tx)),
        ("token", |tx, id| accounts::revoke(tx, id).map(|_| ())),
        ("runner", |tx, _| accounts::set_active(tx, "box1", false)),
    ];
    // Each on a host of its own, side by side: most of it is waiting.
    let mut all = tokio::task::JoinSet::new();
    all.spawn(what_her_agent_started_ends_too("off"));
    all.spawn(what_her_agent_started_ends_too("read"));
    all.spawn(what_was_done_there_is_hidden());
    all.spawn(a_renewed_sign_in_takes_no_run_with_it());
    all.spawn(nor_does_one_that_ran_out());
    for (what, change) in takes {
        all.spawn(async move {
            let w = World::new(|_| {}).await;
            let o = w.working("one").await;
            let mut c = w.sign_in(&o.pass).await;
            let token = w.ada.0;
            w.h.db
                .write("take away", LONG, move |tx| change(tx, token))
                .unwrap();
            // At once for what it asks, and without asking within seconds.
            let refs = c
                .ask::<Refs>(&Ask::Refs {
                    repository: "game".into(),
                })
                .await;
            assert!(refs.is_err(), "{what}");
            assert!(w.h.sign_in(&o.pass).await.is_err(), "{what}");
            let end = Instant::now() + SOON;
            while !w.h.db.read("runs", runs::open).unwrap().is_empty() {
                assert!(Instant::now() < end, "{what}: it goes on");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if what != "runner" {
                let over = w.take(&[o.run]).await.over;
                let gone = RunGone {
                    run: o.run,
                    discard: false,
                };
                assert_eq!(over, [gone], "{what}: its runner keeps what was done");
            }
            drop(c);
            w.h.end().await;
        });
    }
    while let Some(one) = all.join_next().await {
        one.unwrap();
    }
}

/// What her agent started lives from her rights as well.
async fn what_her_agent_started_ends_too(what: &'static str) {
    let w = World::new(|_| {}).await;
    w.h.db
        .write("allow", LONG, |tx| {
            accounts::add_account(tx, "ada-bot", Some(("ada", "a-model-1")), false, 0)?;
            accounts::set_grant(tx, "ada-bot", "game", Some(Push))?;
            runs::set_starter(tx, "ada-bot", "game", 1)
        })
        .unwrap();
    let mut c = w.sign_in(&w.h.token("ada-bot").1).await;
    let _: RunIs = c.ask(&begin("game", "one", wish("mend it"))).await.unwrap();
    let o = w.take(&[]).await.take.unwrap();
    assert!(w.h.sign_in(&o.pass).await.is_ok());
    w.h.db
        .write("take away", LONG, move |tx| match what {
            "off" => accounts::set_active(tx, "ada", false),
            _ => accounts::set_grant(tx, "ada", "game", Some(Read)),
        })
        .unwrap();
    assert!(w.h.sign_in(&o.pass).await.is_err(), "{what}");
    drop(c);
    w.h.end().await;
}

/// Nor may she see any more what was done there, as long as that is so.
async fn what_was_done_there_is_hidden() {
    let w = World::new(|_| {}).await;
    let o = w.working("one").await;
    let mut c = w.sign_in(&w.ada.1).await;
    let grant = async |may| {
        let set = move |tx: &sc_host::db::Tx<'_>| accounts::set_grant(tx, "ada", "game", may);
        w.h.db.write("grant", LONG, set).unwrap();
    };
    grant(None).await;
    w.until_over(o.run).await;
    let look = Ask::RunLook { run: o.run };
    for ask in [&look, &say(o.run, 1, "{}")] {
        assert_eq!(no(c.ask::<Value>(ask).await).0, FaultKind::Unknown);
    }
    assert_eq!(c.ask::<Vec<RunIs>>(&Ask::Runs {}).await.unwrap(), []);
    grant(Some(Read)).await;
    let r: RunIs = c.ask(&look).await.unwrap();
    assert_eq!(r.why.as_deref(), Some("the right to it was taken away"));
    drop(c);
    w.h.end().await;
}

/// A sign-in that is renewed, twice even, takes no run with it; when somebody
/// ends any of that line, it does. The same with the runner's.
async fn a_renewed_sign_in_takes_no_run_with_it() {
    let w = World::new(|_| {}).await;
    let o = w.working("one").await;
    for (first, who) in [(w.ada.1.clone(), "ada"), (w.box1.clone(), "box1")] {
        let last =
            w.h.db
                .write("renew", LONG, move |tx| {
                    let mut token = accounts::Token::parse(&first).unwrap();
                    let mut id = 0;
                    for _ in 0..2 {
                        let w = accounts::sign_in(tx, &token)?.unwrap();
                        // It is in its last minute.
                        tx.run(
                            "UPDATE tokens SET created = created - life + 60000, expires = created + 60000 WHERE id = ?1",
                            [w.token],
                        )?;
                        let w = accounts::sign_in(tx, &token)?.unwrap();
                        let new = accounts::Token::random()?;
                        id = accounts::renew(tx, &w, &new, "there")?.token;
                        token = new;
                    }
                    Ok::<_, accounts::AccountError>(id)
                })
                .unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(w.h.sign_in(&o.pass).await.is_ok(), "{who}: only renewed");
        if who == "box1" {
            let end = move |tx: &sc_host::db::Tx<'_>| accounts::revoke(tx, last).map(drop);
            w.h.db.write("revoke", LONG, end).unwrap();
            assert!(w.h.sign_in(&o.pass).await.is_err(), "{who}: ended");
        }
    }
    w.h.end().await;
}

async fn nor_does_one_that_ran_out() {
    let w = World::new(|_| {}).await;
    let o = w.working("one").await;
    let id = w.ada.0;
    w.h.db
        .write("runs out", LONG, move |tx| {
            tx.run(
                "UPDATE tokens SET expires = created + 1 WHERE id = ?1",
                [id],
            )
        })
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(w.look(o.run).await.state, "working");
    w.h.end().await;
}

/// T463: it is asked where the branch moves, not when the push began. Here the
/// right goes while the work is all there and only has to wait for its turn.
#[tokio::test(flavor = "multi_thread")]
async fn t463_a_push_that_began_before_does_not_land_after() {
    let w = World::new(|_| {}).await;
    let o = w.working("one").await;
    let agent = By {
        person: Some("ada".into()),
        agent: Some("claude".into()),
        model: Some("a-model-1".into()),
    };
    let to = w.work.join("b");
    let (r, _) = Repo::clone_from(&w.work.join("a"), &to, &by("ada"), None, None).unwrap();
    r.create_branch("agent/claude-r1", None, &agent).unwrap();
    r.switch("agent/claude-r1", None, false, &agent).unwrap();
    commit(&r, &agent, "a.txt", "work");
    let there = w.h.tmp.path().join("data/repositories/1");
    let held = sc::lockfile::lock(&there.join(".sc/lock"), LONG)
        .unwrap()
        .unwrap();
    let to = w.remote(&o.pass).with_pauses(vec![]);
    let pushing = tokio::task::spawn_blocking(move || to.push(&r, "agent/claude-r1").map(drop));
    let end = Instant::now() + LONG;
    let begun = |v: &sc_host::db::View<'_>| {
        let sql = "SELECT count(*) FROM jobs WHERE kind = 'push' AND ended IS NULL AND tries > 0";
        v.one(sql, (), |r| r.get::<_, i64>(0))
    };
    while w.h.db.read("jobs", begun).unwrap() != Some(1) {
        assert!(Instant::now() < end, "no push began");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // It is judged and waits for the repository.
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.h.db
        .write("forbid", LONG, |tx| runs::set_starter(tx, "ada", "game", 0))
        .unwrap();
    drop(held);
    assert!(pushing.await.unwrap().is_err());
    let left = |v: &sc_host::db::View<'_>| {
        v.one("SELECT count(*) FROM jobs WHERE ended IS NULL", (), |r| {
            r.get::<_, i64>(0)
        })
    };
    while w.h.db.read("jobs", left).unwrap() != Some(0) {
        assert!(Instant::now() < end, "it goes on");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let all = Repo::open(&there).unwrap().branches().unwrap();
    assert!(!all.contains_key("agent/claude-r1"), "{all:?}");
    w.h.end().await;
}

/// T461: a second runner with the same sign-in gets nothing while the first is
/// there, and its owner can see that there was one.
#[tokio::test(flavor = "multi_thread")]
async fn t461_a_copy_of_a_runners_sign_in_shows_itself() {
    let w = World::new(|s| s.runs.answer = SHORT).await;
    let o = w.working("one").await;
    w.start("two").await;
    let as_other = |after: Option<&str>| Ask::RunTake {
        here: "another".into(),
        after: after.map(Into::into),
        room: 4,
        minutes: 60,
        have: vec![],
    };
    let mut c = w.sign_in(&w.box1).await;
    for after in [None, Some("somebody"), None] {
        let f = no(c.ask::<RunOrders>(&as_other(after)).await);
        assert_eq!(f.0, FaultKind::Busy, "{}", f.1);
    }
    let l = w.h.db.read("record", |v| record::latest(v, 100)).unwrap();
    assert_eq!(l.iter().filter(|l| l.what == "runner.twice").count(), 1);
    // Nor can it speak for a run that the first has, end it or read what it is
    // asked.
    let mut ada = w.sign_in(&w.ada.1).await;
    let harness = tokio::spawn(async move {
        // As a harness does: again, until there is an answer.
        let end = Instant::now() + LONG;
        loop {
            let r: RunSaid = ada.ask(&say(1, 1, "mine?")).await.unwrap();
            if r.text.is_some() || Instant::now() > end {
                return r.text;
            }
        }
    });
    let mut end = is_over(
        o.run,
        &RunEnd {
            outcome: "done".into(),
            words: "not mine".into(),
            commit: None,
        },
    );
    let mut asks = [began(o.run), work(o.run, 0, ""), work(o.run, 1, "no!")];
    for ask in asks.iter_mut().chain([&mut end]) {
        match ask {
            Ask::RunBegan { here, .. } | Ask::RunWork { here, .. } | Ask::RunOver { here, .. } => {
                *here = "another".into();
            }
            _ => unreachable!(),
        }
        assert_eq!(no(c.ask::<Value>(ask).await).0, FaultKind::Busy, "{ask:?}");
    }
    let mut box1 = w.sign_in(&w.box1).await;
    let r: RunNext = box1.ask(&work(o.run, 0, "")).await.unwrap();
    assert_eq!(r.next, Some((1, "mine?".into())));
    let r: RunNext = box1.ask(&work(o.run, 1, "yours")).await.unwrap();
    assert_eq!(r.next, None);
    assert_eq!(harness.await.unwrap().as_deref(), Some("yours"));
    // The first goes on, and loses nothing.
    let r = w.take(&[o.run]).await;
    assert_eq!((r.take.unwrap().run, r.over), (2, vec![]));
    // The next start on that computer knows the one before.
    let r: RunOrders = c.ask(&as_other(Some("the one"))).await.unwrap();
    assert_eq!(r.take.unwrap().run, 2, "that one had not begun");
    assert_eq!(w.look(o.run).await.state, "over");
    let f = no(c.ask::<RunOrders>(&take(1, &[])).await);
    assert_eq!(f.0, FaultKind::Busy, "now that one is the other");
    drop((c, box1));
    w.h.end().await;
}

/// T461: a runner that is for some repositories sees no other's code.
#[tokio::test(flavor = "multi_thread")]
async fn t461_a_runner_works_only_where_it_is_let() {
    let w = World::new(|s| s.runs.answer = Duration::from_secs(1)).await;
    w.h.db
        .write("a third", LONG, |tx| {
            runs::add_runner(tx, "box3", &["hidden".into()]).map(drop)
        })
        .unwrap();
    w.start("one").await;
    let mut c = w.sign_in(&w.h.token("box3").1).await;
    // It waits a while, and gets none.
    let r: RunOrders = c.ask(&take(1, &[])).await.unwrap();
    assert_eq!(r.take, None);
    drop(c);
    assert_eq!(w.take(&[]).await.take.unwrap().run, 1);
    // Nobody waits for a runner that does not come.
    for name in ["box1", "box2"] {
        let off = move |tx: &sc_host::db::Tx<'_>| accounts::set_active(tx, name, false);
        w.h.db.write("off", LONG, off).unwrap();
    }
    let mut c = w.sign_in(&w.ada.1).await;
    let ask = begin("game", "two", wish("mend it"));
    let why = no(c.ask::<RunIs>(&ask).await).1;
    assert!(why.contains("no runner that works for game"), "{why}");
    drop(c);
    w.h.end().await;
}

/// T464: each message is done once and gets its own answer, whatever is sent
/// again, and no harness gets another's.
#[tokio::test(flavor = "multi_thread")]
async fn t464_messages_are_done_once_and_in_order() {
    let w = World::new(|_| {}).await;
    let o = w.working("one").await;
    let (mut ada, mut box1) = (w.sign_in(&w.ada.1).await, w.sign_in(&w.box1).await);
    let mut again = w.sign_in(&w.ada.1).await;
    // The harness asks first; the runner is there a moment later.
    let asking = tokio::spawn(async move {
        let r: RunSaid = ada.ask(&say(1, 1, "one?")).await.unwrap();
        (ada, r.text)
    });
    let next = async |c: &mut Client, done, text: &str| {
        let r: RunNext = c.ask(&work(1, done, text)).await.unwrap();
        r.next
    };
    assert_eq!(next(&mut box1, 0, "").await, Some((1, "one?".into())));
    // Asked anew after a lost answer: the same.
    assert_eq!(next(&mut box1, 0, "").await, Some((1, "one?".into())));
    let answering = tokio::spawn(async move {
        let r: RunNext = box1.ask(&work(1, 1, "one!")).await.unwrap();
        (box1, r.next)
    });
    let (mut ada, text) = asking.await.unwrap();
    assert_eq!(text.as_deref(), Some("one!"));
    let r: RunSaid = again.ask(&say(1, 1, "one?")).await.unwrap();
    assert_eq!(r.text.as_deref(), Some("one!"));
    // Another harness, or one that lost count.
    for (n, text) in [(1, "mine?"), (3, "three?"), (0, "none?")] {
        let r = again.ask::<RunSaid>(&say(1, n, text)).await;
        assert!(no(r).1.contains("another harness"), "{n}");
    }
    assert_eq!(
        no(ada.ask::<RunSaid>(&say(1, 2, "a\nb")).await).0,
        FaultKind::BadRequest
    );
    let long = "x".repeat(sc::sync::SAID + 1);
    assert_eq!(
        no(ada.ask::<RunSaid>(&say(1, 2, &long)).await).0,
        FaultKind::BadRequest
    );
    // As long as may be, with everything JSON has to write twice.
    let quotes = "\"".repeat(sc::sync::SAID);
    let q = quotes.clone();
    let asking =
        tokio::spawn(async move { ada.ask::<RunSaid>(&say(1, 2, &q)).await.unwrap().text });
    let (mut box1, second) = answering.await.unwrap();
    assert_eq!(second, Some((2, quotes.clone())));
    let answering = tokio::spawn(async move { next_or(&mut box1, 2, &quotes).await });
    assert_eq!(asking.await.unwrap().map(|t| t.len()), Some(sc::sync::SAID));
    // Over: whoever waits hears it.
    let mut ada = w.sign_in(&w.ada.1).await;
    let _: RunIs = ada
        .ask(&Ask::RunStop {
            run: o.run,
            discard: true,
        })
        .await
        .unwrap();
    assert!(answering.await.unwrap());
    assert!(
        no(ada.ask::<RunSaid>(&say(1, 3, "?")).await)
            .1
            .contains("is over")
    );
    w.h.end().await;
}

/// Whether the runner heard that the run is not there any more.
async fn next_or(c: &mut Client, done: u64, text: &str) -> bool {
    c.ask::<RunNext>(&work(1, done, text)).await.is_err()
}

/// T464: a host that was started anew asks both sides again, and nothing is
/// done twice.
#[tokio::test(flavor = "multi_thread")]
async fn t464_a_run_goes_on_when_the_host_was_started_anew() {
    let w = World::new(|_| {}).await;
    let o = w.working("one").await;
    let World { h, ada, box1, .. } = w;
    let (tmp, _) = h.end().await;
    let opened = opened(&tmp);
    let h = serve(tmp, "localhost", opened, |_| {}).await.unwrap();
    let (mut a, mut b) = (
        h.sign_in(&ada.1).await.unwrap(),
        h.sign_in(&box1).await.unwrap(),
    );
    // The harness sends its fifth again; the runner had done it, and says so.
    let asking = tokio::spawn(async move { a.ask::<RunSaid>(&say(1, 5, "five?")).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let done = tokio::spawn(async move { b.ask::<RunNext>(&work(o.run, 5, "five!")).await });
    assert_eq!(asking.await.unwrap().text.as_deref(), Some("five!"));
    done.abort();
    let mut other = h.sign_in(&ada.1).await.unwrap();
    let is: RunIs = other.ask(&Ask::RunLook { run: 1 }).await.unwrap();
    assert_eq!((is.said, &is.state[..]), (Some(5), "working"));
    h.end().await;
}

/// T465: what nobody speaks to any more ends, and with time for its work to
/// come home where nothing speaks against that.
#[tokio::test(flavor = "multi_thread")]
async fn t465_what_is_left_alone_ends() {
    // Each on a host of its own, side by side: most of it is waiting.
    let all = [
        tokio::spawn(nobody_took_it()),
        tokio::spawn(its_runner_went_silent()),
        tokio::spawn(its_harness_went_silent()),
        tokio::spawn(its_time_was_up()),
    ];
    for one in all {
        one.await.unwrap();
    }
}

async fn nobody_took_it() {
    let w = World::new(|s| s.runs.untaken = SHORT).await;
    let r = w.start("one").await;
    let is = w.until(r.run, "over").await;
    assert_eq!(is.why.as_deref(), Some("no runner took it"));
    w.h.end().await;
}

async fn its_runner_went_silent() {
    let w = World::new(|s| s.runs.runner = SHORT).await;
    w.start("one").await;
    let o = w.take(&[]).await.take.unwrap();
    let is = w.until(o.run, "over").await;
    assert_eq!(is.why.as_deref(), Some("its runner went silent"));
    w.h.end().await;
}

async fn its_harness_went_silent() {
    let w = World::new(|s| s.runs.harness = SHORT).await;
    w.start("one").await;
    let o = w.take(&[]).await.take.unwrap();
    let is = w.until(o.run, "ending").await;
    assert_eq!(
        is.why.as_deref(),
        Some("its harness said nothing for too long")
    );
    let end = w.take(&[o.run]).await.end;
    assert_eq!(end, [(o.run, is.why.unwrap())]);
    assert!(
        w.h.sign_in(&o.pass).await.is_ok(),
        "its work may still come"
    );
    // The host looked at all runs again, since it ended this one.
    let two = w.start("two").await.run;
    let old = runs::Waits::default().untaken.as_millis();
    let sql = format!("UPDATE runs SET asked = asked - {old} WHERE id = {two}");
    w.h.db
        .write("old", LONG, move |tx| tx.run(&sql, ()))
        .unwrap();
    w.until(two, "over").await;
    assert_eq!(w.look(o.run).await.state, "ending");
    let late = runs::Waits::default().ending.as_millis();
    let sql = format!(
        "UPDATE runs SET closing = closing - {late} WHERE id = {}",
        o.run
    );
    w.h.db
        .write("late", LONG, move |tx| tx.run(&sql, ()))
        .unwrap();
    w.until(o.run, "over").await;
    assert!(w.h.sign_in(&o.pass).await.is_err());
    w.h.end().await;
}

/// And no runner makes it longer than was asked for.
async fn its_time_was_up() {
    let w = World::new(|_| {}).await;
    let o = w.working("one").await;
    assert!(o.left <= 60 * 60_000, "{}", o.left);
    w.h.db
        .write("up", LONG, |tx| tx.run("UPDATE runs SET until = taken", ()))
        .unwrap();
    let is = w.until(o.run, "ending").await;
    assert_eq!(is.why.as_deref(), Some("its time was up"));
    w.h.end().await;
}

/// T466: a runner that was started anew, or did not hear what it was given.
#[tokio::test(flavor = "multi_thread")]
async fn t466_no_run_is_lost_between_the_host_and_a_runner() {
    let w = World::new(|_| {}).await;
    w.start("one").await;
    let o = w.take(&[]).await.take.unwrap();
    // The answer got lost: the same again, to the same runner alone.
    let again = w.take(&[]).await.take.unwrap();
    assert_eq!((again.run, &again.wish), (o.run, &o.wish));
    // With another pass: whoever has that answer has nothing.
    assert!(w.h.sign_in(&o.pass).await.is_err());
    assert!(w.h.sign_in(&again.pass).await.is_ok());
    w.start("two").await;
    let mut box2 = w.sign_in(&w.h.token("box2").1).await;
    let other: RunOrders = box2.ask(&take(1, &[])).await.unwrap();
    assert_eq!(other.take.unwrap().run, 2);
    let mut c = w.sign_in(&w.box1).await;
    let _: Value = c.ask(&began(o.run)).await.unwrap();
    // Without room it gets none, and it hears of those it should not have.
    w.h.db
        .write("more", LONG, |tx| runs::set_starter(tx, "ada", "game", 9))
        .unwrap();
    w.start("three").await;
    let r: RunOrders = c.ask(&take(0, &[o.run, 2, 77])).await.unwrap();
    assert_eq!(r.take, None);
    let over: Vec<i64> = r.over.iter().map(|g| g.run).collect();
    assert_eq!(over, [2, 77]);
    // Started anew, it has lost the one that worked: over, and the next.
    let r = w.take(&[]).await;
    assert_eq!(r.take.unwrap().run, 3);
    assert_eq!(
        w.look(o.run).await.why.as_deref(),
        Some("its runner was started anew")
    );
    // A stop reaches it; one that nobody took is over at once.
    let mut ada = w.sign_in(&w.ada.1).await;
    let r: RunIs = ada
        .ask(&Ask::RunStop {
            run: 3,
            discard: false,
        })
        .await
        .unwrap();
    assert_eq!(r.state, "ending");
    assert_eq!(w.take(&[3]).await.end[0].0, 3);
    let four = w.start("four").await.run;
    let r: RunIs = ada
        .ask(&Ask::RunStop {
            run: four,
            discard: false,
        })
        .await
        .unwrap();
    assert_eq!(r.state, "over");
    w.h.end().await;
}

/// T466: a restore of the database brings back no run and no right to start
/// one that was taken away since.
#[test]
fn t466_a_restore_brings_back_no_run() {
    use sc_host::backup::{self, Keep};
    use sc_host::db::{self, Db};
    use sc_host::dir::{DataDir, Use};
    let t = tempfile::tempdir().unwrap();
    let p: PathBuf = std::fs::canonicalize(t.path()).unwrap().join("data");
    let open = |p: &Path, how| {
        let d = DataDir::open(p, how).unwrap();
        let db = Db::open(&d, db::Settings::default()).unwrap();
        (d, db)
    };
    let (d, db) = open(&p, Use::Host);
    db.write("people", LONG, |tx| {
        for who in ["ada", "bob"] {
            accounts::add_account(tx, who, None, false, 1 << 30)?;
        }
        accounts::add_repository(tx, "game", 1 << 30)?;
        for who in ["ada", "bob"] {
            accounts::set_grant(tx, who, "game", Some(Push))?;
            runs::set_starter(tx, who, "game", 2)?;
        }
        tx.run(
            "INSERT INTO runs (repository, account, token, attempt, agent, branch, origin, minutes, wish, asked, line)
             VALUES (1, 1, 1, 'x', 'claude', 'agent/claude-r1', 'main', 60, '{}', 1, 1)",
            (),
        )?;
        Ok::<_, accounts::AccountError>(())
    })
    .unwrap();
    let b = backup::backup(&d, Keep::default()).unwrap();
    db.write("forbid", LONG, |tx| runs::set_starter(tx, "bob", "game", 0))
        .unwrap();
    db.close().unwrap();
    drop((db, d));
    let alone = DataDir::open(&p, Use::Alone).unwrap();
    backup::restore(&alone, &b, false).unwrap();
    drop(alone);
    let (_d, db) = open(&p, Use::Host);
    assert!(db.read("runs", runs::open).unwrap().is_empty());
    let may: Vec<i64> = db
        .read("may", |v| {
            v.all("SELECT account FROM run_starters", (), |r| r.get(0))
        })
        .unwrap();
    assert_eq!(may, [1]);
}

/// T614: a runner says which tools a run has besides, by names.
#[tokio::test(flavor = "multi_thread")]
async fn t614_a_runner_says_names_of_tools_and_nothing_else() {
    let w = World::new(|_| {}).await;
    let o = w.working("one").await;
    let mut runner = w.sign_in(&w.box1).await;
    let mut say = async |more: Vec<String>| {
        let ask = match began(o.run) {
            Ask::RunBegan {
                here, run, facts, ..
            } => Ask::RunBegan {
                here,
                run,
                facts,
                more,
            },
            _ => unreachable!(),
        };
        runner.ask::<Value>(&ask).await
    };
    say(vec!["debug".into()]).await.unwrap();
    for bad in [
        vec!["\u{1b}[2J".to_string()],
        vec!["a b".into()],
        vec![String::new()],
        vec!["x".into(); 11],
    ] {
        let (_, why) = no(say(bad).await);
        assert!(why.contains("no names of tools"), "{why}");
    }
    assert_eq!(w.look(o.run).await.more, ["debug"]);
}

/// T610: the transcript of a run is for whoever may see the run, as long as
/// they may, and only the runner that has it writes it, until it is over.
#[tokio::test(flavor = "multi_thread")]
async fn t610_a_transcript_is_for_who_may_see_the_run() {
    let w = World::new(|_| {}).await;
    let o = w.working("one").await;
    let mut runner = w.sign_in(&w.box1).await;
    let mut other = w.sign_in(&w.h.token("box2").1).await;
    let (_, why) = no(other.ask::<Value>(&note(o.run, 0, "{\"evil\":1}\n")).await);
    assert!(why.contains("no such run"), "{why}");
    let _: Value = runner.ask(&note(o.run, 0, "{\"a\":1}\n")).await.unwrap();
    let mut ada = w.sign_in(&w.ada.1).await;
    let n: RunNotes = ada.ask(&read(o.run, 0)).await.unwrap();
    assert_eq!((n.text.as_str(), n.total), ("{\"a\":1}\n", 8));
    // Somebody else who may do as much in the repository, and the two that
    // work for the run.
    w.h.db
        .write("bob", LONG, |tx| {
            accounts::set_grant(tx, "bob", "game", Some(Push))?;
            runs::set_starter(tx, "bob", "game", 1)
        })
        .unwrap();
    let mut bob = w.sign_in(&w.h.token("bob").1).await;
    let (k, why) = no(bob.ask::<Value>(&read(o.run, 0)).await);
    assert!(
        k == FaultKind::Unknown && why.contains("not yours"),
        "{why}"
    );
    for c in [&mut runner, &mut w.sign_in(&o.pass).await] {
        let (k, _) = no(c.ask::<Value>(&read(o.run, 0)).await);
        assert_eq!(k, FaultKind::NotAllowed);
    }
    // After it as well, and then nobody changes it.
    let end = RunEnd {
        outcome: "done".into(),
        words: "x".into(),
        commit: None,
    };
    let _: Value = runner.ask(&is_over(o.run, &end)).await.unwrap();
    let (_, why) = no(runner.ask::<Value>(&note(o.run, 8, "{}\n")).await);
    assert!(why.contains("no such run"), "{why}");
    let n: RunNotes = ada.ask(&read(o.run, 0)).await.unwrap();
    assert_eq!(n.total, 8);
    // Who may not read the repository any more doesn't read that either.
    w.h.db
        .write("away", LONG, |tx| {
            accounts::set_grant(tx, "ada", "game", None)
        })
        .unwrap();
    let (k, _) = no(ada.ask::<Value>(&read(o.run, 0)).await);
    assert_eq!(k, FaultKind::Unknown);
}

/// T611: transcripts take no more than their room, and go after a while.
#[tokio::test(flavor = "multi_thread")]
async fn t611_transcripts_have_a_size_and_an_end() {
    let w = World::new(|_| {}).await;
    let o = w.working("one").await;
    let mut runner = w.sign_in(&w.box1).await;
    let piece = format!("{}\n", "x".repeat(SAID - 1));
    let mut ada = w.sign_in(&w.ada.1).await;
    let mut put = async |at: usize, t: &str| runner.ask::<Value>(&note(o.run, at as u64, t)).await;
    // A gap, in the middle of a piece, and more than fits.
    put(0, &piece).await.unwrap();
    for (at, t) in [(5, "a\n"), (2 * SAID, "a\n"), (0, &*format!("{piece}a\n"))] {
        let (k, _) = no(put(at, t).await);
        assert_eq!(k, FaultKind::BadRequest, "{at}");
    }
    // Asked again, it is done once.
    for _ in 0..2 {
        put(SAID, &piece).await.unwrap();
    }
    let (k, _) = no(put(2 * SAID, &piece).await);
    assert_eq!(k, FaultKind::BadRequest, "over 1 MB");
    put(2 * SAID, "the end\n").await.unwrap();
    let (mut all, mut asked) = (String::new(), 0);
    loop {
        let n: RunNotes = ada.ask(&read(o.run, all.len() as u64)).await.unwrap();
        (all, asked) = (all + &n.text, asked + 1);
        if all.len() as u64 >= n.total {
            break;
        }
    }
    assert!(asked == 3 && all == format!("{piece}{piece}the end\n"));
    // Rewritten: what stood there is gone, and who was in the middle hears so.
    put(0, "short\n").await.unwrap();
    let (k, why) = no(ada.ask::<Value>(&read(o.run, SAID as u64)).await);
    assert!(
        k == FaultKind::Refused && why.contains("rewritten"),
        "{why}"
    );
    let n: RunNotes = ada.ask(&read(o.run, 0)).await.unwrap();
    assert_eq!((n.text.as_str(), n.total), ("short\n", 6));

    // Many small ones: what is there stays, and all of it sent in one fits.
    let run = o.run;
    w.h.db
        .write("many", LONG, move |tx| {
            tx.run(
                "WITH RECURSIVE n (at) AS (SELECT 6 UNION ALL SELECT at + 1 FROM n WHERE at < 5003)
                 INSERT INTO run_notes (run, at, text, bytes) SELECT ?1, at, char(10), 1 FROM n",
                [run],
            )
        })
        .unwrap();
    put(5004, "\n").await.unwrap();
    let (k, _) = no(put(5005, "\n").await);
    assert_eq!(k, FaultKind::BadRequest, "over 5000 pieces");
    let (mut all, mut asked) = (String::new(), 0);
    loop {
        let n: RunNotes = ada.ask(&read(o.run, all.len() as u64)).await.unwrap();
        assert_eq!(n.total, 5005);
        (all, asked) = (all + &n.text, asked + 1);
        if all.len() as u64 >= n.total {
            break;
        }
    }
    assert!(asked < 10 && all.len() == 5005, "{asked}");
    all.push('\n');
    put(0, &all).await.unwrap();
    put(5006, "\n").await.unwrap();

    // Each account has room for so many, and no other's is taken for it.
    let of = |run: i64| {
        w.h.db
            .read("notes", |v| {
                v.one(
                    "SELECT count(*) FROM run_notes WHERE run = ?1",
                    [run],
                    |r| r.get::<_, i64>(0),
                )
            })
            .unwrap()
            .unwrap()
    };
    let old = |who: &'static str, id: i64, over: i64| {
        w.h.db
            .write("old", LONG, move |tx| {
                tx.run(
                    "INSERT INTO runs (id, repository, account, token, attempt, agent, branch, origin, minutes, wish, asked, line)
                     VALUES (?1, 1, (SELECT id FROM accounts WHERE name = ?2), 1, ?1, 'claude', 'agent/x', 'main', 60, '{}', 1, 1)",
                    (id, who),
                )?;
                tx.run("INSERT INTO run_notes (run, at, text, bytes) VALUES (?1, 0, 'x', 1)", [id])?;
                tx.run("UPDATE runs SET over = ?2, wish = NULL WHERE id = ?1", (id, over))
            })
            .unwrap();
    };
    let now = sc_host::clock::now_ms();
    old("bob", 100, now);
    for i in 101..=150 {
        old("ada", i, now);
    }
    assert_eq!(of(101), 1);
    w.start("two").await;
    assert_eq!((of(101), of(102), of(150), of(100)), (0, 1, 1, 1));
    assert_eq!(of(o.run), 2, "one that goes on keeps its own");
    // And none stays for ever. The host looks once an hour, first when it starts.
    const DAY: i64 = 24 * 3600 * 1000;
    old("bob", 201, now - 31 * DAY);
    old("bob", 202, now - 29 * DAY);
    let (tmp, _) = w.h.end().await;
    let there = opened(&tmp);
    let soon = |s: &mut Settings| s.reload = Duration::from_millis(50);
    let h = serve(tmp, "localhost", there, soon).await.unwrap();
    let left = || {
        let all = |v: &sc_host::db::View<'_>| {
            v.all("SELECT run FROM run_notes WHERE run > 200", (), |r| {
                r.get::<_, i64>(0)
            })
        };
        h.db.read("notes", all).unwrap()
    };
    let until = Instant::now() + LONG;
    while left().contains(&201) {
        assert!(Instant::now() < until, "it stays");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(left(), [202]);
    h.end().await;
}
