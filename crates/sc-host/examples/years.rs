//! What a host does with a repository as it is after years of work: how long
//! each step takes, and where one stops. `TMPDIR=<disk> cargo run --release
//! -p sc-host --example years -- [commits] [branches] [files] [locks]
//! [0: without check results]`.
//!
//! The history is written straight into the hosted repository, one check
//! result for each commit, as the lander leaves them. Docs: docs/host.md,
//! "How large a repository may get".

#[path = "../tests/hosted/mod.rs"]
mod hosted;
#[path = "../tests/hosted/years.rs"]
mod years;

use hosted::*;
use sc::remote::Remote;
use sc::repo::{By, CommitOpts, Repo};
use sc_host::accounts::{self, Permission::*};
use sc_host::{backup, dir, whole};
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::time::Instant;
use years::*;

fn by(person: &str) -> By {
    By {
        person: Some(person.into()),
        ..By::default()
    }
}

/// The most memory both sides had at once since the last call, where the
/// system tells (Linux).
fn peak() -> String {
    let of = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kb = (of.lines().find_map(|l| l.strip_prefix("VmHWM:")))
        .and_then(|l| l.trim().trim_end_matches(" kB").parse::<u64>().ok());
    let _ = std::fs::write("/proc/self/clear_refs", "5");
    kb.map(|kb| format!("{:>6} MB", kb / 1024))
        .unwrap_or_default()
}

fn timed<T, E: Debug>(what: &str, f: impl FnOnce() -> Result<T, E>) -> Option<T> {
    peak();
    let t = Instant::now();
    let done = f();
    let took = t.elapsed().as_secs_f64();
    match done {
        Ok(v) => {
            println!("{what:<44} {took:>8.2} s {}", peak());
            Some(v)
        }
        Err(e) => {
            let e: String = format!("{e:?}").chars().take(300).collect();
            println!("{what:<44} {took:>8.2} s  STOPS: {e}");
            None
        }
    }
}

fn change(r: &Repo, file: &str, text: &str, who: &str) -> String {
    std::fs::write(r.root().join(file), text).unwrap();
    let o = CommitOpts {
        message: text.into(),
        by: by(who),
        allow_exposure: false,
        skip_private: false,
    };
    r.commit(&o, None).unwrap().id
}

fn main() {
    let n: Vec<usize> = (std::env::args().skip(1))
        .map(|a| a.parse().expect("a number"))
        .collect();
    let of = |i: usize, usual: usize| n.get(i).copied().unwrap_or(usual);
    let (commits, branches) = (of(0, 20_000), of(1, 5_000));
    let (files, locks) = (of(2, 50_000), of(3, 5_000));
    let checked = of(4, 1) == 1;
    println!("{commits} commits, {branches} branches, {files} files, {locks} locks");

    let rt = tokio::runtime::Runtime::new().unwrap();
    let h = rt.block_on(start(|_| {}));
    h.db.write("more", LONG, |tx| {
        accounts::set_grant(tx, "bob", "game", Some(Push))
    })
    .unwrap();
    let tmp = std::fs::canonicalize(h.tmp.path()).unwrap();
    let hosted = Repo::open(&data(&h.tmp).join("repositories/1")).unwrap();
    let main = timed("(making it)", || {
        Ok::<_, ()>(history(&hosted, commits, branches, files, checked))
    })
    .unwrap();
    let hosted = Repo::open(hosted.root()).unwrap();
    let (ada, bob) = (h.token("ada").1, h.token("bob").1);
    let url = format!("sc://localhost:{}/game", h.at.port);
    let far = |token: &str| Remote::new(&url, h.at.ca.clone(), token).unwrap();
    let paths: Vec<String> = (0..locks)
        .map(|n| format!("part{:03}/d00/art-{n}.bin", n % 30))
        .collect();
    timed("take the locks, 1000 at a time", || {
        paths
            .chunks(1000)
            .try_for_each(|c| hosted.take_locks(c, "at work", &by("ada")).map(|_| ()))
    });

    // What was locked and let go in all that time.
    let some: Vec<String> = (0..1000).map(|n| format!("art/{n}.psd")).collect();
    timed("lock and unlock 1000 files, many times", || {
        (0..commits / 400).try_for_each(|_| {
            hosted.take_locks(&some, "at work", &by("ada"))?;
            hosted.unlock_files(&some, &by("ada"), None).map(|_| ())
        })
    });

    let c = timed("clone", || {
        far(&ada).clone_to(&url, &tmp.join("c"), &by("ada"), None)
    });
    let Some((c, _)) = c else { return };
    change(&c, "part000/d00/f00.rs", "small\n", "ada");
    timed("push one commit", || far(&ada).push(&c, "main"));
    let last = c.head().unwrap().unwrap();
    timed("pull nothing", || {
        far(&ada).pull(&c, "main", false, &by("ada"), None)
    });

    // Someone who was away for all but the first hundredth.
    let old = Repo::new_clone(&tmp.join("old"), hosted.id(), "main", &url).unwrap();
    set_refs(&old, &BTreeMap::new());
    let first = main[commits / 100].clone();
    let early = timed("(someone who was away)", || {
        copy_history(&hosted, &old, &first);
        Ok::<_, ()>(())
    });
    early.unwrap();
    let old = Repo::open(old.root()).unwrap();
    old.switch("main", None, false, &by("bob")).unwrap();
    timed("pull after a long time", || {
        far(&bob).pull(&old, "main", false, &by("bob"), None)
    });

    // And someone who worked without a network.
    old.switch("offline", None, true, &by("bob")).unwrap();
    let many = (commits / 10).max(1);
    offline(&old, "offline", many, checked);
    let old = Repo::open(old.root()).unwrap();
    timed(&format!("push {many} commits made offline"), || {
        far(&bob).push(&old, "offline")
    });
    timed("land them", || far(&bob).land(&old, "offline", "main"));

    // The lander's first copy, and after one branch moved.
    timed("put a branch in line", || {
        far(&ada).pull(&c, "main", false, &by("ada"), None)?;
        c.switch("one-more", None, true, &by("ada")).unwrap();
        change(&c, "part000/d00/f01.rs", "one more\n", "ada");
        far(&ada).push(&c, "one-more")?;
        far(&ada).queue_add(&c, "one-more", "main", "")
    });
    use sc::repo::Far;
    let copy = Repo::lander_copy(&tmp.join("lander"), hosted.id(), &url).unwrap();
    let landing = sc::remote::Landing::new(far(&bob), "l".into(), None);
    timed("the lander's first copy", || landing.refresh(&copy));
    timed("the lander asks again", || landing.refresh(&copy));
    change(&c, "part000/d00/f02.rs", "and more\n", "ada");
    far(&ada).push(&c, "one-more").unwrap();
    timed("the lander, after a push", || landing.refresh(&copy));

    timed("all locks", || far(&bob).locks(&old));
    timed("the log of locks", || far(&bob).lock_log());
    timed("evidence of the last 100", || {
        let since = 1_600_000_000 + commits.saturating_sub(100) as u64 * 60;
        hosted.evidence("main", since, None)
    });

    let (at, back) = (tmp.join("copy"), tmp.join("back"));
    std::fs::create_dir(&at).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let kept = backup::Keep::default();
    let d = dir::DataDir::for_command(&data(&h.tmp)).unwrap();
    let made = timed("first backup", || whole::backup(&d, &at, kept, true));
    timed("next backup", || whole::backup(&d, &at, kept, false));
    if let Some(m) = made {
        println!("  {} problems {:?}", m.problems.len(), m.problems.first());
    }
    timed("restore", || whole::restore(&back, &at, None, true));
    println!("(main was at {})", &last[..12]);
    rt.block_on(h.end());
}
