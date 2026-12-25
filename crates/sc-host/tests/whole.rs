//! The host's machine is gone, and another one goes on from its backup.

mod hosted;
#[path = "hosted/programs.rs"]
mod programs;

use programs::*;
use std::path::Path;
use std::time::{Duration, Instant};

/// ada at her desk, with a private file and one that everyone reads.
fn started(w: &World) -> Computer {
    let ada = w.computer("ada-desk");
    ada.joined(&w.invite("ada"));
    ada.sc(&["private", "setup", "--no-recovery"]);
    std::fs::create_dir(ada.home.join("game")).unwrap();
    ada.sc(&["init", "game"]);
    ada.write(".sc-visibility", "public **\nprivate design/**\n");
    ada.sc(&["remote", "sc://studio/game"]);
    ada.write("design/plan.txt", "the plan");
    ada.work("a.txt");
    ada
}

fn to(w: &World) -> String {
    w.root.join("disk").to_string_lossy().into()
}

/// The machine and all that was on it are gone.
fn lost(w: &mut World) {
    w.stop();
    std::fs::rename(w.root.join("data"), w.root.join("lost")).unwrap();
}

#[test]
fn t359_a_studio_goes_on_when_its_host_is_lost() {
    let mut w = studio();
    let ada = started(&w);
    let to = to(&w);
    let said = w.host(&["backup", "--to", &to]);
    assert!(said.contains("1 repository,") && said.contains("the disk that has the data"));
    assert!(w.host(&["db", "status"]).contains("elsewhere: 0 h old"));
    ada.work("after.txt");
    lost(&mut w);

    let said = w.host(&["restore", "--from", &to, "--check"]);
    assert!(said.contains("can be restored"), "{said}");
    assert!(!w.root.join("data").exists());
    // Nobody can tell whom ada's rights were taken from since.
    let said = w.host(&["restore", "--from", &to]);
    assert!(
        said.contains("0 tokens work") && said.contains("sc-host invite"),
        "{said}"
    );
    w.run();
    assert!(!ada.attempt(&["pull"]).status.success());
    w.host(&["account", "on", "ada"]);
    w.host(&["grant", "ada", "game", "admin"]);
    ada.joined(&w.invite("ada"));

    // What was pushed after the backup comes back from her clone.
    ada.work("later.txt");
    let home = w.computer("ada-home");
    home.joined(&w.invite("ada"));
    home.sc(&["clone", "sc://studio/game", "game"]);
    for f in ["a.txt", "after.txt", "later.txt"] {
        assert!(home.has(f), "{f}");
    }
    // And the private file, still sealed for her key alone.
    let hosted = w.root.join("data/repositories/1");
    let sealed = sc::repo::Repo::open(&hosted).unwrap();
    assert!(sealed.branches().unwrap().contains_key(sc::repo::SEALED));
    assert!(sealed.fsck().unwrap().is_empty());
}

#[test]
fn t359_with_keep_tokens_nobody_notices() {
    let mut w = studio();
    let ada = started(&w);
    let to = to(&w);
    w.host(&["backup", "--to", &to]);
    lost(&mut w);
    let list = w.host(&["restore", "--from", &to, "--list"]);
    let time = list.trim().split('-').next().unwrap();
    w.host(&["restore", "--from", &to, "--at", time, "--keep-tokens"]);
    let again = w.try_host(&["restore", "--from", &to]);
    assert_eq!(again.status.code(), Some(2), "{}", text(&again));
    w.run();
    ada.work("b.txt");
    ada.sc(&["pull"]);
}

fn newest(place: &Path) -> Option<String> {
    let all = std::fs::read_dir(place.join("moments")).ok()?;
    all.filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned()))
        .filter(|n| !n.starts_with('.'))
        .max()
}

#[test]
fn t359_a_running_host_backs_itself_up() {
    let mut w = World::new();
    let at = format!("127.0.0.1:{}", w.port);
    w.host(&["setup", "--name", "studio", "--at", &at]);
    let to = to(&w);
    w.more = vec![("SC_HOST_BACKUP_TO", to.clone())];
    w.run();
    let end = Instant::now() + Duration::from_secs(60);
    while newest(Path::new(&to)).is_none() {
        assert!(Instant::now() < end, "no backup came");
        std::thread::sleep(Duration::from_millis(20));
    }
    // By hand to the same place.
    w.host(&["backup"]);
    w.host(&["restore", "--from", &to, "--check"]);
    w.stop();
    w.more = vec![("SC_HOST_BACKUP_HOURS", "0".into())];
    assert_eq!(w.try_host(&["run"]).status.code(), Some(2));
}

/// A system gives a program a number of files that it may have open, often
/// 1024, and a repository has a file for each commit that was checked.
#[cfg(unix)]
#[test]
fn t394_a_repository_with_more_checked_commits_than_open_files_is_backed_up() {
    let mut w = studio();
    let _ada = started(&w);
    let to = to(&w);
    let checks = w.root.join("data/repositories/1/.sc/checks");
    std::fs::create_dir_all(&checks).unwrap();
    for n in 0..700 {
        let commit = blake3::hash(format!("{n}").as_bytes()).to_hex();
        std::fs::write(checks.join(format!("{commit}.jsonl")), format!("{n}\n")).unwrap();
    }
    let few = |args: &[&str]| {
        let c = w.host_command();
        let mut sh = std::process::Command::new("sh");
        sh.args(["-c", "ulimit -n 400 && exec \"$@\"", "sh"]);
        sh.arg(c.get_program()).args(c.get_args()).args(args);
        for (k, v) in c.get_envs() {
            match v {
                Some(v) => sh.env(k, v),
                None => sh.env_remove(k),
            };
        }
        let o = sh.output().unwrap();
        assert!(o.status.success(), "{}", text(&o));
    };
    few(&["backup", "--to", &to]);
    few(&["restore", "--from", &to, "--check"]);
    lost(&mut w);
    w.host(&["restore", "--from", &to]);
    assert_eq!(std::fs::read_dir(&checks).unwrap().count(), 700);
}

/// Rounds: a few in CI; `SC_HOST_KILLS=60` for a long run.
#[test]
fn t359_backups_killed_while_people_push_leave_only_good_ones() {
    let w = studio();
    let ada = started(&w);
    let to = to(&w);
    let rounds: u64 = std::env::var("SC_HOST_KILLS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(4);
    let mut unfinished = 0;
    for n in 0..rounds {
        std::thread::scope(|s| {
            s.spawn(|| ada.work(&format!("{n}.txt")));
            let mut b = w
                .host_command()
                .args(["backup", "--to", &to])
                .spawn()
                .unwrap();
            // Longer each time, from the start to past the end.
            std::thread::sleep(Duration::from_millis(7 * n * 60 / rounds));
            let _ = b.kill();
            unfinished += u32::from(!b.wait().unwrap().success());
        });
        if newest(Path::new(&to)).is_some() {
            w.host(&["restore", "--from", &to, "--check"]);
        }
        // One that is let run has everything that was pushed before it.
        if n % 2 == 1 {
            w.host(&["backup", "--to", &to]);
            let back = w.root.join(format!("back-{n}"));
            let mut c = w.host_command();
            c.env("SC_HOST_DATA", &back);
            let o = c
                .args(["restore", "--from", &to, "--keep-tokens"])
                .output()
                .unwrap();
            assert!(o.status.success(), "{}", text(&o));
            let tip = |data: &Path| {
                let r = sc::repo::Repo::open(&data.join("repositories/1")).unwrap();
                r.branches().unwrap()
            };
            assert_eq!(tip(&back), tip(&w.root.join("data")));
        }
    }
    assert!(unfinished > 0, "none was killed");
}

/// Somebody works in one repository for longer than a backup waits.
#[test]
fn t359_a_repository_that_is_busy_does_not_end_the_backup() {
    let w = studio();
    let ada = started(&w);
    let to = to(&w);
    ada.work("b.txt");
    let lock = w.root.join("data/repositories/1/.sc/lock");
    let held = sc::lockfile::lock(&lock, Duration::from_secs(9)).unwrap();
    let mut c = w.host_command();
    c.env("SC_LOCK_WAIT", "1").args(["backup", "--to", &to]);
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("repository 1 could not be copied"));
    assert!(newest(Path::new(&to)).is_some(), "the rest is there");
    drop(held);
    w.host(&["backup", "--to", &to]);
}

/// The disk for backups stops to answer. Whoever waits for it then can be
/// ended by nobody, so it must be another program than the host.
#[cfg(target_os = "linux")]
#[test]
fn t378_a_host_touches_the_backups_disk_only_through_another_program() {
    /// What a process has open below `at`.
    fn open(pid: u32, at: &Path) -> usize {
        let all = std::fs::read_dir(format!("/proc/{pid}/fd")).into_iter();
        all.flatten()
            .filter_map(|f| std::fs::read_link(f.ok()?.path()).ok())
            .filter(|f| f.starts_with(at))
            .count()
    }
    fn begun_by(pid: u32) -> Option<u32> {
        let tasks = std::fs::read_dir(format!("/proc/{pid}/task")).ok()?;
        tasks.flatten().find_map(|t| {
            let all = std::fs::read_to_string(t.path().join("children")).ok()?;
            all.split_whitespace().next()?.parse().ok()
        })
    }
    fn signal(what: &str, pid: u32) {
        let mut c = std::process::Command::new("kill");
        let done = c.args([what, &pid.to_string()]).status().unwrap();
        assert!(done.success());
    }
    let mut w = studio();
    let ada = started(&w);
    w.stop();
    let disk = w.root.join("disk");
    let host = w.root.join("data/repositories/1/.sc/lock");
    // It waits here, with its files on the disk open, for as long as we like.
    let held = sc::lockfile::lock(&host, Duration::from_secs(9)).unwrap();
    w.more = vec![
        ("SC_HOST_BACKUP_TO", to(&w)),
        ("SC_LOCK_WAIT", "600".into()),
    ];
    w.run();
    let me = w.host.as_ref().unwrap().id();
    let end = Instant::now() + Duration::from_secs(60);
    let other = loop {
        if let Some(p) = begun_by(me).filter(|p| open(*p, &disk) > 0) {
            break p;
        }
        assert_eq!(open(me, &disk), 0, "the host itself touches that disk");
        assert!(Instant::now() < end, "no other program makes the backup");
        std::thread::sleep(Duration::from_millis(5));
    };
    signal("-STOP", other);
    drop(held);
    // Work goes on, the host stops at once, and starts again.
    ada.work("meanwhile.txt");
    let end = Instant::now() + Duration::from_secs(20);
    signal("-TERM", me);
    let old = w.host.as_mut().unwrap();
    while old.try_wait().unwrap().is_none() {
        assert!(Instant::now() < end, "it waits for its backup");
        std::thread::sleep(Duration::from_millis(20));
    }
    w.run();
    ada.work("after.txt");
    let end = Instant::now() + Duration::from_secs(60);
    while newest(&disk).is_none() {
        assert!(Instant::now() < end, "no backup came");
        std::thread::sleep(Duration::from_millis(20));
    }
}
