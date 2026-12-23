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
fn t259_a_studio_goes_on_when_its_host_is_lost() {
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
fn t259_with_keep_tokens_nobody_notices() {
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
fn t259_a_running_host_backs_itself_up() {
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

/// Rounds: a few in CI; `SC_HOST_KILLS=60` for a long run.
#[test]
fn t259_backups_killed_while_people_push_leave_only_good_ones() {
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
