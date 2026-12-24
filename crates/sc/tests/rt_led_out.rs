//! Who can write only in the project (an agent whose sandbox ends there)
//! makes `sc`, which runs with all the person's rights, write outside it or
//! run a program. From the review of the agents part.
#![cfg(unix)]

mod common;
use common::hub::{Hub, put};
use common::{ok, text};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

fn game(hub: &Hub) -> PathBuf {
    let d = hub.sc_repo("game");
    put(&d, &[("src/main.rs", b"fn main() {}\n")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "start"]));
    d
}

fn tip(hub: &Hub, d: &Path, b: &str) -> Value {
    let o = hub.net.sc(d).args(["log", b, "--json"]).output().unwrap();
    serde_json::from_slice::<Value>(&o.stdout).map_or(Value::Null, |v| v[0].clone())
}

fn refused(c: &mut Command) -> String {
    let o = c.output().unwrap();
    let said = format!("{:?}", text(&o));
    assert!(!o.status.success(), "{said}");
    said
}

/// A merge state that `sc merge` did not write: a commit ran the project's
/// checks for it, so any program, for the person and for an agent.
#[test]
fn t221_a_planted_merge_runs_nothing() {
    let hub = Hub::start();
    let d = game(&hub);
    put(
        &d,
        &[
            ("check.sh", b"exit 0\n"),
            (".sc-governance", b"check tests sh check.sh\n"),
        ],
    );
    ok(hub.net.sc(&d).args(["commit", "-m", "checks"]));
    let head = tip(&hub, &d, "main")["id"].as_str().unwrap().to_string();
    let proof = hub.net.dir.path().join("ran");
    let state = json!({
        "theirs": head, "branch": "x", "needs_checks": true,
        "conflicts": [{
            "path": "check.sh", "kind": "text", "ours_by": [], "theirs_by": [], "hint": "",
        }],
    })
    .to_string();
    let planted = || {
        put(
            &d,
            &[
                (
                    "check.sh",
                    format!("id > '{}'\n", proof.display()).as_bytes(),
                ),
                (".sc/local/merge.json", state.as_bytes()),
            ],
        );
    };
    for who in [&[][..], &["--agent", "codex"]] {
        planted();
        let said = refused(hub.net.sc(&d).args(who).args(["commit", "-m", "x"]));
        assert!(said.contains("not as `sc merge` left it"), "{said}");
        // Settling a file in it does not make it a real one.
        let said = refused(
            hub.net
                .sc(&d)
                .args(who)
                .args(["resolve", "check.sh", "--take", "ours"]),
        );
        assert!(said.contains("not as `sc merge` left it"), "{said}");
        refused(hub.net.sc(&d).args(who).args(["commit", "-m", "x"]));
        assert!(!proof.exists(), "check.sh ran");
    }
    // As it says: the file goes, and all is as before.
    fs::remove_file(d.join(".sc/local/merge.json")).unwrap();
    ok(hub.net.sc(&d).args(["commit", "-m", "x"]));
    assert!(!proof.exists());
}

/// A real merge whose state was changed: to skip the checks, or to claim an
/// approval. One that nobody touched commits, also after settling a file.
#[test]
fn t221_a_real_merge_is_taken_only_as_it_was_left() {
    let hub = Hub::start();
    let d = game(&hub);
    let sc = |a: &[&str]| hub.net.sc(&d).args(a).output().unwrap();
    let all = |a: &[&str]| {
        let o = sc(a);
        assert!(o.status.success(), "{a:?} {:?}", text(&o));
    };
    put(
        &d,
        &[
            (
                ".sc-governance",
                b"protect branch main\ncheck tests grep -q three a.txt\n",
            ),
            ("a.txt", b"one\n"),
        ],
    );
    all(&["commit", "-m", "one"]);
    all(&["branch", "other"]);
    all(&["switch", "other"]);
    put(&d, &[("a.txt", b"two\n"), ("b.txt", b"b\n")]);
    all(&["commit", "-m", "two"]);
    all(&["switch", "main"]);
    all(&["branch", "mine"]);
    all(&["switch", "mine"]);
    put(&d, &[("a.txt", b"mine\n")]);
    all(&["commit", "-m", "mine"]);
    let o = sc(&["merge", "other"]);
    assert!(text(&o).0.contains("1 conflict"), "{:?}", text(&o));
    let at = d.join(".sc/local/merge.json");
    let good = fs::read_to_string(&at).unwrap();
    all(&["resolve", "a.txt", "--take", "theirs"]);
    let settled = fs::read_to_string(&at).unwrap();
    assert_ne!(good, settled);

    let mut forged: Value = serde_json::from_str(&settled).unwrap();
    forged["freeze_override"] = json!(true);
    fs::write(&at, forged.to_string()).unwrap();
    refused(hub.net.sc(&d).args(["commit", "-m", "merged"]));
    fs::write(&at, settled).unwrap();
    all(&["commit", "-m", "merged"]);
    assert!(!at.exists());
    assert_eq!(fs::read_to_string(d.join("a.txt")).unwrap(), "two\n");
}

/// Links that are simply there: what `sc` adds to its journal went into the
/// file that one led to, such as the person's shell settings.
#[test]
fn t220_links_in_the_projects_own_folder_lead_nowhere() {
    for at in [
        ".sc/journal.jsonl",
        ".sc/local",
        ".sc/objects",
        ".sc/checks",
        ".sc/approvals",
        ".sc",
    ] {
        let hub = Hub::start();
        let d = game(&hub);
        let out = hub.net.dir.path().join("outside");
        fs::create_dir(&out).unwrap();
        let at = d.join(at);
        let mine = out.join("mine");
        if at.is_dir() {
            // With all it needs, so that only the link is in the way.
            assert!(
                Command::new("cp")
                    .arg("-r")
                    .args([&at, &mine])
                    .status()
                    .unwrap()
                    .success()
            );
            fs::remove_dir_all(&at).unwrap();
        } else {
            let was = fs::read(&at).unwrap_or_default();
            let _ = fs::remove_file(&at);
            fs::write(&mine, was).unwrap();
        }
        symlink(&mine, &at).unwrap();
        let before = listing(&out);
        put(&d, &[("new.txt", b"$(evil)\n")]);
        let o = hub
            .net
            .sc(&d)
            .args(["commit", "-m", "$(evil)"])
            .output()
            .unwrap();
        let after = listing(&out);
        assert_eq!(before, after, "{} {:?}", at.display(), text(&o));
        // Where it only keeps what it can do without, it goes on.
        let name = at.file_name().unwrap().to_str().unwrap();
        if ["journal.jsonl", "objects", ".sc"].contains(&name) {
            assert!(text(&o).1.contains("is a symlink"), "{:?}", text(&o));
        }
    }
}

/// The same for the files of the landing queue, in the shared repository.
#[test]
fn t220_links_in_the_queues_folder_lead_nowhere() {
    for name in [
        "queue",
        "queue/log.jsonl",
        "queue/state.json",
        "locks.jsonl",
    ] {
        let hub = Hub::start();
        let d = game(&hub);
        let top = hub.net.dir.path().to_path_buf();
        let shared = top.join("shared");
        put(&d, &[(".sc-governance", b"check tests true\n")]);
        ok(hub.net.sc(&d).args(["commit", "-m", "a check"]));
        ok(hub.net.sc(&top).args(["init", "--bare"]).arg(&shared));
        ok(hub.net.sc(&d).args(["remote"]).arg(&shared));
        ok(hub.net.sc(&d).args(["push"]));
        let begin = |b: &str| {
            ok(hub.net.sc(&d).args(["switch", "main"]));
            ok(hub.net.sc(&d).args(["switch", "-c", b]));
            put(&d, &[(b, b"x\n")]);
            ok(hub.net.sc(&d).args(["commit", "-m", b]));
        };
        begin("one");
        ok(hub.net.sc(&d).args(["queue", "add"]));
        ok(hub.net.sc(&d).args(["lock", "a.txt"]));
        begin("two");
        let out = top.join("outside");
        fs::create_dir(&out).unwrap();
        let (at, mine) = (shared.join(".sc").join(name), out.join("mine"));
        fs::rename(&at, &mine).unwrap();
        symlink(&mine, &at).unwrap();
        let before = listing(&out);
        for a in [&["queue", "add"][..], &["lock", "b.txt"]] {
            let _ = hub.net.sc(&d).args(a).output().unwrap();
        }
        assert_eq!(before, listing(&out), "{name}");
    }
}

/// The same for every file that a merge writes, in `.sc` and beside it.
#[test]
fn t220_a_link_in_place_of_a_file_is_replaced_not_followed() {
    let hub = Hub::start();
    let first = game(&hub);
    let all = |d: &Path, a: &[&str]| ok(hub.net.sc(d).args(a));
    for (b, t) in [("other", "theirs\n"), ("main", "mine\n")] {
        if b == "other" {
            all(&first, &["branch", b]);
        }
        all(&first, &["switch", b]);
        put(&first, &[("a.txt", t.as_bytes()), ("src/b.txt", b"b\n")]);
        all(&first, &["commit", "-m", b]);
    }
    let top = hub.net.dir.path();
    let copy = |to: &Path| {
        let c = Command::new("cp").arg("-r").args([&first, to]).status();
        assert!(c.unwrap().success());
    };
    // What there is after such a merge, but for what never changes.
    let seen = top.join("seen");
    copy(&seen);
    let steps = |d: &Path| {
        let merge = hub.net.sc(d).args(["merge", "other"]).output().unwrap();
        let settle = ["resolve", "a.txt", "--take", "theirs"];
        let settle = hub.net.sc(d).args(settle).output().unwrap();
        (merge.status.code(), settle.status.success())
    };
    assert_eq!(steps(&seen), (Some(1), true));
    let files: Vec<_> = listing(&seen)
        .into_iter()
        .map(|(p, _)| p.strip_prefix(&seen).unwrap().to_path_buf())
        .filter(|p| !p.starts_with(".sc/objects") && !p.ends_with("config.json"))
        .collect();
    assert!(files.contains(&".sc/local/merge.json".into()), "{files:?}");
    let out = top.join("outside");
    fs::create_dir(&out).unwrap();
    for (i, f) in files.iter().enumerate() {
        let d = top.join(format!("copy{i}"));
        copy(&d);
        let mine = out.join(i.to_string());
        fs::write(&mine, fs::read(d.join(f)).unwrap_or_default()).unwrap();
        let _ = fs::remove_file(d.join(f));
        symlink(&mine, d.join(f)).unwrap();
        let before = listing(&out);
        let how = steps(&d);
        assert_eq!(before, listing(&out), "{f:?} {how:?}");
    }
}

/// Every file below `d` and what is in it.
fn listing(d: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = vec![];
    let mut dirs = vec![d.to_path_buf()];
    while let Some(x) = dirs.pop() {
        for e in fs::read_dir(x).unwrap().flatten() {
            if e.file_type().unwrap().is_dir() {
                dirs.push(e.path());
            } else {
                out.push((e.path(), fs::read(e.path()).unwrap_or_default()));
            }
        }
    }
    out.sort();
    out
}

/// A folder of the project becomes a link while `sc` writes in it.
#[cfg(target_os = "linux")]
#[test]
fn t220_a_folder_swapped_for_a_link_leads_nowhere() {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    use std::time::{Duration, Instant};
    let hub = Hub::start();
    let d = game(&hub);
    let files: Vec<(String, &[u8])> = (0..60)
        .map(|i| (format!("x/f{i:03}.desktop"), &b"[Desktop Entry]\n"[..]))
        .collect();
    let files: Vec<(&str, &[u8])> = files.iter().map(|(a, b)| (&**a, *b)).collect();
    hub.repo("ann/lib", &files);
    hub.publish("ann/lib");
    // The same files on a branch, to switch to. One is there before.
    put(&d, &[("x/keep.txt", b"k")]);
    ok(hub.net.sc(&d).args(["commit", "-m", "keep"]));
    ok(hub.net.sc(&d).args(["branch", "many"]));
    ok(hub.net.sc(&d).args(["switch", "many"]));
    put(&d, &files);
    ok(hub.net.sc(&d).args(["commit", "-m", "many"]));
    ok(hub.net.sc(&d).args(["switch", "main"]));
    let out = hub.net.dir.path().join("autostart");
    fs::create_dir(&out).unwrap();

    // As it is now, for every try.
    let (as_is, d) = (d, hub.net.dir.path().join("try"));
    // A try in which nothing was swapped shows nothing. On a busy machine the
    // folder of a get can come and the command end before the swapper has its
    // turn: such a try is done again, and never counts.
    let (mut i, mut idle) = (0u64, 0);
    while i < 24 {
        let _ = fs::remove_dir_all(&d);
        let cp = Command::new("cp").arg("-r").args([&as_is, &d]).status();
        assert!(cp.unwrap().success());
        let (dir, how) = if i % 2 == 0 {
            ("in/x", &["github", "get", "ann/lib", "in"][..])
        } else {
            // A folder that is there already: files go in one by one.
            ("x", &["switch", "many"][..])
        };
        let (dir, link) = (d.join(dir), d.join("l"));
        symlink(&out, &link).unwrap();
        let (a, b) = (dir.clone(), link.clone());
        // A link for a moment, now and then, until the command is done: most
        // looks meet the folder, and some write meets the link.
        let done = Arc::new(AtomicBool::new(false));
        let swaps = Arc::new(AtomicU64::new(0));
        let (over, n) = (done.clone(), swaps.clone());
        let swap = std::thread::spawn(move || {
            while !over.load(Relaxed) {
                if renameat_with(CWD, &a, CWD, &b, RenameFlags::EXCHANGE).is_ok() {
                    n.fetch_add(1, Relaxed);
                }
                let link = fs::symlink_metadata(&a).is_ok_and(|m| m.is_symlink());
                let t = Instant::now();
                while t.elapsed() < Duration::from_micros(if link { 40 } else { 300 }) {
                    std::hint::spin_loop();
                }
            }
        });
        // Where the folder is there already, the swapping goes on first.
        while dir.exists() && swaps.load(Relaxed) == 0 {
            assert!(!swap.is_finished(), "the swapper stopped: {how:?}");
            std::thread::yield_now();
        }
        let before = swaps.load(Relaxed);
        let o = hub.net.sc(&d).args(how).output().unwrap();
        done.store(true, Relaxed);
        swap.join().unwrap();
        assert_eq!(listing(&out), [], "try {i}, {how:?}: {:?}", text(&o));
        if swaps.load(Relaxed) == before {
            idle += 1;
            assert!(idle < 100, "no swap: {how:?} {:?}", text(&o));
            continue;
        }
        i += 1;
    }
}

/// Git's copy of what a pull brought, and every temporary folder git works
/// in, are out of reach of who writes in the project or the system's
/// temporary folder: their settings can name a program to run.
#[test]
fn t221_git_works_where_only_the_person_writes() {
    let hub = Hub::start();
    hub.repo("ann/lib", &[("a.rs", b"a")]);
    let top = hub.net.dir.path().to_path_buf();
    let tmp = top.join("system-tmp");
    fs::create_dir(&tmp).unwrap();
    // Changes also when something in it came and went.
    let stamp = || fs::metadata(&tmp).unwrap().modified().unwrap();
    let untouched = stamp();
    let old = top.join("copy/.sc/local/github.git");
    let sc = |d: &Path, a: &[&str]| ok(hub.net.sc(d).env("TMPDIR", &tmp).args(a));
    sc(&top, &["github", "clone", "ann/lib", "copy"]);
    // One from before, with settings somebody left there.
    put(
        &old,
        &[("config", b"[core]\n\talternateRefsCommand = touch x\n")],
    );
    sc(&top.join("copy"), &["github", "pull"]);
    assert!(!old.exists());
    assert!(hub.kept().is_some());
    assert_eq!(stamp(), untouched, "something was in the system's folder");
    // The copy of a project that is gone goes too.
    fs::remove_dir_all(top.join("copy")).unwrap();
    sc(&top, &["github", "clone", "ann/lib", "other"]);
    let all = fs::read_dir(hub.net.home().join("kept")).unwrap().count();
    assert_eq!(all, 2, "one copy and its list");
}

/// The same for reading: a folder that becomes a link once its files were
/// listed has files from elsewhere committed, or shown to the agent.
#[cfg(target_os = "linux")]
#[test]
fn t223_a_folder_swapped_for_a_link_is_not_read_through() {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    let hub = Hub::start();
    let first = game(&hub);
    let top = hub.net.dir.path();
    let out = top.join("theirs");
    fs::create_dir(&out).unwrap();
    for i in 0..300 {
        put(&first, &[(&format!("in/{i}.txt"), b"mine\n")]);
        fs::write(out.join(format!("{i}.txt")), "SECRET\n").unwrap();
    }
    let holds = |d: &Path| {
        let all = listing(&d.join(".sc/objects"));
        all.iter()
            .any(|(_, t)| t.windows(6).any(|w| w == b"SECRET"))
    };
    // How long it takes undisturbed, to swap all through it.
    let mut took = std::time::Duration::ZERO;
    for i in 0..24u32 {
        let d = top.join(format!("c{i}"));
        let c = Command::new("cp").arg("-r").args([&first, &d]).status();
        assert!(c.unwrap().success());
        symlink(&out, d.join("link")).unwrap();
        let how: &[&str] = match i % 2 {
            0 => &["diff"],
            _ => &["commit", "-m", "x"],
        };
        let start = std::time::Instant::now();
        let mut c = hub.net.sc(&d);
        c.args(how).stdout(std::process::Stdio::piped());
        let child = c.stderr(std::process::Stdio::piped()).spawn().unwrap();
        if i > 1 {
            std::thread::sleep(took * i / 24);
            let _ = renameat_with(
                CWD,
                d.join("in"),
                CWD,
                d.join("link"),
                RenameFlags::EXCHANGE,
            );
        }
        let o = child.wait_with_output().unwrap();
        if i <= 1 {
            assert!(o.status.success(), "{:?}", text(&o));
            took = took.max(start.elapsed());
        }
        assert!(
            !text(&o).0.contains("SECRET") && !holds(&d),
            "try {i} {how:?}"
        );
        fs::remove_dir_all(&d).unwrap();
    }
}
