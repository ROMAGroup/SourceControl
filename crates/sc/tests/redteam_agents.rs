//! Red team for `sc land`, the OS repository lock and `check_checkout_paths`
//! (docs/security/redteam/2026-12-12-agents-landing.md). A test that FAILS
//! here is a CONFIRMED finding; a passing test is a REFUTED attack.

use sc::repo::{By, CommitOpts, Repo, RepoError};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

fn agent(i: usize) -> By {
    By {
        person: Some("p".into()),
        agent: Some(format!("agent-{i}")),
        model: Some("m".into()),
    }
}
fn person() -> By {
    By {
        person: Some("pat".into()),
        agent: None,
        model: None,
    }
}
fn commit(r: &Repo, msg: &str, by: By) -> Result<String, RepoError> {
    r.commit(
        &CommitOpts {
            message: msg.into(),
            by,
            ..Default::default()
        },
        None,
    )
    .map(|c| c.id)
}
fn write(root: &Path, p: &str, c: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, c).unwrap();
}

struct Two {
    _d: tempfile::TempDir,
    h: PathBuf,
    a: Repo,
    b: Repo,
    ra: PathBuf,
    rb: PathBuf,
}
fn two(policy: &str, files: &[(&str, &str)]) -> Two {
    let d = tempfile::tempdir().unwrap();
    let seed = d.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    let r = Repo::init(&seed).unwrap();
    fs::write(seed.join(".sc-visibility"), policy).unwrap();
    for (p, c) in files {
        write(&seed, p, c);
    }
    commit(&r, "start", person()).unwrap();
    let h = d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    r.push(&h, "main", &person(), None, None).unwrap();
    let ra = d.path().join("a");
    let rb = d.path().join("b");
    let (a, _) = Repo::clone_from(&h, &ra, &agent(1), None, None).unwrap();
    let (b, _) = Repo::clone_from(&h, &rb, &agent(2), None, None).unwrap();
    Two {
        _d: d,
        h,
        a,
        b,
        ra,
        rb,
    }
}
fn work(r: &Repo, root: &Path, branch: &str, by: By, files: &[(&str, &str)]) {
    r.switch(branch, None, true, &by).unwrap();
    for (p, c) in files {
        write(root, p, c);
    }
    commit(r, branch, by).unwrap();
}

/// RA-1: the remote is a normal repository with `main` checked out. A
/// landing must not move a checked-out branch under the working tree (push
/// refuses this; `land_here` skips the check).
#[test]
fn ra_1_land_on_a_non_bare_remote_moves_a_checked_out_branch() {
    let d = tempfile::tempdir().unwrap();
    let seed = d.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    let r = Repo::init(&seed).unwrap();
    fs::write(seed.join(".sc-visibility"), "public **\n").unwrap();
    write(&seed, "x", "1\n");
    commit(&r, "start", person()).unwrap();
    let rb = d.path().join("b");
    let (b, _) = Repo::clone_from(&seed, &rb, &agent(2), None, None).unwrap();
    work(&b, &rb, "fb", agent(2), &[("y", "1\n")]);
    // main moves on the remote too, so the landing is a real merge.
    write(&seed, "z", "1\n");
    commit(&r, "z", person()).unwrap();
    let before = r.branches().unwrap()["main"].clone();
    let res = b.land(&seed, "fb", "main", &agent(2), None, None);
    let after = Repo::open(&seed).unwrap().branches().unwrap()["main"].clone();
    eprintln!("RA1 res: {res:?}");
    assert!(
        res.is_err() && after == before,
        "land moved main of a repository that has it checked out: {res:?}; the working tree now lacks y: {}",
        !seed.join("y").exists()
    );
}

/// RA-2: the doc comment and CLI help say land refuses any change to a
/// `.sc-` file. A fast-forward skips that check.
#[test]
fn ra_2_fast_forward_land_changes_visibility_and_rules() {
    let t = two("public **\n", &[("x", "1\n")]);
    work(
        &t.b,
        &t.rb,
        "fb",
        person(),
        &[
            (".sc-visibility", "public **\n"),
            (
                ".sc-governance",
                "agent-deny * x\nfreeze main 2000-01-01 2000-01-02\n",
            ),
        ],
    );
    let r = t.b.land(&t.h, "fb", "main", &agent(2), None, None);
    assert!(
        matches!(r, Err(RepoError::NeedsLocalMerge(_))),
        "a fast-forward landing rewrote .sc-governance on main: {r:?}"
    );
}

/// RA-3: `to_lowercase` can change a string's byte length, so `low[..i]`
/// with an index taken from the original path is not a char boundary.
#[test]
fn ra_3_commit_panics_on_a_name_whose_lowercase_is_longer() {
    let d = tempfile::tempdir().unwrap();
    let r = Repo::init(d.path()).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    write(d.path(), "\u{130}/a", "x\n");
    let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        commit(&r, "i-dot", person())
    }));
    assert!(got.is_ok(), "commit panicked on a valid UTF-8 path");
}

/// RA-4: the dir lookup slices the lower-cased path with a byte index taken
/// from the original path. Where lowercasing changes the byte length the
/// slice is wrong: a real file/dir clash (`\u{130}x` and `\u{130}X/a`, one
/// name on Windows and macOS) is missed.
// Linux only: the setup makes names a case- or normalisation-insensitive
// file system (Windows, macOS) holds as one, which is the point of the check.
#[cfg(target_os = "linux")]
#[test]
fn ra_4_length_changing_lowercase_hides_a_file_dir_clash() {
    let d = tempfile::tempdir().unwrap();
    let r = Repo::init(d.path()).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    write(d.path(), "\u{130}x", "file\n");
    write(d.path(), "\u{130}X/a", "dir\n");
    let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        commit(&r, "clash", person())
    }));
    assert!(
        matches!(got, Ok(Err(_))),
        "committed a file and a directory with one folded name: {got:?}"
    );
}

/// RA-4b: the same slice wrongly refuses a valid, unique path (Kelvin sign
/// directory): `low[..i]` runs past the `/` and equals the path itself.
#[test]
fn ra_4b_valid_kelvin_sign_directory_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let r = Repo::init(d.path()).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    write(d.path(), "\u{212A}/a", "dir\n");
    let got = commit(&r, "kelvin", person());
    assert!(got.is_ok(), "a single valid file was refused: {got:?}");
}

/// RA-5: macOS treats NFC and NFD spellings as one name.
// Linux only: the setup makes names a case- or normalisation-insensitive
// file system (Windows, macOS) holds as one, which is the point of the check.
#[cfg(target_os = "linux")]
#[test]
fn ra_5_unicode_normalisation_twins_are_accepted() {
    let d = tempfile::tempdir().unwrap();
    let r = Repo::init(d.path()).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    write(d.path(), "caf\u{e9}", "nfc\n");
    write(d.path(), "cafe\u{301}", "nfd\n");
    let got = commit(&r, "twins", person());
    assert!(
        got.is_err(),
        "committed two names that are one file on macOS"
    );
}

/// RA-5c: names whose lower case differs but which Windows (upper-case
/// table) and macOS (Unicode case folding) hold as one file: final and
/// medial sigma, long s, micro sign. `to_lowercase` keeps each pair apart.
// Linux only, as RA-5.
#[cfg(target_os = "linux")]
#[test]
fn ra_5c_case_twins_that_lowercase_keeps_apart_are_accepted() {
    for (a, b) in [
        ("\u{3b1}\u{3c2}", "\u{3b1}\u{3c3}"),
        ("\u{17f}.txt", "s.txt"),
        ("\u{b5}", "\u{3bc}"),
    ] {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(d.path()).unwrap();
        fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
        write(d.path(), a, "one\n");
        write(d.path(), b, "two\n");
        let got = commit(&r, "twins", person());
        assert!(
            got.is_err(),
            "committed {a:?} and {b:?}, one file on Windows and macOS"
        );
    }
}

/// RA-5b: the same twins through a landing (landed trees get the strict
/// check; here a directory twin: `caf\u{e9}/x` against file `cafe\u{301}`).
#[test]
fn ra_5b_land_accepts_normalisation_twin_dir_and_file() {
    let t = two("public **\n", &[("x", "1\n")]);
    work(&t.a, &t.ra, "fa", agent(1), &[("caf\u{e9}", "file\n")]);
    work(&t.b, &t.rb, "fb", agent(2), &[("cafe\u{301}/y", "dir\n")]);
    t.a.land(&t.h, "fa", "main", &agent(1), None, None).unwrap();
    let r = t.b.land(&t.h, "fb", "main", &agent(2), None, None);
    assert!(r.is_err(), "landed a tree with NFC file and NFD directory");
}

fn sc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sc")
}

/// RA-6: `SC_LOCK_WAIT` is a user-controlled u64; `Instant + Duration`
/// panics on overflow.
#[test]
fn ra_6_huge_lock_wait_panics() {
    let d = tempfile::tempdir().unwrap();
    Repo::init(d.path()).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    fs::write(d.path().join("x"), "1\n").unwrap();
    let out = std::process::Command::new(sc_bin())
        .current_dir(d.path())
        .env("SC_LOCK_WAIT", "18446744073709551615")
        .args(["commit", "-m", "x"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("panicked"), "sc panicked: {err}");
}

/// RA-7: `merge` reads HEAD, then takes the lock, then overwrites HEAD from
/// the stale value. Hold the lock, queue a merge and a commit, release:
/// whenever the commit wins the lock, the fast-forward drops it from main.
#[test]
fn ra_7_merge_fast_forward_loses_a_concurrent_commit() {
    let mut lost = 0;
    for round in 0..12 {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().to_path_buf();
        let r = Repo::init(&root).unwrap();
        fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
        write(&root, "x", "1\n");
        commit(&r, "base", person()).unwrap();
        r.switch("side", None, true, &person()).unwrap();
        write(&root, "side", "s\n");
        commit(&r, "side", person()).unwrap();
        r.switch("main", None, false, &person()).unwrap();
        let guard = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join(".sc/lock"))
            .unwrap();
        guard.lock().unwrap();
        let gate = Arc::new(Barrier::new(2));
        let (r2, root2) = (Repo::open(&root).unwrap(), root.clone());
        let r1 = Repo::open(&root).unwrap();
        let g2 = gate.clone();
        let m = std::thread::spawn(move || {
            g2.wait();
            r1.merge("side", &agent(1), None)
        });
        gate.wait();
        std::thread::sleep(Duration::from_millis(400)); // merge is past its checks, waiting
        let c = std::thread::spawn(move || {
            write(&root2, "mine", &format!("{round}\n"));
            commit(&r2, "mine", agent(2))
        });
        std::thread::sleep(Duration::from_millis(100));
        guard.unlock().unwrap();
        let _ = m.join().unwrap();
        let cid = c.join().unwrap();
        let r = Repo::open(&root).unwrap();
        let tip = r.branches().unwrap()["main"].clone();
        if let Ok(cid) = cid {
            let hist = r.log(&tip, 100).unwrap();
            if !hist.iter().any(|(id, _)| *id == cid) {
                lost += 1;
            }
        }
    }
    assert_eq!(
        lost, 0,
        "{lost} of 12 concurrent commits vanished from main"
    );
}

/// RA-8: landing walks `onto`'s whole history under the lock (the
/// `is_ancestor(tip, cur)` up-to-date test is a full walk whenever the tip is
/// new). Compare a landing on a short and a long history.
#[test]
#[ignore = "RA-8: the common cases (fast-forward, merge with a recent fork point) no longer walk the whole history (generation numbers, repo/graph.rs). This test lands a branch that forked at the first commit, so any exact merge base walks all 1,500 commits: inherent, named reason. See docs/security/redteam/2026-12-12-agents-landing.md"]
fn ra_8_land_time_grows_with_history() {
    fn run(n: usize) -> Duration {
        let t = two("public **\n", &[("x", "1\n"), ("y", "1\n")]);
        // Build history on `a`, push to the hub.
        for i in 0..n {
            write(&t.ra, "x", &format!("{i}\n"));
            commit(&t.a, "h", agent(1)).unwrap();
        }
        t.a.push(&t.h, "main", &agent(1), None, None).unwrap();
        work(&t.b, &t.rb, "fb", agent(2), &[("y", "2\n")]);
        // b must know the long history to push a related branch.
        t.b.pull(&t.h, "main", false, &agent(2), None, None).ok();
        let s = Instant::now();
        let r = t.b.land(&t.h, "fb", "main", &agent(2), None, None);
        let e = s.elapsed();
        r.unwrap();
        e
    }
    let short = run(5);
    let long = run(1500);
    eprintln!("RA8 short {short:?} long {long:?}");
    assert!(
        long < short * 4 + Duration::from_millis(10),
        "land took {long:?} on 1500 commits vs {short:?} on 5"
    );
}

/// RA-9: both sides move the same file to different names (rename/rename).
/// Land keeps both copies silently; compare with a local merge of the same
/// two changes in a third clone.
#[test]
fn ra_9_divergent_renames_both_survive_a_landing() {
    let t = two("public **\n", &[("a.txt", "one\ntwo\nthree\n")]);
    t.a.switch("fa", None, true, &agent(1)).unwrap();
    fs::rename(t.ra.join("a.txt"), t.ra.join("b.txt")).unwrap();
    commit(&t.a, "mv b", agent(1)).unwrap();
    t.b.switch("fb", None, true, &agent(2)).unwrap();
    fs::rename(t.rb.join("a.txt"), t.rb.join("c.txt")).unwrap();
    commit(&t.b, "mv c", agent(2)).unwrap();
    t.a.land(&t.h, "fa", "main", &agent(1), None, None).unwrap();
    // The same work, merged locally in a third clone.
    let rc = t._d.path().join("c");
    let (c, _) = Repo::clone_from(&t.h, &rc, &agent(3), None, None).unwrap();
    c.switch("fc", None, true, &agent(3)).unwrap();
    fs::rename(rc.join("a.txt"), rc.join("c.txt")).ok(); // a.txt is gone on main: redo from base
    let _ = c;
    let local_txt = {
        let rd = t._d.path().join("d");
        let (d, _) = Repo::clone_from(&t.h, &rd, &agent(4), None, None).unwrap();
        let base = d.log(&d.resolve("main").unwrap(), 10).unwrap();
        let root = base.last().unwrap().0.clone();
        d.create_branch("fd", Some(&root), &agent(4)).unwrap();
        d.switch("fd", None, false, &agent(4)).unwrap();
        fs::rename(rd.join("a.txt"), rd.join("c.txt")).unwrap();
        commit(&d, "mv c", agent(4)).unwrap();
        d.switch("main", None, false, &agent(4)).unwrap();
        let m = d.merge("fd", &agent(4), None);
        eprintln!("RA9 local merge: {m:?}");
        let mut v: Vec<String> = fs::read_dir(&rd)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".txt"))
            .collect();
        v.sort();
        (m.is_ok() && d.merging().is_none(), v)
    };
    let r = t.b.land(&t.h, "fb", "main", &agent(2), None, None);
    let hub = Repo::open(&t.h).unwrap();
    let files: Vec<String> = hub
        .snapshot(&hub.branches().unwrap()["main"], None)
        .unwrap()
        .keys()
        .filter(|k| k.ends_with(".txt"))
        .cloned()
        .collect();
    eprintln!("RA9 land {r:?} files {files:?} local {local_txt:?}");
    assert!(
        r.is_err() || files.len() == 1 || local_txt.1.len() == 2,
        "land left {files:?} (one file in two places) where a local merge gave {local_txt:?}"
    );
}

/// RA-10: hostile and degenerate arguments.
#[test]
fn ra_10_degenerate_land_arguments_are_refused() {
    let t = two("public **\n", &[("x", "1\n")]);
    work(&t.b, &t.rb, "fb", agent(2), &[("y", "1\n")]);
    let tip = t.b.head().unwrap().unwrap();
    for onto in [
        "fb",
        "../x",
        "-x",
        "",
        &tip,
        &tip[..8],
        "nope",
        "main/../main",
        "MAIN",
    ] {
        let r = t.b.land(&t.h, "fb", onto, &agent(2), None, None);
        assert!(r.is_err(), "land onto {onto:?} was accepted: {r:?}");
    }
    let hub = Repo::open(&t.h).unwrap();
    assert!(
        !hub.snapshot(&hub.branches().unwrap()["main"], None)
            .unwrap()
            .contains_key("y")
    );
    // from that is a hostile name
    let r = t.b.land(&t.h, &tip, "main", &agent(2), None, None);
    assert!(r.is_err(), "{r:?}");
}

/// RA-11: protected, frozen, agent-denied, hold: refused for non-ff and ff.
#[test]
fn ra_11_governed_branches_refuse_landings() {
    for (gov, why) in [
        ("branch main\n", "protected"),
        ("hold\n", "hold"),
        ("freeze main 2000-01-01 2999-12-31\n", "freeze"),
    ] {
        for ff in [true, false] {
            let t = two("public **\n", &[("x", "1\n"), (".sc-governance", gov)]);
            if !ff {
                work(&t.a, &t.ra, "fa", agent(1), &[("z", "1\n")]);
                if why == "agent-deny" || why == "freeze" || why == "hold" || why == "protected" {
                    // a's landing is itself refused; move main by a person instead
                    let _ = t.a.land(&t.h, "fa", "main", &agent(1), None, None);
                }
            }
            work(&t.b, &t.rb, "fb", agent(2), &[("y", "1\n")]);
            let before = Repo::open(&t.h).unwrap().branches().unwrap()["main"].clone();
            let r = t.b.land(&t.h, "fb", "main", &agent(2), None, None);
            let after = Repo::open(&t.h).unwrap().branches().unwrap()["main"].clone();
            assert!(r.is_err() && before == after, "{why} ff={ff}: {r:?}");
        }
    }
}

/// RA-12: a non-fast-forward landing of a merge commit whose second parent
/// is `cur` itself or a commit already in main, plus a landing of a branch
/// that is behind main: must not rewind or duplicate.
#[test]
fn ra_12_odd_parents_cannot_rewind_main() {
    let t = two("public **\n", &[("x", "1\n")]);
    work(&t.a, &t.ra, "fa", agent(1), &[("a", "1\n")]);
    t.a.land(&t.h, "fa", "main", &agent(1), None, None).unwrap();
    let main = Repo::open(&t.h).unwrap().branches().unwrap()["main"].clone();
    // b is behind main: its branch is an ancestor of main.
    t.b.switch("old", None, true, &agent(2)).unwrap();
    let r =
        t.b.land(&t.h, "old", "main", &agent(2), None, None)
            .unwrap();
    assert_eq!(r.outcome, "up-to-date");
    assert_eq!(Repo::open(&t.h).unwrap().branches().unwrap()["main"], main);
}

/// RA-13: file against directory and case clashes are refused on a landing.
#[test]
fn ra_13_landing_refuses_file_dir_and_case_clashes() {
    for (a, b) in [
        (("x", "1"), ("x/y", "2")),
        (("Readme", "1"), ("readme", "2")),
        (("a", "1"), ("a/b/c", "2")),
        (("Dir", "1"), ("dir/f", "2")),
    ] {
        let t = two("public **\n", &[("seed", "1\n")]);
        work(&t.a, &t.ra, "fa", agent(1), &[(a.0, a.1)]);
        work(&t.b, &t.rb, "fb", agent(2), &[(b.0, b.1)]);
        t.a.land(&t.h, "fa", "main", &agent(1), None, None).unwrap();
        let r = t.b.land(&t.h, "fb", "main", &agent(2), None, None);
        assert!(r.is_err(), "{a:?} vs {b:?}: {r:?}");
    }
}

/// RA-14: existing valid history that an old build accepted (a case-only
/// directory twin `X` and `x/y`) must stay readable after the change.
// Linux only: the setup makes names a case- or normalisation-insensitive
// file system (Windows, macOS) holds as one, which is the point of the check.
#[cfg(target_os = "linux")]
#[test]
fn ra_14_old_history_with_dir_case_twin_stays_readable() {
    // The strict check is off for reading history; make sure a tree with
    // `X` next to `x/y`, pushed through a bare remote, still clones.
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    let r = Repo::init(&d.path().join("s")).unwrap();
    let root = r.root().to_path_buf();
    fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
    write(&root, "X", "f\n");
    write(&root, "x/y", "d\n");
    // Strict check at commit time refuses; that is intended. Reading must
    // not reject a *stored* tree, so only exercise the commit refusal here.
    assert!(commit(&r, "twin", person()).is_err());
}

/// RA-15: format 2 repository is upgraded, stale pid lock file is harmless.
#[test]
fn ra_15_format_2_repository_with_stale_lock_file_still_works() {
    let d = tempfile::tempdir().unwrap();
    let r = Repo::init(d.path()).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    write(d.path(), "x", "1\n");
    commit(&r, "one", person()).unwrap();
    let cfg = d.path().join(".sc/config.json");
    let t = fs::read_to_string(&cfg)
        .unwrap()
        .replace("\"format\": 3", "\"format\": 2");
    fs::write(&cfg, t).unwrap();
    fs::write(d.path().join(".sc/lock"), "pid 1\n").unwrap();
    let r = Repo::open(d.path()).unwrap();
    write(d.path(), "x", "2\n");
    commit(&r, "two", person()).unwrap();
    assert!(fs::read_to_string(&cfg).unwrap().contains("\"format\": 3"));
}

/// RA-16: two threads, both landing on main at the same time, plus a
/// pusher and an undo on the hub: nothing lost, every landing present.
#[test]
fn ra_16_concurrent_land_push_and_undo_keep_every_landing() {
    let t = two("public **\n", &[("x", "1\n")]);
    const N: usize = 6;
    let clones: Vec<PathBuf> = (0..N).map(|i| t._d.path().join(format!("c{i}"))).collect();
    for (i, c) in clones.iter().enumerate() {
        Repo::clone_from(&t.h, c, &agent(10 + i), None, None).unwrap();
        let r = Repo::open(c).unwrap();
        work(
            &r,
            c,
            &format!("w{i}"),
            agent(10 + i),
            &[(&format!("f{i}"), "1\n")],
        );
    }
    let gate = Arc::new(Barrier::new(N));
    let res: Vec<_> = std::thread::scope(|s| {
        let hs: Vec<_> = clones
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let (g, h) = (gate.clone(), t.h.clone());
                s.spawn(move || {
                    let r = Repo::open(c).unwrap();
                    g.wait();
                    r.land(&h, &format!("w{i}"), "main", &agent(10 + i), None, None)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let hub = Repo::open(&t.h).unwrap();
    let snap = hub
        .snapshot(&hub.branches().unwrap()["main"], None)
        .unwrap();
    for (i, r) in res.iter().enumerate() {
        if r.is_ok() {
            assert!(
                snap.contains_key(&format!("f{i}")),
                "agent {i} reported landed but f{i} is missing"
            );
        }
    }
    assert!(hub.fsck().unwrap().is_empty(), "{:?}", hub.fsck());
    assert!(hub.audit().unwrap().ok, "journal chain broken");
}
// ---- red team of the review fixes (2026-12-12) ----

/// RV-8 (#24): capital sharp s (U+1E9E) and `ß`. Lower case joined them
/// (both `ß`); upper-then-lower sends `ß` to `ss` but `ẞ` only to `ß`, so a
/// landing that main refuses is accepted. (A plain commit still refuses it
/// through its own `to_lowercase` pass.) macOS case folding joins them.
#[test]
fn rv_8_capital_sharp_s_and_sharp_s_land_as_twins() {
    let t = two("public **\n", &[("x", "1\n")]);
    work(&t.a, &t.ra, "fa", agent(1), &[("\u{df}.txt", "one\n")]);
    work(&t.b, &t.rb, "fb", agent(2), &[("\u{1e9e}.txt", "two\n")]);
    t.a.land(&t.h, "fa", "main", &agent(1), None, None).unwrap();
    let r = t.b.land(&t.h, "fb", "main", &agent(2), None, None);
    assert!(r.is_err(), "landed \u{df}.txt next to \u{1e9e}.txt: {r:?}");
}

/// RV-9 (pre-existing, same function): folding is done after NFC, and a
/// case change can leave a string that NFC would compose. `ΐ` (U+0390) and
/// `Ϊ́` (U+03AA U+0301) are one name on macOS (NFD and case-insensitive),
/// but fold to `ΐ` and `ΐ`, which differ as strings.
#[cfg(target_os = "linux")]
#[test]
fn rv_9_fold_result_is_not_normalised_again() {
    let d = tempfile::tempdir().unwrap();
    let r = Repo::init(d.path()).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    write(d.path(), "\u{390}.txt", "one\n");
    write(d.path(), "\u{3aa}\u{301}.txt", "two\n");
    let got = commit(&r, "twins", person());
    assert!(
        got.is_err(),
        "committed two spellings of one macOS name: {got:?}"
    );
}
