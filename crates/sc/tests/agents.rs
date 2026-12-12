//! Many agents working at once (BUILD.md section 1): each agent has its own
//! clone, they all push to one shared repository at the same time, and every
//! agent's work either lands or is refused cleanly. Nothing is lost or mixed
//! up. Attack names (`t8x_...`) match docs/security/threat-model.md.

use sc::repo::{By, CommitOpts, Repo, RepoError};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

fn agent(i: usize) -> By {
    By {
        person: Some("p".into()),
        agent: Some(format!("agent-{i}")),
        model: Some("m".into()),
    }
}

fn commit(r: &Repo, msg: &str, by: By) -> String {
    r.commit(
        &CommitOpts {
            message: msg.into(),
            by,
            ..Default::default()
        },
        None,
    )
    .unwrap()
    .id
}

fn hub(dir: &Path) -> std::path::PathBuf {
    let seed = dir.join("seed");
    fs::create_dir_all(&seed).unwrap();
    let r = Repo::init(&seed).unwrap();
    fs::write(seed.join(".sc-visibility"), "public **\n").unwrap();
    fs::write(seed.join("README"), "start\n").unwrap();
    commit(&r, "start", agent(0));
    let h = dir.join("hub");
    Repo::init_bare(&h, None).unwrap();
    r.push(&h, "main", &agent(0), None, None).unwrap();
    h
}

/// What one agent did.
struct Outcome {
    own_tip: String,
    landed: bool,
    attempts: usize,
    wait: Duration,
}

/// 100 agents, each in its own clone, push their own branch and land it on
/// `main` at the same moment. Every agent's branch arrives exactly as made,
/// every agent lands on its first try, and every agent's file is in the
/// final `main`. Prints throughput and the slowest agent's wait (BUILD.md
/// section 1 asks for both).
#[test]
fn hundred_agents_push_at_once_and_nothing_is_lost() {
    const AGENTS: usize = 100;
    let d = tempfile::tempdir().unwrap();
    let h = hub(d.path());
    let clones: Vec<_> = (0..AGENTS)
        .map(|i| {
            let dst = d.path().join(format!("a{i}"));
            Repo::clone_from(&h, &dst, &agent(i), None, None).unwrap();
            dst
        })
        .collect();
    let gate = Arc::new(Barrier::new(AGENTS));
    let start = Instant::now();
    let outcomes: Vec<Outcome> = std::thread::scope(|s| {
        let hs: Vec<_> = clones
            .iter()
            .enumerate()
            .map(|(i, dst)| {
                let gate = gate.clone();
                let h = h.clone();
                s.spawn(move || {
                    let r = Repo::open(dst).unwrap();
                    let by = agent(i);
                    let branch = format!("agent/{i}");
                    r.switch(&branch, None, true, &by).unwrap();
                    fs::write(dst.join(format!("work-{i}.txt")), format!("agent {i}\n")).unwrap();
                    let own_tip = commit(&r, &format!("work {i}"), by.clone());
                    gate.wait();
                    let t0 = Instant::now();
                    r.push(&h, &branch, &by, None, None).unwrap();
                    // Land on main in one step: the shared repository
                    // merges, so there is nothing to race for.
                    let res = r.land(&h, &branch, "main", &by, None, None);
                    let landed = match res {
                        Ok(res) => matches!(res.outcome, "landed" | "fast-forward"),
                        Err(e) => panic!("agent {i}: unexpected refusal: {e}"),
                    };
                    let attempts = 1;
                    Outcome {
                        own_tip,
                        landed,
                        attempts,
                        wait: t0.elapsed(),
                    }
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let total = start.elapsed();

    let hub = Repo::open(&h).unwrap();
    let branches = hub.branches().unwrap();
    for (i, o) in outcomes.iter().enumerate() {
        assert_eq!(
            branches.get(&format!("agent/{i}")),
            Some(&o.own_tip),
            "agent {i}'s own branch must arrive exactly as made"
        );
    }
    let main = branches.get("main").unwrap();
    let files = hub.snapshot(main, None).unwrap();
    let landed = outcomes.iter().filter(|o| o.landed).count();
    for (i, o) in outcomes.iter().enumerate() {
        if o.landed {
            assert!(
                files.contains_key(&format!("work-{i}.txt")),
                "agent {i} reported landed but its file is not on main"
            );
        }
    }
    assert_eq!(landed, AGENTS, "every agent lands on the first try");
    let slowest = outcomes.iter().map(|o| o.wait).max().unwrap();
    let most = outcomes.iter().map(|o| o.attempts).max().unwrap();
    println!(
        "{AGENTS} agents: all landed in {total:?} ({:.1} landings/s); slowest agent waited {slowest:?} over {most} tries",
        AGENTS as f64 / total.as_secs_f64()
    );
}

/// Plain pushes racing for one branch: each push either moves the branch
/// forward or is refused with "pull first". Every push reported as done is
/// in the final history, so no agent's work is silently overwritten.
#[test]
fn t80_racing_pushes_never_lose_an_accepted_push() {
    const AGENTS: usize = 40;
    let d = tempfile::tempdir().unwrap();
    let h = hub(d.path());
    let clones: Vec<_> = (0..AGENTS)
        .map(|i| {
            let dst = d.path().join(format!("a{i}"));
            Repo::clone_from(&h, &dst, &agent(i), None, None).unwrap();
            dst
        })
        .collect();
    let gate = Arc::new(Barrier::new(AGENTS));
    let accepted: Vec<Option<String>> = std::thread::scope(|s| {
        let hs: Vec<_> = clones
            .iter()
            .enumerate()
            .map(|(i, dst)| {
                let gate = gate.clone();
                let h = h.clone();
                s.spawn(move || {
                    let r = Repo::open(dst).unwrap();
                    fs::write(dst.join(format!("w{i}")), "x").unwrap();
                    let tip = commit(&r, "w", agent(i));
                    gate.wait();
                    match r.push(&h, "main", &agent(i), None, None) {
                        Ok(_) => Some(tip),
                        Err(RepoError::Behind(_)) => None,
                        Err(e) => panic!("agent {i}: {e}"),
                    }
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let hub = Repo::open(&h).unwrap();
    let main = hub.branches().unwrap()["main"].clone();
    let history: Vec<String> = hub
        .log(&main, usize::MAX)
        .unwrap()
        .into_iter()
        .map(|e| e.0)
        .collect();
    let ok: Vec<&String> = accepted.iter().flatten().collect();
    assert!(!ok.is_empty(), "at least one push wins the race");
    for t in ok {
        assert!(history.contains(t), "accepted push {t} was overwritten");
    }
}

/// A command that crashed leaves no lock behind: the lock is the OS's and
/// goes with the process. A `.sc/lock` file left by an older build (which
/// used the file's existence as the lock) does not block anyone either.
#[test]
fn t81_a_crashed_command_cannot_leave_the_repository_locked() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
    fs::write(root.join(".sc/lock"), "pid 999999\n").unwrap();
    fs::write(root.join("a"), "1").unwrap();
    let t0 = Instant::now();
    commit(&r, "after a crash", agent(1));
    // An OS lock taken and then released, as when a process dies holding it.
    {
        let f = fs::OpenOptions::new()
            .write(true)
            .open(root.join(".sc/lock"))
            .unwrap();
        f.lock().unwrap();
    }
    fs::write(root.join("a"), "2").unwrap();
    commit(&r, "after a dead holder", agent(1));
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "no waiting on a dead lock"
    );
}

/// While another command holds the lock, a second one waits for it and
/// then succeeds, instead of failing at once.
#[test]
fn t82_a_second_command_waits_for_the_lock() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
    fs::write(root.join("a"), "1").unwrap();
    let f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(".sc/lock"))
        .unwrap();
    f.lock().unwrap();
    let holder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(f);
    });
    let t0 = Instant::now();
    commit(&r, "waited", agent(1));
    assert!(
        t0.elapsed() >= Duration::from_millis(250),
        "it really waited"
    );
    holder.join().unwrap();
}

// ---- what the remote refuses to land by itself ----

struct Two {
    _d: tempfile::TempDir,
    h: std::path::PathBuf,
    a: Repo,
    b: Repo,
    ra: std::path::PathBuf,
    rb: std::path::PathBuf,
}

/// A shared repository and two agents' clones of it, with `policy` and
/// `files` in the first commit.
fn two(policy: &str, files: &[(&str, &str)]) -> Two {
    let d = tempfile::tempdir().unwrap();
    let seed = d.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    let r = Repo::init(&seed).unwrap();
    fs::write(seed.join(".sc-visibility"), policy).unwrap();
    for (p, c) in files {
        let f = seed.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, c).unwrap();
    }
    commit(&r, "start", agent(0));
    let h = d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    r.push(&h, "main", &agent(0), None, None).unwrap();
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

/// Agent `who` (1 for `a`, 2 for `b`) commits `files` on a new branch.
fn work(r: &Repo, root: &Path, branch: &str, who: usize, files: &[(&str, &str)]) {
    r.switch(branch, None, true, &agent(who)).unwrap();
    for (p, c) in files {
        let f = root.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, c).unwrap();
    }
    commit(r, branch, agent(who));
}

/// `b` lands after `a` changed main; returns `b`'s result.
fn race(t: &Two, a_files: &[(&str, &str)], b_files: &[(&str, &str)]) -> Result<String, RepoError> {
    work(&t.a, &t.ra, "fa", 1, a_files);
    work(&t.b, &t.rb, "fb", 2, b_files);
    t.a.land(&t.h, "fa", "main", &agent(1), None, None).unwrap();
    t.b.land(&t.h, "fb", "main", &agent(2), None, None)
        .map(|r| r.outcome.to_string())
}

#[test]
fn landing_merges_independent_changes_and_keeps_both() {
    let t = two("public **\n", &[("x", "1\n"), ("y", "1\n")]);
    assert_eq!(
        race(&t, &[("x", "2\n")], &[("y", "2\n"), ("new/z", "z\n")]).unwrap(),
        "landed"
    );
    let hub = Repo::open(&t.h).unwrap();
    let main = hub.branches().unwrap()["main"].clone();
    for (p, want) in [("x", "2\n"), ("y", "2\n"), ("new/z", "z\n")] {
        assert_eq!(
            hub.read_file(&main, p, None).unwrap(),
            want.as_bytes(),
            "{p}"
        );
    }
    // Landing the same work again changes nothing.
    let again = t.b.land(&t.h, "fb", "main", &agent(2), None, None).unwrap();
    assert_eq!(
        (again.outcome, again.tip.as_ref()),
        ("up-to-date", Some(&main))
    );
    // A fresh clone of the landed result checks out.
    let c = t._d.path().join("c");
    Repo::clone_from(&t.h, &c, &agent(3), None, None).unwrap();
    assert_eq!(fs::read_to_string(c.join("new/z")).unwrap(), "z\n");
    // The landing is in the journal under the agent that asked for it.
    let j = hub.journal_entries().unwrap();
    let last = j.last().unwrap();
    assert_eq!(last.action, "land");
    assert_eq!(last.by.agent.as_deref(), Some("agent-2"));
}

#[test]
fn t83_the_remote_will_not_line_merge_a_file_both_sides_changed() {
    let t = two("public **\n", &[("x", "1\n2\n3\n")]);
    let r = race(&t, &[("x", "one\n2\n3\n")], &[("x", "1\n2\nthree\n")]);
    assert!(
        matches!(r, Err(RepoError::NeedsLocalMerge(ref m)) if m.contains("both sides changed x")),
        "{r:?}"
    );
}

#[test]
fn t84_the_remote_will_not_land_a_change_to_what_is_public() {
    let t = two("public **\n", &[("x", "1\n")]);
    let r = race(
        &t,
        &[("x", "2\n")],
        &[(".sc-visibility", "public **\nprivate secret/**\n")],
    );
    assert!(
        matches!(r, Err(RepoError::NeedsLocalMerge(ref m)) if m.contains(".sc-visibility")),
        "{r:?}"
    );
    // Nor when the other side changed it. Landing that change is refused
    // too (RA-2), so it reaches main by a plain push.
    let t = two("public **\n", &[("x", "1\n")]);
    work(
        &t.a,
        &t.ra,
        "fa",
        1,
        &[(".sc-visibility", "public **\nprivate y\n")],
    );
    let r = t.a.land(&t.h, "fa", "main", &agent(1), None, None);
    assert!(matches!(r, Err(RepoError::NeedsLocalMerge(_))), "{r:?}");
    t.a.push(&t.h, "fa", &agent(1), None, None).unwrap();
    t.a.switch("main", None, false, &agent(1)).unwrap();
    t.a.merge("fa", &agent(1), None).unwrap();
    t.a.push(&t.h, "main", &agent(1), None, None).unwrap();
    work(&t.b, &t.rb, "fb", 2, &[("x", "2\n")]);
    let r = t.b.land(&t.h, "fb", "main", &agent(2), None, None);
    assert!(matches!(r, Err(RepoError::NeedsLocalMerge(_))), "{r:?}");
}

#[test]
fn t85_the_remote_will_not_land_on_a_protected_branch() {
    let gov = "branch main\n";
    let t = two("public **\n", &[("x", "1\n"), (".sc-governance", gov)]);
    work(&t.b, &t.rb, "fb", 2, &[("y", "1\n")]);
    let r = t.b.land(&t.h, "fb", "main", &agent(2), None, None);
    assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
    let hub = Repo::open(&t.h).unwrap();
    assert!(
        !hub.snapshot(&hub.branches().unwrap()["main"], None)
            .unwrap()
            .contains_key("y")
    );
}

#[test]
fn t86_the_remote_will_not_land_a_tree_that_cannot_be_checked_out() {
    let t = two("public **\n", &[("x", "1\n")]);
    let r = race(&t, &[("Notes", "file\n")], &[("notes/a.md", "dir\n")]);
    assert!(
        matches!(r, Err(RepoError::NeedsLocalMerge(ref m)) if m.contains("also a file")),
        "{r:?}"
    );
}

/// An agent branched before `main` reserved `ci/**` for people. Its own
/// commit was allowed where it made it, but landing it now must apply the
/// rules `main` has today, as a local merge would.
#[test]
fn t87_agent_rules_apply_to_a_landing() {
    let t = two("public **\n", &[("x", "1\n")]);
    work(&t.b, &t.rb, "fb", 2, &[("ci/run.sh", "evil\n")]);
    // A person adds the rule to main directly.
    fs::write(t.ra.join(".sc-governance"), "agent-deny * ci/**\n").unwrap();
    t.a.commit(
        &CommitOpts {
            message: "rules".into(),
            by: By {
                person: Some("p".into()),
                agent: None,
                model: None,
            },
            ..Default::default()
        },
        None,
    )
    .unwrap();
    t.a.push(&t.h, "main", &agent(1), None, None).unwrap();
    let r = t.b.land(&t.h, "fb", "main", &agent(2), None, None);
    assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
}

/// The remote may not hold the key to private files, so it cannot see
/// whether one side's private names collide with the other's public ones.
/// A landing where private files changed is left to an agent with the key.
#[test]
fn t88_the_remote_will_not_land_private_changes_it_cannot_see() {
    let d = tempfile::tempdir().unwrap();
    let key = sc::crypto::Key::generate().unwrap();
    let vault = |n: &str| sc::vault::Vault::init(&d.path().join(n), &key).unwrap();
    let (va, vb, vh) = (vault("va"), vault("vb"), vault("vh"));
    let seed = d.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    let r = Repo::init(&seed).unwrap();
    fs::write(
        seed.join(".sc-visibility"),
        "public **\nprivate design/**\n",
    )
    .unwrap();
    fs::write(seed.join("x"), "1\n").unwrap();
    commit(&r, "start", agent(0));
    let h = d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    r.push(&h, "main", &agent(0), None, None).unwrap();
    let (ra, rb) = (d.path().join("a"), d.path().join("b"));
    let (a, _) = Repo::clone_from(&h, &ra, &agent(1), Some(&va), Some(&vh)).unwrap();
    let (b, _) = Repo::clone_from(&h, &rb, &agent(2), Some(&vb), Some(&vh)).unwrap();
    work(&a, &ra, "fa", 1, &[("x", "2\n")]);
    a.land(&h, "fa", "main", &agent(1), Some(&va), Some(&vh))
        .unwrap();
    b.switch("fb", None, true, &agent(2)).unwrap();
    fs::create_dir_all(rb.join("design")).unwrap();
    fs::write(rb.join("design/plan.md"), "secret plan\n").unwrap();
    b.commit(
        &CommitOpts {
            message: "plan".into(),
            by: agent(2),
            ..Default::default()
        },
        Some(&vb),
    )
    .unwrap();
    let res = b.land(&h, "fb", "main", &agent(2), Some(&vb), Some(&vh));
    assert!(
        matches!(res, Err(RepoError::NeedsLocalMerge(ref m)) if m.contains("private files")),
        "{res:?}"
    );
}

/// A freeze stops landings, fast-forwards included, as it stops merges.
#[test]
fn t89_a_freeze_stops_landings_even_fast_forwards() {
    let gov = "freeze main 2000-01-01 2999-12-31\n";
    let t = two("public **\n", &[("x", "1\n"), (".sc-governance", gov)]);
    work(&t.b, &t.rb, "fb", 2, &[("y", "1\n")]);
    let r = t.b.land(&t.h, "fb", "main", &agent(2), None, None);
    assert!(
        matches!(r, Err(RepoError::Governance(ref m)) if m.contains("freeze")),
        "{r:?}"
    );
}

/// RA-8 for the common case: a landing that fast-forwards should cost the
/// new commits, not `main`'s whole history. It does not yet: the merge
/// checks' commit range reads both full histories (2.7 ms on 5 commits,
/// 31 ms on 1,500). A branch that left `main` long ago must walk back to
/// where it left whatever is done; a fast-forward need not.
#[test]
#[ignore = "RA-8 CONFIRMED, not fixed in this PR: needs a commit-graph index with generation numbers. See docs/security/redteam/2026-12-12-agents-landing.md"]
fn t90_a_fast_forward_landing_does_not_walk_the_whole_history() {
    fn run(n: usize) -> Duration {
        let t = two("public **\n", &[("x", "1\n")]);
        for i in 0..n {
            fs::write(t.ra.join("x"), format!("{i}\n")).unwrap();
            commit(&t.a, "h", agent(1));
        }
        t.a.push(&t.h, "main", &agent(1), None, None).unwrap();
        t.a.switch("next", None, true, &agent(1)).unwrap();
        fs::write(t.ra.join("y"), "y\n").unwrap();
        commit(&t.a, "y", agent(1));
        // Warm this process's caches the same way for both sizes.
        let hub = Repo::open(&t.h).unwrap();
        hub.branches().unwrap();
        let s = Instant::now();
        let r =
            t.a.land(&t.h, "next", "main", &agent(1), None, None)
                .unwrap();
        assert_eq!(r.outcome, "fast-forward");
        s.elapsed()
    }
    let short = run(5);
    let long = run(1500);
    println!("fast-forward landing: {short:?} on 5 commits, {long:?} on 1500");
    assert!(
        long < short * 4 + Duration::from_millis(10),
        "fast-forward landing took {long:?} on 1500 commits vs {short:?} on 5"
    );
}

/// RA-17 (part): someone who can only read the remote's lock file can
/// still take the lock, so one person's file mode cannot lock others out.
#[cfg(unix)]
#[test]
fn t91_a_read_only_lock_file_still_locks() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
    fs::write(root.join("a"), "1").unwrap();
    commit(&r, "first", agent(1));
    let lock = root.join(".sc/lock");
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o444)).unwrap();
    fs::write(root.join("a"), "2").unwrap();
    commit(&r, "with a read-only lock file", agent(1));
}
