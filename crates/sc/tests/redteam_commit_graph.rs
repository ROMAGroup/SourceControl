//! Red team for generation numbers and `local/commit-graph`
//! (docs/security/redteam/2026-12-12-commit-graph.md). Each test asserts the
//! secure behaviour, so a FAILING test is a CONFIRMED finding and a passing
//! one is a REFUTED attack.

use sc::crypto;
use sc::repo::{By, Commit, CommitOpts, Repo};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn person() -> By {
    By {
        person: Some("pat".into()),
        agent: None,
        model: None,
    }
}
fn commit(r: &Repo, msg: &str) -> String {
    r.commit(
        &CommitOpts {
            message: msg.into(),
            by: person(),
            ..Default::default()
        },
        None,
    )
    .unwrap()
    .id
}
fn write(root: &Path, p: &str, c: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, c).unwrap();
}
// Build stage: the cache became one file per id prefix
// (`.sc/local/commit-graph/<ab>`, RG2-9). These helpers plant and read it
// the same way, so every attack still runs against what the code reads.
fn graph_path(root: &Path) -> PathBuf {
    root.join(".sc/local/commit-graph")
}
/// Writes `text` into the shards its lines belong to (a torn last line
/// stays torn in its own shard).
fn write_graph(root: &Path, text: &str) {
    let dir = graph_path(root);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut shards: BTreeMap<String, String> = BTreeMap::new();
    for l in text.split_inclusive('\n') {
        let key = l.get(..2).unwrap_or("00").to_string();
        shards.entry(key).or_default().push_str(l);
    }
    for (k, v) in shards {
        fs::write(dir.join(k), v).unwrap();
    }
}
/// Every shard's lines, one after another.
fn read_graph(root: &Path) -> String {
    let mut out = String::new();
    if let Ok(rd) = fs::read_dir(graph_path(root)) {
        let mut names: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        names.sort();
        for n in names {
            let t = fs::read_to_string(n).unwrap();
            out.push_str(&t);
            if !t.ends_with('\n') && !t.is_empty() {
                out.push('\n');
            }
        }
    }
    out
}
/// Total size of every shard.
fn graph_len(root: &Path) -> u64 {
    fs::read_dir(graph_path(root)).map_or(0, |rd| {
        rd.flatten()
            .filter_map(|e| e.metadata().ok())
            .map(|m| m.len())
            .sum()
    })
}
/// The check the file format wants (not secret: anyone can compute it).
fn check(id: &str, g: u64) -> String {
    crypto::hex(&blake3::hash(format!("sc-gen\n{id} {g}").as_bytes()).as_bytes()[..6])
}
fn plant_line(id: &str, g: u64) -> String {
    format!("{id} {g} {}\n", check(id, g))
}
fn plant(root: &Path, lines: &[(String, u64)]) {
    let mut t = String::new();
    for (id, g) in lines {
        t.push_str(&plant_line(id, *g));
    }
    write_graph(root, &t);
}
/// A repository with one real commit that has a file, returns (dir, repo, id).
fn seeded() -> (tempfile::TempDir, Repo, String) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("r");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    write(&root, ".sc-visibility", "public **\n");
    write(&root, "x", "1\n");
    let id = commit(&r, "start");
    (d, r, id)
}
fn root_of(d: &tempfile::TempDir) -> PathBuf {
    d.path().join("r")
}
/// Writes a commit with any parents straight into the object store.
fn tree_of(r: &Repo, id: &str) -> String {
    r.read_commit(id).unwrap().tree
}
fn format_of(r: &Repo, id: &str) -> u32 {
    r.read_commit(id).unwrap().format
}
fn forge_f(root: &Path, r: &Repo, base: &str, parents: &[String], n: u64) -> String {
    let c = Commit {
        format: format_of(r, base),
        parents: parents.to_vec(),
        tree: tree_of(r, base),
        private: None,
        replaces_private: false,
        message: format!("forged {n}"),
        by: By::default(),
        time: n,
        exposed: vec![],
        git: None,
    };
    let mut full = b"sc-commit\n".to_vec();
    full.extend(serde_json::to_vec(&c).unwrap());
    let id = crypto::hex(&crypto::public_id(&full));
    let p = root.join(".sc/objects").join(&id[..2]).join(&id[2..]);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, full).unwrap();
    id
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// RG2-1: an edited generation of `u64::MAX` (check valid) makes the sum
/// `1 + max(parents)` overflow: a panic in debug builds (these tests), a
/// wrap to 0 in release. A wrong number must never panic a command.
#[test]
fn rg2_1_max_generation_in_the_file_does_not_panic() {
    let (d, r, a) = seeded();
    let root = root_of(&d);
    r.create_branch("feat", None, &person()).unwrap();
    r.switch("feat", None, false, &person()).unwrap();
    write(&root, "f", "f\n");
    commit(&r, "on feat");
    r.switch("main", None, false, &person()).unwrap();
    write(&root, "m", "m\n");
    commit(&r, "on main");
    plant(&root, &[(a, u64::MAX)]);
    let fresh = Repo::open(&root).unwrap();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fresh.merge_preview("feat", None)
    }));
    assert!(res.is_ok(), "merge_preview panicked on gen = u64::MAX");
}

/// RG2-2: a `commit-graph` over the 128 MiB cap is refused by `read_capped`,
/// so nothing is loaded; every process then recomputes the whole history and
/// appends all of it again. The file grows by the length of the history on
/// every command that moves a branch, with no bound.
#[test]
fn rg2_2_oversized_file_is_appended_to_by_the_whole_history_each_run() {
    fn growth(huge: bool) -> u64 {
        let (d, r, _) = seeded();
        let root = root_of(&d);
        for i in 0..40 {
            write(&root, "x", &format!("{i}\n"));
            commit(&r, "h");
        }
        r.create_branch("f", None, &person()).unwrap();
        if huge {
            // Every shard just over the read cap (sparse files).
            let dir = graph_path(&root);
            fs::create_dir_all(&dir).unwrap();
            for i in 0..256 {
                let f = fs::File::create(dir.join(format!("{i:02x}"))).unwrap();
                f.set_len((4 << 20) + 1).unwrap();
            }
        }
        let step = |i: usize| {
            let r = Repo::open(&root).unwrap();
            r.switch("f", None, false, &person()).unwrap();
            write(&root, "x", &format!("n{i}\n"));
            commit(&r, "n");
            r.switch("main", None, false, &person()).unwrap();
            let r = Repo::open(&root).unwrap();
            let res = r.merge("f", &person(), None).unwrap();
            assert_eq!(res.outcome, "fast-forward");
        };
        step(0);
        step(1);
        let before = graph_len(&root);
        step(2);
        graph_len(&root).saturating_sub(before)
    }
    let normal = growth(false);
    let big = growth(true);
    assert!(
        big <= normal * 3 + 400,
        "one more fast-forward appended {big} bytes with an oversized file, {normal} normally"
    );
}

/// RG2-3: wrong numbers that fail the walk's own check are detected and the
/// answer is right, but the file is left as it was (`distrusted` blocks
/// every save), so every later process re-reads the poison, fails again and
/// answers the slow way. A damaged cache never heals.
#[test]
fn rg2_3_a_poisoned_file_is_never_repaired() {
    let (d, r, a) = seeded();
    let root = root_of(&d);
    let mut ids = vec![a];
    for i in 0..6 {
        write(&root, "x", &format!("{i}\n"));
        ids.push(commit(&r, "c"));
    }
    r.create_branch("f", None, &person()).unwrap();
    r.switch("f", None, false, &person()).unwrap();
    write(&root, "x", "tip\n");
    ids.push(commit(&r, "tip"));
    r.switch("main", None, false, &person()).unwrap();
    // Every generation 1: well formed, valid checks, wrong.
    plant(
        &root,
        &ids.iter().map(|i| (i.clone(), 1)).collect::<Vec<_>>(),
    );
    for _ in 0..2 {
        let fresh = Repo::open(&root).unwrap();
        let res = fresh.merge("f", &person(), None).unwrap();
        assert!(res.outcome == "fast-forward" || res.outcome == "up-to-date");
        fresh.switch("f", None, false, &person()).unwrap();
        fresh.switch("main", None, false, &person()).unwrap();
        // let the next round fast-forward again
        fresh
            .create_branch(
                &format!("g{}", fresh.journal_entries().unwrap().len()),
                None,
                &person(),
            )
            .unwrap();
    }
    let text = read_graph(&root);
    let mut last: BTreeMap<String, u64> = BTreeMap::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split(' ').collect();
        if f.len() == 3 {
            last.insert(f[0].to_string(), f[1].parse().unwrap());
        }
    }
    let wrong = last.iter().filter(|(_, g)| **g == 1).count();
    assert!(
        wrong <= 1,
        "{wrong} of {} remembered generations are still the planted 1 after commands that moved branches",
        last.len()
    );
}

/// RG2-4: a wrong "no" from `is_ancestor` is never noticed (the walk does
/// not start, so no check runs). Generations on the receiving side: the
/// branch's current commit c1 inflated, a commit c2 already stored there
/// deflated. A later fast-forward push of c3 (child of c2) onto the branch
/// is refused as "behind", whatever the pusher does.
#[test]
fn rg2_4_inflated_old_tip_refuses_every_fast_forward_push() {
    let (d, a_repo, c1) = seeded();
    let a = root_of(&d);
    let hub = d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    a_repo.push(&hub, "main", &person(), None, None).unwrap();
    a_repo.switch("x", None, true, &person()).unwrap();
    write(&a, "x", "2\n");
    let c2 = commit(&a_repo, "c2");
    a_repo.push(&hub, "x", &person(), None, None).unwrap();
    write(&a, "x", "3\n");
    let _c3 = commit(&a_repo, "c3");
    a_repo.switch("main", None, false, &person()).unwrap();
    a_repo.merge("x", &person(), None).unwrap();
    plant(&hub, &[(c1, 100), (c2, 2)]);
    let res = a_repo.push(&hub, "main", &person(), None, None);
    assert!(
        res.is_ok(),
        "a plain fast-forward push was refused by a damaged cache on the hub: {:?}",
        res.err()
    );
}

/// RG2-5: `is_ancestor(old, tip)` for a push used to stop at `old`. Now
/// `generation(old)` reads the whole history behind `old` first, so one
/// missing or damaged ancient commit object on the receiving side stops
/// every push to that branch.
#[test]
fn rg2_5_missing_ancient_commit_blocks_pushes_that_never_needed_it() {
    let (d, a_repo, c1) = seeded();
    let a = root_of(&d);
    let hub = d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    for i in 0..3 {
        write(&a, "x", &format!("{i}\n"));
        commit(&a_repo, "c");
    }
    a_repo.push(&hub, "main", &person(), None, None).unwrap();
    let p = hub.join(".sc/objects").join(&c1[..2]).join(&c1[2..]);
    fs::remove_file(&p).unwrap();
    write(&a, "x", "new\n");
    commit(&a_repo, "new");
    let res = a_repo.push(&hub, "main", &person(), None, None);
    assert!(
        res.is_ok(),
        "push refused because the hub lacks the root commit: {:?}",
        res.err()
    );
}

/// Builds a repository with forged commits (chains, octopus merges with 3
/// to 6 parents, a commit naming one parent twice, wide fans) and one
/// branch per commit. Returns their ids and parent lists.
fn exotic(n: usize, seed: u64) -> (tempfile::TempDir, Vec<String>, Vec<Vec<usize>>) {
    let (d, r, c0) = seeded();
    let root = root_of(&d);
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut ids = vec![c0.clone()];
    let mut ps: Vec<Vec<usize>> = vec![vec![]];
    for i in 1..n {
        let k = match rng.below(8) {
            0 => 3 + rng.below(4),
            1 => 2,
            2 => 2,
            _ => 1,
        };
        let mut idx: Vec<usize> = (0..k)
            .map(|_| {
                if rng.below(3) == 0 {
                    rng.below(i)
                } else {
                    i - 1 - rng.below(i.min(3))
                }
            })
            .collect();
        if rng.below(6) == 0 {
            idx = vec![idx[0], idx[0]]; // the same parent twice
        }
        let parents: Vec<String> = idx.iter().map(|&j| ids[j].clone()).collect();
        let id = forge_f(&root, &r, &c0, &parents, i as u64);
        ids.push(id);
        ps.push(idx);
    }
    for (i, id) in ids.iter().enumerate() {
        r.create_branch(&format!("n{i}"), Some(id), &person())
            .unwrap();
    }
    (d, ids, ps)
}
fn ancestors(ps: &[Vec<usize>], i: usize) -> HashSet<usize> {
    let mut seen = HashSet::new();
    let mut st = vec![i];
    while let Some(c) = st.pop() {
        if seen.insert(c) {
            st.extend(ps[c].iter().copied());
        }
    }
    seen
}
fn outcomes_match(d: &tempfile::TempDir, ps: &[Vec<usize>], rng: &mut Rng, pairs: usize) {
    let root = root_of(d);
    let n = ps.len();
    for _ in 0..pairs {
        let (i, j) = (rng.below(n), rng.below(n));
        let r = Repo::open(&root).unwrap();
        r.switch(&format!("n{i}"), None, false, &person()).unwrap();
        let r = Repo::open(&root).unwrap();
        let got = r.merge_preview(&format!("n{j}"), None).unwrap().outcome;
        let want = if ancestors(ps, i).contains(&j) {
            "up-to-date"
        } else if ancestors(ps, j).contains(&i) {
            "would-fast-forward"
        } else {
            "would-merge"
        };
        assert_eq!(got, want, "ours n{i} theirs n{j}");
    }
}

/// RG2-6: octopus merges (3 to 6 parents), duplicate parents and wide fans,
/// cold cache: the fast merge-base agrees with plain reachability about
/// fast-forward and up-to-date.
#[test]
fn rg2_6_octopus_and_duplicate_parents_agree_with_reachability() {
    for seed in 1..=3 {
        let (d, _ids, ps) = exotic(28, seed);
        outcomes_match(&d, &ps, &mut Rng(seed + 100), 40);
    }
}

/// RG2-7: the same histories with every generation edited at random (valid
/// checks) in the file: answers must still be the true ones.
#[test]
fn rg2_7_random_wrong_generations_never_change_the_outcome() {
    for seed in 1..=3 {
        let (d, ids, ps) = exotic(28, seed);
        let root = root_of(&d);
        let mut rng = Rng(seed + 900);
        let lines: Vec<(String, u64)> = ids
            .iter()
            .map(|i| (i.clone(), 1 + rng.below(40) as u64))
            .collect();
        plant(&root, &lines);
        outcomes_match(&d, &ps, &mut rng, 40);
    }
}

/// RG2-8: a torn last line (a crash in the middle of an append) leaves no
/// newline. The next append starts on the same line, so a good entry and the
/// first new one are both lost and a malformed line stays in the file.
#[test]
fn rg2_8_append_after_a_torn_tail_starts_a_new_line() {
    let (d, r, a) = seeded();
    let root = root_of(&d);
    r.create_branch("f", None, &person()).unwrap();
    r.switch("f", None, false, &person()).unwrap();
    write(&root, "x", "2\n");
    commit(&r, "f1");
    r.switch("main", None, false, &person()).unwrap();
    let mut t = plant_line(&a, 1);
    t.pop(); // no newline: the append was torn after the full line
    write_graph(&root, &t);
    let fresh = Repo::open(&root).unwrap();
    assert_eq!(
        fresh.merge("f", &person(), None).unwrap().outcome,
        "fast-forward"
    );
    let text = read_graph(&root);
    for l in text.lines() {
        assert_eq!(l.split(' ').count(), 3, "malformed line in the file: {l:?}");
    }
}

/// RG2-9: a file of about the largest size read (128 MiB of valid lines)
/// makes every command that asks an ancestry question load and check 1.5
/// million lines. Anyone who can write the file can make each command slow.
#[test]
fn rg2_9_file_near_the_cap_costs_little_per_command() {
    let (d, r, _) = seeded();
    let root = root_of(&d);
    r.create_branch("f", None, &person()).unwrap();
    r.switch("f", None, false, &person()).unwrap();
    write(&root, "x", "2\n");
    commit(&r, "f1");
    r.switch("main", None, false, &person()).unwrap();
    let mut rng = Rng(77);
    let mut t = String::new();
    while t.len() < (127 << 20) {
        let id = format!(
            "{:016x}{:016x}{:016x}{:016x}",
            rng.next(),
            rng.next(),
            rng.next(),
            rng.next()
        );
        t.push_str(&plant_line(&id, 1 + rng.below(1000) as u64));
    }
    write_graph(&root, &t);
    let fresh = Repo::open(&root).unwrap();
    let t0 = Instant::now();
    fresh.merge_preview("f", None).unwrap();
    let dt = t0.elapsed();
    eprintln!("RG2-9 merge_preview with a 127 MiB graph file: {dt:?}");
    assert!(dt.as_millis() < 500, "{dt:?} for one merge_preview");
}

/// RG2-10: cold cache on a long history: a hub with no `commit-graph` (every
/// repository made before this change, and every clone) answers the first
/// landing by working out the generations of the whole history. Compare
/// with a warm file. Run with `--ignored --nocapture`; the assertion is the
/// claim "landing stays fast".
#[test]
#[ignore = "timing; run by hand"]
fn rg2_10_cold_cache_landing_cost() {
    let (d, r, c0) = seeded();
    let root = root_of(&d);
    let mut tip = c0.clone();
    for i in 1..=3000u64 {
        tip = forge_f(&root, &r, &c0, &[tip], i);
    }
    r.create_branch("big", Some(&tip), &person()).unwrap();
    let hub = d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    r.push(&hub, "big", &person(), None, None).unwrap();
    let mut cold = vec![];
    let mut warm = vec![];
    for round in 0..6u64 {
        let cur = r.branches().unwrap()["big"].clone();
        let x = forge_f(&root, &r, &c0, &[cur], 10_000 + round);
        r.create_branch(&format!("next{round}"), Some(&x), &person())
            .unwrap();
        let _ = fs::remove_dir_all(graph_path(&hub));
        let t0 = Instant::now();
        r.land(&hub, &format!("next{round}"), "big", &person(), None, None)
            .unwrap();
        cold.push(t0.elapsed());
        r.pull(&hub, "big", false, &person(), None, None).ok();
        let cur = Repo::open(&hub).unwrap().branches().unwrap()["big"].clone();
        let y = forge_f(&root, &r, &c0, &[cur], 20_000 + round);
        r.create_branch(&format!("then{round}"), Some(&y), &person())
            .unwrap();
        let t0 = Instant::now();
        r.land(&hub, &format!("then{round}"), "big", &person(), None, None)
            .unwrap();
        warm.push(t0.elapsed());
        r.pull(&hub, "big", false, &person(), None, None).ok();
    }
    eprintln!("RG2-10 cold {cold:?}\nRG2-10 warm {warm:?}");
}

/// Review of PR #36: RG2-4's fix checks only the two endpoints. A cache that
/// deflates one commit in the middle of the pushed line (and numbers the
/// commits above it consistently) passes both endpoint checks, so the fast
/// walk prunes the real path and the hub refuses a plain fast-forward push
/// as "Behind", in every process, for good. Same reach as RG2-4: write
/// access to the hub's `.sc/local`.
#[test]
fn review_deflated_middle_commit_refuses_every_fast_forward_push() {
    let (d, a_repo, c1) = seeded();
    let a = root_of(&d);
    let hub = d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    write(&a, "x", "2\n");
    let c2 = commit(&a_repo, "c2");
    a_repo.push(&hub, "main", &person(), None, None).unwrap();
    let mut line = Vec::new();
    for i in 3..=5 {
        write(&a, "x", &format!("{i}\n"));
        line.push(commit(&a_repo, "c"));
    }
    // c1=1, c2=2 are true; c3 (child of c2) is planted as 1, and c4, c5
    // are numbered 1 + their parent, so each checks out locally.
    plant(
        &hub,
        &[
            (c1, 1),
            (c2, 2),
            (line[0].clone(), 1),
            (line[1].clone(), 2),
            (line[2].clone(), 3),
        ],
    );
    write(&a, "x", "6\n");
    commit(&a_repo, "c6");
    for _ in 0..2 {
        let res = a_repo.push(&hub, "main", &person(), None, None);
        assert!(
            res.is_ok(),
            "a plain fast-forward push was refused by a damaged cache on the hub: {:?}",
            res.err()
        );
    }
}

/// The review case again: the push that contradicts the cache also removes
/// it, so later pushes go back to the fast path instead of confirming
/// every answer with the slow walk forever.
#[test]
fn rg2_4b_contradicted_cache_is_removed() {
    let (d, a_repo, c1) = seeded();
    let a = root_of(&d);
    let hub = d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    write(&a, "x", "2\n");
    let c2 = commit(&a_repo, "c2");
    a_repo.push(&hub, "main", &person(), None, None).unwrap();
    let mut line = Vec::new();
    for i in 3..=5 {
        write(&a, "x", &format!("{i}\n"));
        line.push(commit(&a_repo, "c"));
    }
    let planted = plant_line(&line[0], 1);
    plant(
        &hub,
        &[
            (c1, 1),
            (c2, 2),
            (line[0].clone(), 1),
            (line[1].clone(), 2),
            (line[2].clone(), 3),
        ],
    );
    assert!(read_graph(&hub).contains(&planted));
    write(&a, "x", "6\n");
    commit(&a_repo, "c6");
    a_repo.push(&hub, "main", &person(), None, None).unwrap();
    assert!(
        !read_graph(&hub).contains(&planted),
        "the wrong number is still cached after a push contradicted it"
    );
}

/// The review case on `land`: the deflated middle commit must not turn a
/// fast-forward landing into a merge. `land` does not confirm the fast "no"
/// with a whole-history walk; the merge base (here the hub's own commit)
/// shows it was a fast-forward, and the cache is dropped.
#[test]
fn review_deflated_middle_commit_keeps_landings_fast_forward() {
    let (d, a_repo, c1) = seeded();
    let a = root_of(&d);
    let hub = d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    write(&a, "x", "2\n");
    let c2 = commit(&a_repo, "c2");
    a_repo.push(&hub, "main", &person(), None, None).unwrap();
    a_repo.switch("fb", None, true, &person()).unwrap();
    let mut line = Vec::new();
    for i in 3..=5 {
        write(&a, "x", &format!("{i}\n"));
        line.push(commit(&a_repo, "c"));
    }
    let planted = plant_line(&line[0], 1);
    plant(
        &hub,
        &[
            (c1, 1),
            (c2, 2),
            (line[0].clone(), 1),
            (line[1].clone(), 2),
            (line[2].clone(), 3),
        ],
    );
    write(&a, "x", "6\n");
    let c6 = commit(&a_repo, "c6");
    let res = a_repo
        .land(&hub, "fb", "main", &person(), None, None)
        .unwrap();
    assert_eq!(res.outcome, "fast-forward");
    let h = Repo::open(&hub).unwrap();
    assert_eq!(h.resolve("main").unwrap(), c6);
    assert!(!read_graph(&hub).contains(&planted));
}

/// Second review of PR #36: `range` stops as soon as nothing reachable only
/// from `theirs` is queued, so a commit below the merge base can be taken
/// as "new" before the mark from `ours` reaches it, and the edge that would
/// expose the wrong number is never checked. The merge base walk here ends
/// (every queued commit below the candidate) before it reads that edge too,
/// so nothing distrusts the file. An old agent commit, made before the rule
/// that now denies its path, is then judged as if the landing brought it,
/// and a clean landing is refused, every time. Issue #46.
///
/// Copied unchanged from the reviewer's commit b2da9d3 on
/// `claude/review2-pr36-tests` (session_01DUMY7qVKiNyb3mrB2EFhHJ).
#[test]
fn review2_inflated_range_refuses_a_clean_landing() {
    let (d, a_repo, c1) = seeded();
    let a = root_of(&d);
    let hub = d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    // X: an agent changes secret/x while no rule forbids it.
    write(&a, "secret/x", "1\n");
    let x = a_repo
        .commit(
            &CommitOpts {
                message: "agent work".into(),
                by: By {
                    person: Some("pat".into()),
                    agent: Some("claude".into()),
                    model: None,
                },
                ..Default::default()
            },
            None,
        )
        .unwrap()
        .id;
    // fb forks at X: Q changes y.
    a_repo.switch("fb", None, true, &person()).unwrap();
    write(&a, "y", "1\n");
    let q = commit(&a_repo, "q");
    // main: C adds the rule, D moves on; the hub gets main at D.
    a_repo.switch("main", None, false, &person()).unwrap();
    write(&a, ".sc-governance", "agent-deny * secret/**\n");
    let c = commit(&a_repo, "rule");
    write(&a, "x", "2\n");
    let dd = commit(&a_repo, "d");
    a_repo.push(&hub, "main", &person(), None, None).unwrap();
    // fb takes main in: M = merge(Q, D).
    a_repo.switch("fb", None, false, &person()).unwrap();
    let m = a_repo.merge("main", &person(), None).unwrap();
    assert_eq!(m.outcome, "merged");
    let m = m.commit.unwrap();
    // main moves on to G on the hub, so landing fb is a real merge whose
    // base is D and whose new commits are only Q and M.
    a_repo.switch("main", None, false, &person()).unwrap();
    write(&a, "x", "3\n");
    let g = commit(&a_repo, "g");
    a_repo.push(&hub, "main", &person(), None, None).unwrap();
    // Honest: c1=1 X=2 C=3 D=4 G=5 Q=3 M=5. Planted: X, Q, M and c1
    // inflated; every edge the walks read still checks out.
    plant(
        &hub,
        &[(c1, 6), (x, 10), (c, 3), (dd, 4), (g, 5), (q, 11), (m, 12)],
    );
    a_repo.switch("fb", None, false, &person()).unwrap();
    // Before #47 the first landing was refused, the cache kept, and the
    // next one refused the same way, so the branch could never land while
    // the file stayed.
    let res = a_repo
        .land(&hub, "fb", "main", &person(), None, None)
        .map(|r| r.outcome);
    assert!(
        res.is_ok(),
        "a clean landing was refused because of a damaged cache on the hub: {:?}",
        res.err()
    );
    assert_eq!(res.unwrap(), "landed");
}

/// Issue #46, the evidence path: an enlarged range in `sc evidence` counts
/// an old commit's author among a merge's authors, so a valid approval from
/// that person stops counting and the merge is reported as a violation.
/// Same history as `review2_inflated_range_refuses_a_clean_landing`; the
/// old commit X is bob's, and bob approves the merge it is not part of.
#[test]
fn issue_46_inflated_range_does_not_void_a_valid_approval_in_evidence() {
    let (d, r, c1) = seeded();
    let a = root_of(&d);
    let bob = sc::crypto::Key::generate().unwrap();
    let by = |n: &str| By {
        person: Some(n.into()),
        agent: None,
        model: None,
    };
    let commit_as = |msg: &str, who: &str| {
        r.commit(
            &CommitOpts {
                message: msg.into(),
                by: by(who),
                ..Default::default()
            },
            None,
        )
        .unwrap()
        .id
    };
    // X: bob changes x on main, before the rules exist.
    write(&a, "x", "2\n");
    let x = commit_as("bob's change", "bob");
    // fb forks at X: carol's Q changes a protected path.
    r.switch("fb", None, true, &person()).unwrap();
    write(&a, "build/out", "1\n");
    let q = commit_as("q", "carol");
    // main: C adds the rules (bob approves build/), D moves on.
    r.switch("main", None, false, &person()).unwrap();
    write(
        &a,
        ".sc-governance",
        &format!(
            "branch main\nprotect build/\napprover bob {}\n",
            sc::gov::public_key_hex(&bob).unwrap()
        ),
    );
    let c = commit_as("rules", "alice");
    write(&a, "x", "3\n");
    let dd = commit_as("d", "alice");
    // fb takes main in: M = merge(Q, D).
    r.switch("fb", None, false, &person()).unwrap();
    let m = r.merge("main", &by("carol"), None).unwrap();
    assert_eq!(m.outcome, "merged");
    let m = m.commit.unwrap();
    // main moves on to G; bob approves fb and it merges.
    r.switch("main", None, false, &person()).unwrap();
    write(&a, "x", "4\n");
    let g = commit_as("g", "alice");
    r.approve(&m, "main", &bob, "bob", false, "read it", &by("bob"))
        .unwrap();
    assert_eq!(r.merge("fb", &by("dave"), None).unwrap().outcome, "merged");
    let honest = r.evidence("main", 0, None).unwrap();
    assert!(honest.ok, "{honest:?}");
    // The same planted numbers as the landing test above.
    plant(
        &a,
        &[(c1, 6), (x, 10), (c, 3), (dd, 4), (g, 5), (q, 11), (m, 12)],
    );
    let fresh = Repo::open(&a).unwrap();
    let ev = fresh.evidence("main", 0, None).unwrap();
    assert!(
        ev.ok,
        "a damaged cache made a valid approval look like the author's own: {:?}",
        ev.commits
            .iter()
            .filter(|c| !c.ok)
            .map(|c| &c.problem)
            .collect::<Vec<_>>()
    );
}

/// From the review of PR #47, re-committed by a later author: when the exact
/// range contradicts the fast one, the damaged `commit-graph` must be
/// removed, as every other inconsistency removes it. Same history as
/// `review2_inflated_range_refuses_a_clean_landing`; nothing else tested
/// the `distrust_graph()` call.
#[test]
fn review3_confirmed_refusal_drops_the_damaged_cache() {
    let (d, a_repo, c1) = seeded();
    let a = root_of(&d);
    let hub = d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    // X: an agent changes secret/x while no rule forbids it.
    write(&a, "secret/x", "1\n");
    let x = a_repo
        .commit(
            &CommitOpts {
                message: "agent work".into(),
                by: By {
                    person: Some("pat".into()),
                    agent: Some("claude".into()),
                    model: None,
                },
                ..Default::default()
            },
            None,
        )
        .unwrap()
        .id;
    // fb forks at X: Q changes y.
    a_repo.switch("fb", None, true, &person()).unwrap();
    write(&a, "y", "1\n");
    let q = commit(&a_repo, "q");
    // main: C adds the rule, D moves on; the hub gets main at D.
    a_repo.switch("main", None, false, &person()).unwrap();
    write(&a, ".sc-governance", "agent-deny * secret/**\n");
    let c = commit(&a_repo, "rule");
    write(&a, "x", "2\n");
    let dd = commit(&a_repo, "d");
    a_repo.push(&hub, "main", &person(), None, None).unwrap();
    // fb takes main in: M = merge(Q, D).
    a_repo.switch("fb", None, false, &person()).unwrap();
    let m = a_repo.merge("main", &person(), None).unwrap();
    assert_eq!(m.outcome, "merged");
    let m = m.commit.unwrap();
    // main moves on to G on the hub, so landing fb is a real merge whose
    // base is D and whose new commits are only Q and M.
    a_repo.switch("main", None, false, &person()).unwrap();
    write(&a, "x", "3\n");
    let g = commit(&a_repo, "g");
    a_repo.push(&hub, "main", &person(), None, None).unwrap();
    // Honest: c1=1 X=2 C=3 D=4 G=5 Q=3 M=5. Planted: X, Q, M and c1
    // inflated; every edge the walks read still checks out.
    plant(
        &hub,
        &[
            (c1, 6),
            (x.clone(), 10),
            (c, 3),
            (dd, 4),
            (g, 5),
            (q, 11),
            (m, 12),
        ],
    );
    a_repo.switch("fb", None, false, &person()).unwrap();
    // Before #47 the first landing was refused, the cache kept, and the
    // next one refused the same way, so the branch could never land while
    // the file stayed.
    let res = a_repo
        .land(&hub, "fb", "main", &person(), None, None)
        .map(|r| r.outcome);
    assert!(
        res.is_ok(),
        "a clean landing was refused because of a damaged cache on the hub: {:?}",
        res.err()
    );
    assert_eq!(res.unwrap(), "landed");
    // The exact walk contradicted the file, so it is removed like any other
    // inconsistency: later refusals don't pay the exact walk again.
    assert!(
        !read_graph(&hub).contains(&plant_line(&x, 10)),
        "the hub still caches the wrong number after a refusal was contradicted"
    );
}
