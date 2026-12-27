//! Red team for the remote's rules index (`local/rules-index`, issue #30);
//! see docs/security/redteam/2026-12-12-rules-index.md. Each test asserts
//! the secure behaviour, so a failing test is a confirmed finding.

mod growth;

use sc::crypto;
use sc::repo::{By, CommitOpts, Repo, RepoError};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct W {
    _d: tempfile::TempDir,
    root: PathBuf,
    repo: Repo,
    h: PathBuf,
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}
fn put(w: &W, p: &str, s: &str) {
    let f = w.root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}
fn commit(w: &W, msg: &str, by: By) -> String {
    w.repo
        .commit(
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
const FREEZE_LATER: &str = "freeze later 2000-01-01 2999-12-31\n";

/// A client with `main` (public rules `gov`) pushed to an empty bare hub.
fn world(gov: &str) -> W {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    let h = d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    let w = W {
        _d: d,
        root,
        repo,
        h,
    };
    put(&w, ".sc-visibility", "public **\n");
    put(&w, ".sc-governance", gov);
    put(&w, "a", "1\n");
    commit(&w, "init", person("root"));
    push(&w, "main").unwrap();
    w
}
fn push(w: &W, b: &str) -> Result<sc::repo::SyncResult, RepoError> {
    w.repo.push(&w.h, b, &person("p"), None, None)
}
fn index_path(w: &W) -> PathBuf {
    w.h.join(".sc/local/rules-index")
}
fn index_lines(w: &W) -> Vec<String> {
    fs::read_to_string(index_path(w))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}
fn refused(r: &Result<sc::repo::SyncResult, RepoError>) -> bool {
    matches!(r, Err(RepoError::Governance(m)) if m.contains("frozen"))
}
/// A branch `name` from main whose own rules say nothing (a person drops
/// them), pushed new: only the remote's other branches can stop it.
fn evader(w: &W, name: &str) -> Result<sc::repo::SyncResult, RepoError> {
    w.repo.switch("main", None, false, &person("p")).unwrap();
    let exists = w.repo.branches().unwrap().contains_key(name);
    w.repo.switch(name, None, !exists, &person("p")).unwrap();
    put(w, ".sc-governance", "\n");
    put(
        w,
        "work.txt",
        &format!("{name}{}", Instant::now().elapsed().as_nanos()),
    );
    put(
        w,
        "stamp.txt",
        &format!("{:?}", std::time::SystemTime::now()),
    );
    commit(w, "work", person("p"));
    let r = push(w, name);
    w.repo.switch("main", None, false, &person("p")).unwrap();
    r
}
/// A branch `name` with its own rules text, pushed.
fn branch_with_rules(w: &W, name: &str, rules: &str) -> String {
    w.repo.switch("main", None, false, &person("p")).unwrap();
    w.repo.switch(name, None, true, &person("p")).unwrap();
    put(w, ".sc-governance", rules);
    let id = commit(w, "rules", person("p"));
    push(w, name).unwrap();
    w.repo.switch("main", None, false, &person("p")).unwrap();
    id
}

// ---- hand-made objects (what a hostile pusher can send) ----

fn put_obj(w: &W, kind: &str, payload: &[u8]) -> String {
    let mut full = format!("sc-{kind}\n").into_bytes();
    full.extend_from_slice(payload);
    let id = crypto::hex(&crypto::public_id(&full));
    let p = w.root.join(".sc/objects").join(&id[..2]).join(&id[2..]);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, full).unwrap();
    id
}
fn set_ref(w: &W, b: &str, id: &str) {
    let p = w.root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"][b] = id.into();
    fs::write(&p, refs.to_string()).unwrap();
}
fn craft_commit(w: &W, tree: &str, format: u32) -> String {
    let main = w.repo.branches().unwrap()["main"].clone();
    let c = serde_json::json!({
        "format": format, "parents": [main], "tree": tree,
        "message": "crafted", "by": {"person": "p"}, "time": 1
    });
    put_obj(w, "commit", c.to_string().as_bytes())
}
fn craft_tree(w: &W, files: &[(&str, &str)], dirs: &[(&str, &str)]) -> String {
    let f: serde_json::Map<_, _> = files
        .iter()
        .map(|(k, v)| (k.to_string(), (*v).into()))
        .collect();
    let d: serde_json::Map<_, _> = dirs
        .iter()
        .map(|(k, v)| (k.to_string(), (*v).into()))
        .collect();
    let mut t = serde_json::json!({ "files": f });
    if !d.is_empty() {
        t["dirs"] = d.into();
    }
    put_obj(w, "tree", t.to_string().as_bytes())
}
/// Pushes a crafted commit as branch `name`.
fn push_crafted(w: &W, name: &str, commit: &str) -> Result<sc::repo::SyncResult, RepoError> {
    set_ref(w, name, commit);
    push(w, name)
}

// ---- A. a frozen branch created now that was refused before ----

/// RR-1: a format 1 commit keeps one flat tree (whole paths as names). The
/// index reads the root node's `files` for `.sc-governance`, which is where
/// the flat tree keeps it, so the freeze in it must still count.
#[test]
fn rr_1_format_1_flat_tree_rules_still_freeze() {
    let w = world("\n");
    let gov = put_obj(&w, "blob", FREEZE_LATER.as_bytes());
    let a = put_obj(&w, "blob", b"1\n");
    let t = craft_tree(&w, &[(".sc-governance", &gov), ("src/a", &a)], &[]);
    let c = craft_commit(&w, &t, 1);
    push_crafted(&w, "old", &c).unwrap();
    let r = evader(&w, "later");
    assert!(refused(&r), "format 1 rules ignored: {r:?}");
}

/// RR-2: `.sc-governance` as a directory at the root, and as a file in a
/// subdirectory, are not rules. Both old and new code create `later`; the
/// test pins that nothing treats them as rules in either direction (no
/// error that locks every new branch out, no phantom freeze).
#[test]
fn rr_2_directory_or_nested_gov_is_not_rules() {
    let w = world("\n");
    let fr = put_obj(&w, "blob", FREEZE_LATER.as_bytes());
    let sub = craft_tree(&w, &[("x", &fr)], &[]);
    let t = craft_tree(&w, &[], &[(".sc-governance", &sub)]);
    let c = craft_commit(&w, &t, 2);
    push_crafted(&w, "dirgov", &c).unwrap();
    let nested = craft_tree(&w, &[(".sc-governance", &fr)], &[]);
    let t2 = craft_tree(&w, &[], &[("sub", &nested)]);
    let c2 = craft_commit(&w, &t2, 2);
    push_crafted(&w, "nestedgov", &c2).unwrap();
    let r = evader(&w, "later");
    assert!(
        r.is_ok(),
        "a non-root .sc-governance changed the outcome: {r:?}"
    );
}

/// RR-3: a root tree that holds `.sc-governance` as a file AND as a
/// directory. The old full read refused the whole tree (a file and a
/// directory of one name); the index only looks at the file, so the
/// branch's freeze must still be read, and fail closed or freeze, never
/// let `later` through.
#[test]
fn rr_3_file_and_directory_of_one_name_never_hide_a_freeze() {
    let w = world("\n");
    let fr = put_obj(&w, "blob", FREEZE_LATER.as_bytes());
    let sub = craft_tree(&w, &[("x", &fr)], &[]);
    let t = craft_tree(&w, &[(".sc-governance", &fr)], &[(".sc-governance", &sub)]);
    let c = craft_commit(&w, &t, 2);
    let pushed = push_crafted(&w, "twin", &c);
    if pushed.is_err() {
        return; // refused at the door: nothing to attack
    }
    let r = evader(&w, "later");
    assert!(
        refused(&r) || r.is_err(),
        "a freeze next to a clashing directory was skipped: {r:?}"
    );
}

/// RR-4: three branches, two share a rules blob with no freeze, one has a
/// freeze in a different blob, listed after them. The skip of a seen blob
/// must not stop the walk.
#[test]
fn rr_4_shared_blob_skip_does_not_hide_a_later_freeze() {
    let w = world("\n");
    branch_with_rules(&w, "a1", "# same\n");
    branch_with_rules(&w, "a2", "# same\n");
    branch_with_rules(&w, "zz", FREEZE_LATER);
    let r = evader(&w, "later");
    assert!(refused(&r), "freeze after shared blobs missed: {r:?}");
}

/// RR-5: a freeze in rules whose blob another branch also uses, where the
/// first branch to use it is the one the remote reads. Same blob, same
/// text: the freeze must apply whichever branch comes first.
#[test]
fn rr_5_branches_sharing_a_frozen_blob_both_freeze() {
    let w = world("\n");
    branch_with_rules(&w, "a1", FREEZE_LATER);
    branch_with_rules(&w, "a2", FREEZE_LATER);
    let r = evader(&w, "later");
    assert!(refused(&r), "{r:?}");
    // And after a1 is gone from the walk's view (a2 moved on), a1's old
    // index entry must not matter.
    let r = evader(&w, "later2");
    assert!(r.is_ok(), "an unrelated name was refused: {r:?}");
}

// ---- B. what a pusher can put in the index ----

/// RR-6: every line the remote wrote says what the commit's tree says. A
/// pusher cannot make the remote record a wrong entry, because an entry
/// is a function of an object whose id is its hash.
#[test]
fn rr_6_every_index_line_matches_the_commit_it_names() {
    let w = world("# main\n");
    branch_with_rules(&w, "r1", FREEZE_LATER);
    branch_with_rules(&w, "r2", "# two\n");
    // A branch with no rules at all, and a pusher-built commit with a
    // private token but no public rules file.
    let a = put_obj(&w, "blob", b"1\n");
    let t = craft_tree(&w, &[("a", &a)], &[]);
    let c = craft_commit(&w, &t, 2);
    push_crafted(&w, "bare", &c).unwrap();
    evader(&w, "p1").unwrap();
    evader(&w, "p2").unwrap();
    let hub = Repo::open(&w.h).unwrap();
    let lines = index_lines(&w);
    assert!(lines.len() >= 4, "{lines:?}");
    for l in &lines {
        let (c, v) = l.split_once(' ').expect(l);
        let text = hub.read_file(c, ".sc-governance", None);
        match (v, text) {
            ("-", Err(_)) => {}
            ("?", _) => {}
            (b, Ok(t)) => {
                let mut full = b"sc-blob\n".to_vec();
                full.extend_from_slice(&t);
                assert_eq!(crypto::hex(&crypto::public_id(&full)), b, "{l}");
            }
            other => panic!("index line {l} disagrees with the commit: {other:?}"),
        }
    }
}

/// RR-7: torn lines (a write cut anywhere, with and without the newline,
/// and a hole of NULs) never turn into a valid-looking wrong entry, and
/// never eat the entry written after them into a wrong one.
#[test]
fn rr_7_torn_index_never_hides_a_freeze() {
    let w = world("\n");
    let dev = branch_with_rules(&w, "dev", FREEZE_LATER);
    evader(&w, "warm").unwrap();
    let before = fs::read_to_string(index_path(&w)).unwrap_or_default();
    let blob_line = before
        .lines()
        .find(|l| l.starts_with(&dev))
        .map(str::to_string);
    let full = blob_line.unwrap_or_else(|| format!("{dev} {}", "0".repeat(64)));
    for cut in [0, 1, 10, 64, 65, 66, 100, full.len() - 1, full.len()] {
        for tail in ["", "\n", "\0\0\0\0"] {
            let mut text = before.clone();
            text.push_str(&full[..cut]);
            text.push_str(tail);
            fs::write(index_path(&w), &text).unwrap();
            let name = format!("later{cut}x{}", tail.len());
            // The freeze is for `later`, not for this name: ask with a
            // fresh world each time would be slow, so check `later` itself
            // and that nothing is created.
            let _ = name;
            let r = evader(&w, "later");
            assert!(refused(&r), "cut {cut} tail {tail:?}: {r:?}");
        }
    }
}

/// RR-8: the remote's index says `-` (no rules) for a commit that has a
/// freeze. Only someone who can write the remote's `.sc/local` can do
/// that (T125 says so; the same actor can edit refs.json, T55), but the
/// lie leaves no trace and costs nothing: a branch read directly would
/// have shown the freeze.
#[test]
#[ignore = "RR-8 CONFIRMED, not fixed (named reason): checking an index line costs the tree read the index exists to avoid, and whoever can write the remote's .sc/local can already edit refs.json and the rules (T55, T125). See docs/security/redteam/2026-12-12-rules-index.md"]
fn rr_8_a_lie_in_the_index_hides_a_freeze() {
    let w = world("\n");
    let dev = branch_with_rules(&w, "dev", FREEZE_LATER);
    let _ = fs::remove_file(index_path(&w));
    // Fill the index honestly, then flip dev's entry.
    let r = evader(&w, "other");
    assert!(r.is_ok(), "{r:?}");
    let text = fs::read_to_string(index_path(&w)).unwrap();
    let lied: String = text
        .lines()
        .map(|l| {
            if l.starts_with(&dev) {
                format!("{dev} -\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    assert_ne!(text, lied, "dev's entry was in the index");
    fs::write(index_path(&w), lied).unwrap();
    let r = evader(&w, "later");
    assert!(
        refused(&r),
        "an index line the remote cannot check hid dev's freeze: {r:?}"
    );
}

// ---- C. size, speed, concurrency ----

/// RR-9: the index only ever grows: a tip that has moved on, or a branch
/// that was deleted, keeps its line. One live branch moving 40 times with a
/// new branch pushed between each leaves ~40 dead lines.
#[test]
fn rr_9_index_keeps_lines_for_tips_that_are_gone() {
    let w = world("\n");
    for i in 0..40 {
        w.repo.switch("main", None, false, &person("p")).unwrap();
        w.repo.switch("mover", None, i == 0, &person("p")).unwrap();
        put(&w, "m.txt", &format!("{i}\n"));
        commit(&w, "move", person("p"));
        push(&w, "mover").unwrap();
        evader(&w, &format!("n{i}")).unwrap();
    }
    let live = Repo::open(&w.h).unwrap().branches().unwrap();
    let n = index_lines(&w).len();
    assert!(
        n <= live.len() + 8,
        "{n} index lines for {} live branches: dead tips are never dropped",
        live.len()
    );
}

/// RR-10: past the 64 MiB read cap the index is not read at all, but every
/// push still appends to it (all branches again, not only new ones): it
/// then grows without bound and each push also reads 64 MiB for nothing.
/// ~500,000 distinct tips (one per landing) get there; the file is filled
/// directly here to stand for them.
#[test]
fn rr_10_index_past_the_read_cap_stops_growing() {
    let w = world("\n");
    evader(&w, "warm").unwrap();
    let junk: String = (0..(66usize << 20) / 66)
        .map(|i| format!("{i:064x} -\n"))
        .collect();
    fs::write(index_path(&w), junk).unwrap();
    let before = fs::metadata(index_path(&w)).unwrap().len();
    assert!(before > 64 << 20);
    evader(&w, "n1").unwrap();
    evader(&w, "n2").unwrap();
    let after = fs::metadata(index_path(&w)).unwrap().len();
    assert!(
        after <= before,
        "the unread index grew by {} bytes in two pushes",
        after - before
    );
}

/// RR-11: loading cost. The index is read and parsed whole on every push of
/// a new branch, and holds a line per tip ever seen, so a hub with 3
/// branches and a long history of moves pays for the history, not the
/// branches. 200,000 lines (13 MB: more than 16 MB is not read at all, RR-10)
/// must not make a push of a new branch much slower: the first one reads them
/// and drops them.
#[test]
fn rr_11_a_large_index_slows_every_new_branch_push() {
    let (small, large) = (world("\n"), world("\n"));
    for w in [&small, &large] {
        evader(w, "warm").unwrap();
    }
    let dead: String = (0..200_000).map(|i| format!("{i:064x} -\n")).collect();
    let time = |w: &W, n: &str| {
        let t = growth::Clock::start();
        evader(w, n).unwrap();
        t.elapsed()
    };
    let (mut base, mut big) = (Duration::MAX, Duration::MAX);
    // In turns, so that a machine that is busy for a while slows both. A cost
    // that is really there is there in every round.
    for round in 0..8 {
        let live = fs::read_to_string(index_path(&large)).unwrap();
        fs::write(index_path(&large), live + &dead).unwrap();
        evader(&large, &format!("first{round}")).unwrap();
        // However fast this machine reads them: they are not there to read.
        let (lines, tips) = (index_lines(&large).len(), 3 + 5 * round);
        assert!(lines <= tips, "{lines} lines are left for {tips} branches");
        for i in 0..4 {
            let n = format!("r{round}x{i}");
            base = base.min(time(&small, &n));
            big = big.min(time(&large, &n));
        }
        if round > 0 && big < base * 2 + Duration::from_millis(15) {
            return;
        }
    }
    panic!("push of a new branch: {base:?} with a small index, {big:?} with 200k lines");
}

fn timed_probe(w: &W, n: usize) -> std::time::Duration {
    (0..5)
        .map(|i| {
            let t = Instant::now();
            evader(w, &format!("probe{n}x{i}")).unwrap();
            t.elapsed()
        })
        .min()
        .unwrap()
}
/// A hub with `n` branches whose rules text is the same (`same`) or unique,
/// each with a tree of 300 files.
fn crowded(n: usize, same: bool) -> W {
    let w = world("# main\n");
    for i in 0..300 {
        put(&w, &format!("src/f{i}.rs"), "x\n");
    }
    commit(&w, "files", person("root"));
    push(&w, "main").unwrap();
    for i in 0..n {
        let rules = if same {
            "# main\n".to_string()
        } else {
            format!("# branch {i}\n")
        };
        w.repo.switch("main", None, false, &person("p")).unwrap();
        w.repo
            .switch(&format!("t{i}"), None, true, &person("p"))
            .unwrap();
        put(&w, ".sc-governance", &rules);
        put(&w, &format!("t{i}.txt"), "t\n");
        commit(&w, "t", person("p"));
        push(&w, &format!("t{i}")).unwrap();
    }
    w.repo.switch("main", None, false, &person("p")).unwrap();
    w
}

/// RR-12: the index only skips branches that share a rules blob. A pusher
/// who gives each branch its own rules text (a comment line) puts every
/// push of a new branch back to the old cost: a full tree read per branch.
#[test]
fn rr_12_unique_rules_per_branch_defeat_the_index() {
    let n = 150;
    // Made side by side; what is timed comes after.
    let (same, uniq) = std::thread::scope(|s| {
        let uniq = s.spawn(|| crowded(n, false));
        (crowded(n, true), uniq.join().unwrap())
    });
    // Warm both indexes, then compare.
    evader(&same, "warm").unwrap();
    evader(&uniq, "warm").unwrap();
    let ts = timed_probe(&same, 1);
    let tu = timed_probe(&uniq, 1);
    assert!(
        tu < ts * 3,
        "{n} branches, 300 files each: {ts:?} with shared rules, {tu:?} with a rules comment unique to each branch"
    );
}

/// RR-13: pushes of new branches at the same moment from several clients
/// leave a well-formed index with no duplicate commit lines (the lock
/// serialises them), and still stop `later`.
#[test]
fn rr_13_concurrent_new_branch_pushes_keep_the_index_sound() {
    let w = world("\n");
    branch_with_rules(&w, "dev", FREEZE_LATER);
    let clones: Vec<_> = (0..8)
        .map(|i| {
            let dst = w._d.path().join(format!("c{i}"));
            let (c, _) = Repo::clone_from(&w.h, &dst, &person("p"), None, None).unwrap();
            c.switch(&format!("n{i}"), None, true, &person("p"))
                .unwrap();
            fs::write(dst.join(".sc-governance"), "\n").unwrap();
            fs::write(dst.join(format!("w{i}")), "w\n").unwrap();
            c.commit(
                &CommitOpts {
                    message: "w".into(),
                    by: person("p"),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            c
        })
        .collect();
    std::thread::scope(|s| {
        for (i, c) in clones.iter().enumerate() {
            let h = w.h.clone();
            s.spawn(move || {
                c.push(&h, &format!("n{i}"), &person("p"), None, None)
                    .unwrap();
            });
        }
    });
    let lines = index_lines(&w);
    let mut ids = std::collections::HashSet::new();
    for l in &lines {
        let (c, v) = l
            .split_once(' ')
            .unwrap_or_else(|| panic!("bad line {l:?}"));
        assert_eq!(c.len(), 64, "{l:?}");
        assert!(v == "-" || v == "?" || v.len() == 64, "{l:?}");
        assert!(ids.insert(c.to_string()), "duplicate entry for {c}");
    }
    let r = evader(&w, "later");
    assert!(refused(&r), "{r:?}");
}

/// RR-14: a branch whose tree is damaged below the root (a file where a
/// directory is needed, a duplicate path) used to fail every push of a
/// new branch, because the old code read each branch in full. With the
/// index, a `-` entry hides the damage: the remote keeps taking branches
/// on top of a corrupt tree. Not a freeze bypass; the remote's own
/// `fsck` still sees it.
#[test]
fn rr_14_damage_below_the_root_no_longer_stops_new_branches() {
    let w = world("\n");
    let x = put_obj(&w, "blob", b"x\n");
    // A directory whose name has a slash is refused by the full read.
    let bad = craft_tree(&w, &[("a/b", &x)], &[]);
    let t = craft_tree(&w, &[], &[("d", &bad)]);
    let c = craft_commit(&w, &t, 2);
    let pushed = push_crafted(&w, "damaged", &c);
    if pushed.is_err() {
        // The remote refuses such a tree at the door: nothing to attack.
        return;
    }
    let r = evader(&w, "later");
    assert!(
        r.is_err(),
        "a branch with an unreadable tree is skipped by the index (old code refused every new branch): {r:?}"
    );
}

// ---- D. things the tests cannot reach from here ----

/// RR-15 (measurement, not a pass/fail attack): is the persistent index
/// worth its trust? Same hub, same push, with the index deleted before
/// every push (each push then reads commit + root tree of every branch,
/// which is all the index saves) against a warm index. Ignored: timings
/// only. Run with `-- --ignored --nocapture`.
#[test]
#[ignore = "measurement"]
fn rr_15_how_much_does_the_persistent_index_save() {
    let w = crowded(600, true);
    evader(&w, "warm").unwrap();
    let warm = timed_probe(&w, 2);
    let cold = (0..5)
        .map(|i| {
            let _ = fs::remove_file(index_path(&w));
            let t = Instant::now();
            evader(&w, &format!("cold{i}")).unwrap();
            t.elapsed()
        })
        .min()
        .unwrap();
    println!("600 branches: warm index {warm:?}, index deleted before each push {cold:?}");
}
