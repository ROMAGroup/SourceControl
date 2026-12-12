# Red team: five review fixes (#24, #25, #27, #28, #29)

Scope: the branch diffs against `origin/main` of
`claude/review-freeze-new-branch` (#25, RF-6b),
`claude/review-import-governance` (#28, T123),
`claude/review-pull-into-hub-locks` (#29, T121 extended),
`claude/review-case-fold-sigma` (#24, RA-5c) and
`claude/review-superscript-device-names` (#27, T116).
Each test asserts the secure or documented behaviour, so a failing test is a
confirmed finding. They were run in a worktree of each branch; nothing was
fixed, committed or pushed. Test code is at the end. Tests named `rv_*`.

Runs (each on its own branch):
- #25 `cargo test -p sc --test redteam_freeze`: 21 passed, 3 failed (`rv_1`, `rv_2`, `rv_3`).
- #28 `cargo test -p sc --test git_bridge`: 15 passed, 1 failed (`rv_4`).
- #29 `cargo test -p sc --test locks`: 19 passed, 1 failed (`rv_6`).
- #24 `cargo test -p sc --test redteam_agents`: 19 passed, 2 failed (`rv_8`, `rv_9`).
- #27 `cargo test -p sc --test redteam_integrity rv_`: 1 failed (`rv_10`).

Severity follows the role brief: critical = plaintext or key exposure, or silent data loss.

## CONFIRMED

| # | PR | Status | Sev | Finding | Test | Suggested fix |
|---|----|--------|-----|---------|------|---------------|
| RV-1 | #25 | CONFIRMED, Fixed (#25) | Medium | RF-6b reads the remote's rules from `refs.head`. `sc init --bare` leaves HEAD on `main` and nothing ever moves it. A team whose only branch is `trunk` never has `main` at the hub, so `here` is `Governance::default()` and the pusher's own rules (with the freeze dropped) decide alone. The branch is created. | `redteam_freeze::rv_1_new_frozen_branch_when_the_hub_head_names_a_missing_branch` | Read the freeze from every branch the remote has (union of `frozen(branch, today)` over `refs.branches`), not only HEAD's. That also covers RV-2. Or fail closed when HEAD names a missing branch and other branches exist. |
| RV-2 | #25 | CONFIRMED (design, RF-22), Fixed (#25) | Low | The freeze is written in a non-HEAD branch's rules (`dev`'s `.sc-governance` freezes `later`; `main`'s does not). Only HEAD's and the tip's rules are read, so `later` is created from unapproved commits. Whether a freeze in `dev`'s rules should bind `later` is undocumented (RF-22 left it open). | `redteam_freeze::rv_2_new_frozen_branch_frozen_only_in_a_non_head_branch` | Same as RV-1, or document in governance.md that only HEAD's rules and the tip's rules can freeze a new branch. |
| RV-3 | (pre-existing; #29's class) | CONFIRMED, Not fixed (reason below) | Medium | A `sc pull` run in the hub moves a frozen (or protected, or held) branch with no judging. The push of the same commit is refused. #29 adds the lock check to this path but not the branch rules. Whoever runs it has a shell on the hub (near T55), but it is an ordinary command, and #29's docs now say a pull in the hub "is checked the same way" as a push. | `redteam_freeze::rv_3_a_pull_in_the_hub_moves_a_frozen_branch_unjudged` | In `pull`, when `self.remote().is_none()`, also call `check_received_rules` (from #28) before moving. Or limit #29's docs wording to locks. |
| RV-4 | #28 | CONFIRMED, Fixed (#28) | Medium | The agent check runs only when the branch already exists here (`if let (Some(agent), Some(o))`). An agent that cannot commit a change to an `agent-deny` path, on any branch (the test shows a direct commit on a side branch is refused), imports that change as a **new** Git branch. The same works for `.sc-governance`. T123 says the agent "could not commit" it; through a new branch it can. | `git_bridge::rv_4_an_agent_imports_a_denied_change_as_a_new_branch` | For `old == None`, diff against the branch's fork point: the newest ancestor of `new` that a branch here already has (or the current HEAD's tip), and use that commit's governance. With no common ancestor and a non-empty repository, refuse an agent import of a new branch that touches `.sc-governance` or denied paths. |
| RV-6 | #29 | CONFIRMED, Fixed (#29) | Low | `sc undo` run twice in the hub (undo, then undo the undo) puts back a commit made before the lock. A push of the same commit is refused. Undo moves branches in the repository that holds the locks and is never checked against them. The same applies to `create_branch` at a commit no branch has (for example an undone one). | `locks::rv_6_undo_of_an_undo_in_the_hub_brings_back_a_change_over_a_lock` | In `undo`, when `self.remote().is_none()` and the target is not an ancestor of the current tip, call `check_received_locks(refs, current, target)`. Do the same in `create_branch` with `old = None`. |
| RV-8 | #24 | CONFIRMED (regression), Fixed (#24) | Low | Capital sharp s `ẞ` (U+1E9E) and `ß`: `main` folds both to `ß` and refuses the pair. Upper-then-lower sends `ß` to `ss` but `ẞ` only to `ß` (upper(`ẞ`) is `ẞ`), so the pair now **lands**. macOS case folding joins them. A plain commit still refuses it, through its own separate `to_lowercase` pass; landings, imports and lock matching (`fold_name` in locks.rs) do not. An enumeration of all scalar values found this to be the only pair that the old fold joined and the new one splits, and `ẞ` the only character where the new fold is not idempotent. | `redteam_agents::rv_8_capital_sharp_s_and_sharp_s_land_as_twins` | Apply the per-character upper→lower step twice (`ẞ`→`ß`→`ss`), or to a fixed point. |
| RV-9 | (pre-existing, same function as #24) | CONFIRMED, Fixed (#24) | Low | Folding runs after NFC, and a case change can leave a string that NFC would compose. `ΐ` (U+0390) folds to `ΐ` decomposed, and `Ϊ́` (U+03AA U+0301) folds to `ΐ` (U+03CA U+0301). They are canonically equivalent (one name on macOS) but differ as strings, so a commit holding both is accepted. `main` has the same gap. | `redteam_agents::rv_9_fold_result_is_not_normalised_again` | `nfc(fold(fold(nfc(s))))`: normalise again after the case steps (NFD works too). Fix it with RV-8. |
| RV-10 | #27 | CONFIRMED, Not fixed (reason below) | Low | A commit holding `COM¹.txt`, made by a client that skips the new check (an older `sc` during rollout, or T55), reaches the shared `main` by push, and by `sc land` when the landing fast-forwards. The "landed tree" check runs only on the merge-commit path; a fast-forward goes straight to `receive_locked`. The PR says landings are covered. The same gap exists for `WINDOWS_FORBIDDEN` characters and NFC/case-fold twins (the receive side only runs the read-side check). | `redteam_integrity::rv_10_superscript_device_name_reaches_the_remote_by_push_and_ff_land` | In `check_received_rules` (or `receive_locked`), run `check_checkout_paths(.., true)` on the tip's tree when the tip is new, at least when the old tip's tree passed that check. Otherwise, narrow the PR's claim to "landings that merge". |

## REFUTED

| # | PR | Attack | Why it failed | Test |
|---|----|--------|---------------|------|
| RV-5 | #28 | False refusals for legitimate imports: a person re-imports onto an unprotected branch with `agent-deny` rules and changes to `.sc-governance`, a new feature branch, and an agent importing work outside its denied paths | All accepted. The agent rule applies only to an agent importer; the branch rules apply only to protected, held or frozen branches. | `git_bridge::rv_5_a_person_import_with_rule_changes_still_works` |
| RV-7 | #29 | Normal pull and clone broken: `clone_from` pulls every branch **before** `set_remote`, so the new check runs inside a fresh clone | It reads the new clone's own lock table, which is empty, so it returns at once. Clone and pull of a hub with locks, and with old changes to a locked file by others, still work. | `locks::rv_7_cloning_a_hub_with_locks_and_old_changes_still_works` |
| RV-11 | #27 | Existing history with a `COM¹` name made unreadable | `read_tree` calls `check_checkout_paths(.., false)`, and the superscript rule runs only with `fold_dirs`. A clone of a hub holding `COM¹.txt` works. | inside `rv_10` (the clone step) |
| RV-12 | #25 × #28 | Bad interaction in `receive_locked` | `git merge-tree` of the two branches is clean. The RF-6b lines land inside #28's `check_received_rules`, so pushes and imports of new branches both get them. Either merge order works with no hand resolution. | `git merge-tree --write-tree origin/claude/review-import-governance origin/claude/review-freeze-new-branch` (clean, RF-6b present) |
| RV-13 | #28 | The agent drops `agent-deny` in one imported commit, changes `ci/**` in the next, and restores the rules | Rules come from the branch's old tip and the check is on the net diff, so the `ci/**` change is refused. | by reading; the PR's own `an_agent_cannot_import_*` covers the single-step case |
| RV-14 | #28 | Private denied path missed because `snapshot_visible` without a vault shows only public files | An import with private files needs the vault (`NeedVault`), or with `skip_private` it does not import them at all. With the vault, `snapshot_visible` includes private paths. | by reading `git.rs` (`have_vault`/`skip_private`) |
| RV-15 | #29 | Fast-forward merge in the hub skips the new check | The check runs before the fast-forward branch of `merge`. | PR's `t121_a_merge_in_the_shared_repository_*` |
| RV-16 | #29 | Push to a non-bare remote, land, import, fetch | Push and land go through `receive_locked`/`land_here`, which already check locks. Import checks locks (RL-15). There is no fetch command. | existing `t121_*` |
| RV-17 | #24 | Other pairs that lower case joined but the new fold splits | Exhaustive enumeration of every `char`: only `ß`/`ẞ` (RV-8). | standalone enumeration (not kept) |

## OPEN

| # | PR | Item | Note |
|---|----|------|------|
| RV-18 | #24 | New false refusals from multi-character upper case: `ß`/`ss` (`straße.txt` vs `strasse.txt`), `ﬁ`/`fi`, `ᾳ`/`αι`, `և`/`եւ` (102 characters expand) | NTFS's upcase table keeps these apart. APFS joins them only if it uses full case folding, which I could not confirm. At worst this refuses trees that work on Windows: annoying, not unsafe. If APFS uses simple folding, a fold that uses Unicode simple case folding would be exact. |
| RV-19 | #29 | `pull` in the hub on diverged history without `--take-remote` now fails with `FileLocked` instead of reporting `diverged` | Nothing moves either way. This is a UX change, not a hole. |
| RV-20 | #29 | A repository that has a remote and is used as a hub by its own clones (a middle repository) skips the check on its pulls from other paths | Its clients' pushes are checked against the end-of-chain table, and the end hub re-checks on push. Not tested. |
| RV-21 | #27 | `COM¹ .txt` (space before the extension), `CONIN$`, `CONOUT$` | Win32 `RtlIsDosDeviceName_U` strips trailing spaces after the extension, so `COM1 .txt` may be a device. `bad_component` misses that for ASCII too (pre-existing). Could not test on Windows. |
| RV-22 | #27 | A repository whose tree already holds `COM¹*` refuses every new commit and non-fast-forward landing until the file is renamed. A Git re-import of a repository that still holds it is refused. | Same "new data only" semantics as `WINDOWS_FORBIDDEN`; intended, but not stated in docs. |
| RV-23 | #28 | Imports onto a protected branch are always refused (Git commits are direct commits; the judge wants approved merges) | Consistent with push, but it ends Git→SourceControl sync for protected branches. docs/git-bridge.md should say: import to a side branch, then merge with approvals. |

## Fixes (build stage, each in its own PR)

Each fix was proved by the red-team test failing on the branch without it
and passing with it, then `cargo xtask check` on that branch.

| # | Result | Fix | Test |
|---|--------|-----|------|
| RV-1, RV-2 | Fixed in #25 | A new branch's freeze is read from the pushed tip's rules and from the rules of every branch the remote has, not only HEAD's. governance.md says so. | `redteam_freeze::rv_1_new_frozen_branch_when_the_hub_head_names_a_missing_branch`, `redteam_freeze::rv_2_new_frozen_branch_frozen_only_in_a_non_head_branch` |
| RV-3 | Not fixed: named reason | Judging branch rules on a pull in the hub does not fit #25: `pull` is also how `clone_from` fills a fresh clone (before its remote is set), a diverged `--take-remote` pull has no single forward range to judge, and the code it needs (`check_received_rules`) arrives with #28. It needs its own change with those cases designed and tested. #29's docs now say a pull in the hub is checked against locks only, not branch rules. Recorded as T124 (not mitigated). | `redteam_freeze::rv_3_*` not added (it fails until fixed) |
| RV-4 | Fixed in #28 | For a branch new here, the agent check diffs against its fork point (the nearest ancestor of the new tip that a branch here has) under that commit's rules; with no shared history, against the empty tree under the rules of every branch here (not the working tree's file, which the agent can edit). An empty repository's first import is not checked, as its first push is not. git-bridge.md and T123 updated. | `git_bridge::rv_4_an_agent_imports_a_denied_change_as_a_new_branch`, `git_bridge::rv_4b_an_agent_imports_a_denied_path_on_unrelated_history` (and `rv_5_*` for legitimate use) |
| RV-6 | Fixed in #29 | In the repository that holds the locks (no remote), `undo` checks the commits it brings back, and `create_branch` checks a commit no branch has, with `check_received_locks`. locks.md and T121 updated. | `locks::rv_6_undo_of_an_undo_in_the_hub_brings_back_a_change_over_a_lock`, `locks::rv_6b_a_branch_at_an_undone_commit_in_the_hub_is_checked_against_locks` (and `rv_7_*` for legitimate use) |
| RV-8, RV-9 | Fixed in #24 | `fold_name` runs the per-character upper-then-lower step twice (`ẞ` to `ß` to `ss`) and NFC again at the end. A check over every scalar value (Python's Unicode tables) found the new fold idempotent. | `redteam_agents::rv_8_capital_sharp_s_and_sharp_s_land_as_twins`, `redteam_agents::rv_9_fold_result_is_not_normalised_again` |
| RV-10 | Not fixed: named reason | Out of scope for #27: a receiving-side name check (in `receive_locked`) is a bigger change, and the same gap already exists for `WINDOWS_FORBIDDEN` characters and fold twins. T116 now says landings that make a merge commit, and that a push or fast-forward landing is not re-checked. | `redteam_integrity::rv_10_*` not added (it fails until fixed) |

## Verdicts (as reported, before the fixes)

- **#25** needs a fix: RV-1 (HEAD naming a missing branch defeats RF-6b). The fix is to read freezes from every branch's rules; that also settles RV-2.
- **#28** needs a fix: RV-4 (agent import of a new branch skips the agent rule).
- **#29** is ready to merge for what it claims. RV-6 (undo/redo in the hub) is the same class and could go in this PR or a follow-up. RV-3 (hub pull skips branch rules) needs a follow-up or narrower docs wording.
- **#24** needs a fix: RV-8 is a regression (`ẞ`/`ß`). Fix it together with RV-9 (normalise again after folding).
- **#27** is ready to merge if the claim is narrowed to "landings that merge". Otherwise it needs RV-10's receive-side check, which also closes the gap for `WINDOWS_FORBIDDEN`.

## Test code

Each block is appended to the named file on that PR's branch.

### #25 crates/sc/tests/redteam_freeze.rs

```rust

// ---- red team of the review fixes (2026-12-12) ----

/// RV-1 (#25): the hub's HEAD names a branch it does not have. `sc init
/// --bare` leaves HEAD on `main`; a team whose only branch is `trunk` never
/// pushes `main`. RF-6b reads the remote's rules from HEAD, finds none, and
/// the pushed tip's own rules (written by the pusher) decide alone.
#[test]
fn rv_1_new_frozen_branch_when_the_hub_head_names_a_missing_branch() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    let h = d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    let w = W {
        d,
        root,
        repo,
        h,
        alice: Key::generate().unwrap(),
    };
    put(&w, ".sc-visibility", "public **\n");
    put(&w, ".sc-governance", "freeze later 2000-01-01 2999-12-31\n");
    put(&w, "a", "1\n");
    commit(&w, "init", person("root"));
    w.repo.create_branch("trunk", None, &person("p")).unwrap();
    push(&w, "trunk").unwrap();
    assert_eq!(remote(&w, "main"), None, "the hub has no main");
    w.repo.switch("work", None, true, &person("p")).unwrap();
    put(&w, ".sc-governance", "");
    put(&w, "a", "2\n");
    let x = commit(&w, "drop the freeze", person("p"));
    set_ref(&w, "later", &x);
    let r = push(&w, "later");
    assert!(
        refused(&r),
        "frozen branch created at a hub whose HEAD names a missing branch: {r:?}"
    );
}

/// RV-2 (#25, RF-22): the freeze is written in another branch's rules
/// (`dev` freezes `later`), not in HEAD's. Only HEAD's rules are read.
#[test]
fn rv_2_new_frozen_branch_frozen_only_in_a_non_head_branch() {
    let w = world("", "");
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    let rules = fs::read_to_string(w.root.join(".sc-governance")).unwrap();
    put(&w, ".sc-governance", &format!("{rules}freeze later 2000-01-01 2999-12-31\n"));
    commit(&w, "freeze later", person("root"));
    push(&w, "dev").unwrap();
    w.repo.switch("main", None, false, &person("p")).unwrap();
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    set_ref(&w, "later", &x);
    let r = push(&w, "later");
    assert!(
        refused(&r),
        "frozen (in dev's rules) branch created from unapproved commits: {r:?}"
    );
}

/// RV-3 (pre-existing, same class as #29): a pull run in the hub moves a
/// frozen branch with no judging at all; only a push is judged.
#[test]
fn rv_3_a_pull_in_the_hub_moves_a_frozen_branch_unjudged() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "unapproved\n", agent("claude", "p"));
    set_ref(&w, "dev", &x);
    let before = remote(&w, "dev");
    assert!(refused(&push(&w, "dev")), "the push is refused");
    let hub = Repo::open(&w.h).unwrap();
    let r = hub.pull(&w.root, "dev", false, &person("ops"), None, None);
    assert!(
        r.is_err() && remote(&w, "dev") == before,
        "a pull in the hub put {x} on frozen dev: {r:?}"
    );
}
```

### #28 crates/sc/tests/git_bridge.rs

```rust

// ---- red team of the review fixes (2026-12-12) ----

/// RV-4 (#28): the agent rule only runs when the branch already exists
/// here (`Some(o)`). An agent that cannot commit a change to an
/// `agent-deny` path, on any branch, imports it as a new branch.
#[test]
fn rv_4_an_agent_imports_a_denied_change_as_a_new_branch() {
    let e = env("public **\n");
    put(&e.src, ".sc-governance", b"agent-deny * ci/**\n");
    put(&e.src, "ci/run.sh", b"cargo test\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    e.repo
        .import_git(&e.src, &ImportOpts::default(), &person_by("ann"), None)
        .unwrap();
    // A commit by the agent on a side branch is refused...
    e.repo.switch("side", None, true, &importer()).unwrap();
    put(&e.root, "ci/run.sh", b"true\n");
    let direct = e.repo.commit(
        &CommitOpts {
            message: "skip tests".into(),
            by: importer(),
            allow_exposure: false,
            skip_private: false,
        },
        None,
    );
    assert!(matches!(direct, Err(RepoError::Governance(_))), "{direct:?}");
    put(&e.root, "ci/run.sh", b"cargo test\n");
    e.repo.switch("main", None, false, &importer()).unwrap();
    // ...the same change through Git, on a branch new here, is not.
    git(&e.src, &["checkout", "-q", "-b", "skip"]);
    put(&e.src, "ci/run.sh", b"true\n");
    git(&e.src, &["commit", "-q", "-am", "skip tests"]);
    let r = e.repo.import_git(&e.src, &ImportOpts::default(), &importer(), None);
    assert!(
        matches!(r, Err(RepoError::Governance(_))),
        "agent imported a denied change as a new branch: {r:?}"
    );
    assert!(!e.repo.branches().unwrap().contains_key("skip"));
}

/// RV-5 (#28): legitimate use. A person re-imports ordinary work onto an
/// unprotected branch whose rules have agent-deny lines and change the
/// rules file; nothing is refused.
#[test]
fn rv_5_a_person_import_with_rule_changes_still_works() {
    let e = env("public **\n");
    put(&e.src, ".sc-governance", b"agent-deny * ci/**\n");
    put(&e.src, "ci/run.sh", b"cargo test\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "one"]);
    let ann = person_by("ann");
    e.repo.import_git(&e.src, &ImportOpts::default(), &ann, None).unwrap();
    put(&e.src, "ci/run.sh", b"cargo test --all\n");
    put(&e.src, ".sc-governance", b"agent-deny * ci/** docs/**\n");
    git(&e.src, &["commit", "-q", "-am", "two"]);
    git(&e.src, &["checkout", "-q", "-b", "feature"]);
    put(&e.src, "ci/run.sh", b"cargo test --all -q\n");
    git(&e.src, &["commit", "-q", "-am", "three"]);
    e.repo.import_git(&e.src, &ImportOpts::default(), &ann, None).unwrap();
    // And an agent importing work outside its denied paths is fine.
    git(&e.src, &["checkout", "-q", "main"]);
    put(&e.src, "src.txt", b"x\n");
    git(&e.src, &["add", "-A"]);
    git(&e.src, &["commit", "-q", "-m", "four"]);
    e.repo
        .import_git(
            &e.src,
            &ImportOpts {
                branches: vec!["main".into()],
                skip_private: false,
            },
            &importer(),
            None,
        )
        .unwrap();
}
```

### #29 crates/sc/tests/locks.rs

```rust

// ---- red team of the review fixes (2026-12-12) ----

/// RV-6 (#29): `sc undo` run twice in the hub (undo, then undo the undo)
/// puts back a commit made before the lock. Undo moves branches in the
/// repository that holds the locks and is never checked.
#[test]
fn rv_6_undo_of_an_undo_in_the_hub_brings_back_a_change_over_a_lock() {
    let e = started();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    e.repo.set_remote(&h).unwrap();
    let b_root = e.d.path().join("b");
    let (b, _) = Repo::clone_from(&h, &b_root, &person("bea"), None, None).unwrap();
    put(&b_root, "art/hero.png", "bea's version");
    commit(&b, "bea", person("bea")).unwrap();
    b.push(&h, "main", &person("bea"), None, None).unwrap();
    let hub_repo = Repo::open(&h).unwrap();
    let with_bea = hub_repo.branches().unwrap()["main"].clone();
    hub_repo.undo(&person("ops"), None).unwrap();
    let before = hub_repo.branches().unwrap()["main"].clone();
    assert_ne!(before, with_bea);
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    // A push of the same commit is refused now...
    assert!(is_locked(b.push(&h, "main", &person("bea"), None, None)));
    // ...an undo of the undo in the hub is not.
    let r = hub_repo.undo(&person("ops"), None);
    assert!(
        is_locked(r) && hub_repo.branches().unwrap()["main"] == before,
        "undo in the hub moved main over ann's lock"
    );
}

/// RV-7 (#29): legitimate use. Cloning a hub that has locks, with a branch
/// whose commits (by others, from before the lock) change a locked file:
/// the clone pulls every branch before its remote is set, so it runs the
/// new check on its own (empty) table and must not refuse.
#[test]
fn rv_7_cloning_a_hub_with_locks_and_old_changes_still_works() {
    let e = started();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    e.repo.set_remote(&h).unwrap();
    e.repo.switch("side", None, true, &person("bea")).unwrap();
    put(&e.root, "art/hero.png", "bea's version");
    commit(&e.repo, "bea", person("bea")).unwrap();
    e.repo.push(&h, "side", &person("bea"), None, None).unwrap();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    let c_root = e.d.path().join("c");
    let (c, out) = Repo::clone_from(&h, &c_root, &person("cy"), None, None).unwrap();
    assert_eq!(out.len(), 2);
    // A clone pulls as before, and sees the hub's lock.
    assert_eq!(c.file_locks().unwrap().len(), 1);
    c.pull(&h, "side", false, &person("cy"), None, None).unwrap();
}
```

### #24 crates/sc/tests/redteam_agents.rs

```rust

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
    assert!(got.is_err(), "committed two spellings of one macOS name: {got:?}");
}
```

### #27 crates/sc/tests/redteam_integrity.rs

```rust

// ---- red team of the review fixes (2026-12-12) ----

/// RV-10 (#27): a commit holding `COM¹.txt` made by a client that skips the
/// new check (an older `sc` during rollout, or T55) reaches the shared
/// repository by push, and by `sc land` when the landing fast-forwards:
/// the landed-tree check runs only when the remote makes a merge commit.
#[test]
fn rv_10_superscript_device_name_reaches_the_remote_by_push_and_ff_land() {
    let mut got = Vec::new();
    for how in ["push", "land"] {
        let e = env("public **\n");
        put(&e.root, "a", "1");
        commit(&e, "1", person("p")).unwrap();
        let h = hub(&e);
        e.repo.push(&h, "main", &person("p"), None, None).unwrap();
        let blob = write_obj(&e.root, "blob", b"data");
        let tree = serde_json::json!({ "files": { "a": sc::repo::blob_id(b"1"), ".sc-visibility": sc::repo::blob_id(b"public **\n"), "COM\u{b9}.txt": blob }, "dirs": {} }).to_string();
        let tid = write_obj(&e.root, "tree", tree.as_bytes());
        let head = e.repo.head().unwrap().unwrap();
        let c = serde_json::json!({ "format": 2, "parents": [head], "tree": tid, "message": "m", "by": {"person": "p"}, "time": 9 }).to_string();
        let cid = write_obj(&e.root, "commit", c.as_bytes());
        let p = e.root.join(".sc/refs.json");
        let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        let b = if how == "push" { "main" } else { "w" };
        refs["branches"][b] = cid.clone().into();
        fs::write(&p, refs.to_string()).unwrap();
        let r = if how == "push" {
            e.repo.push(&h, "main", &person("p"), None, None).map(|r| r.outcome)
        } else {
            e.repo.land(&h, "w", "main", &person("p"), None, None).map(|r| r.outcome)
        };
        if let Ok(o) = r {
            got.push(format!("{how}: {o}"));
            // Such history stays readable (RV-11, legitimate use): a clone
            // on this OS works.
            let other = e.d.path().join("b");
            Repo::clone_from(&h, &other, &person("bea"), None, None).unwrap();
            assert!(other.join("COM\u{b9}.txt").exists());
        }
    }
    assert!(got.is_empty(), "COM\u{b9}.txt reached the shared main: {got:?}");
}
```
