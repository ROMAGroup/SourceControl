# Red team: receive-side name check (RV-10 fix, T116)

Scope: `check_received_names` in `crates/sc/src/repo.rs` (commit 8aa09c1).
Tests: `crates/sc/tests/redteam_receive_names.rs`. A failing test is a
confirmed hole or regression; a passing one is refuted. Run:
`cargo test -p sc --test redteam_receive_names`.

| # | Severity | Attack | Result | Test |
|---|----------|--------|--------|------|
| RN2-0 | - | Baseline: `COM²`, `?`, `\|`, case twin, file/dir clash pushed to a clean hub | Refuted: all refused | `rn2_0_*` |
| RN2-1 | - | Legacy old tip (holds `COM¹.txt`); add a case twin of an old path | Refuted, but not by this check: the added-paths-only fallback accepts it, `read_tree` (case-only fold) refuses the tip as "corrupt" | `rn2_1_*` |
| RN2-2 | Low | Legacy old tip; add a file/dir clash with an old path that needs the case fold: `Old` next to `old/x`, `A/y` under file `a` | CONFIRMED: both reach the hub. Exact clashes (`a/y`, `old`) are refused by `read_tree`, not by the new check | `rn2_2_*` (fails) |
| RN2-3 | Low | Legacy old tip; add the NFD spelling of an old NFC name (`cafe\u{301}` next to `café`) | CONFIRMED: accepted. The fallback checks the added paths alone, so a twin of an old path is never seen, and the read side does not fold Unicode | `rn2_3_*` (fails) |
| RN2-4 | - | Same move drops the legacy bad name and adds a twin of a surviving path | Refuted (read side catches the case twin; RN2-3 shows NFD would pass) | `rn2_4_*` |
| RN2-5 | - | Legacy old tip; added paths hold `?`, a device name, or a twin pair among themselves | Refuted: refused | `rn2_5_*` |
| RN2-6 | - | Rename that swaps contents (same path set); a path that becomes a directory | Refuted: same set is a no-op with nothing new; the directory change is judged on the whole tree | `rn2_6_*` |
| RN2-7 | - | Merge commit pushed directly, second parent adds `\|` | Refuted: judged against the old tip | `rn2_7_*` |
| RN2-8 | Medium | Legacy hub: push a NEW branch off the legacy tip (old = none, whole tree checked). Refused for the old `COM¹.txt`; nobody can create a branch on a legacy repository | CONFIRMED regression | `rn2_8_*` (fails) |
| RN2-9 | Medium | `sc land` that would fast-forward onto a legacy `main`: `land` first pushes the branch as a new branch (RN2-8), so it is refused before the fast-forward | CONFIRMED regression; `land` is unusable on a legacy hub | `rn2_9_*` (fails) |
| RN2-10 | Low | `sc land` that makes a merge commit onto a legacy `main` | CONFIRMED regression, but from the older "landed tree" check (whole tree, `NeedsLocalMerge`), not from this change | `rn2_10_*` (fails) |
| RN2-11 | - | `land` with a bad name, as fast-forward and as merge commit, on a clean hub | Refuted: both refused | `rn2_11_*` |
| RN2-12 | Low | `sc pull` run in the hub from a client whose tip holds `COM¹.txt` | CONFIRMED: `pull` never calls `check_received_names` (T124 class, needs a shell on the hub). The name then makes the tip "legacy", which turns on the RN2-2/RN2-3 fallback for later pushes | `rn2_12_*` (fails) |
| RN2-13 | - | A bad public name hidden by a `private` rule in `.sc-visibility` | Refuted: the tree holds public files only and every one is checked; private names live in the manifest | `rn2_13_*` |
| RN2-14 | Info | Cost, 100,000 files in 1,000 dirs, debug build | Create 3.3 s, add one path 4.9 s, edit contents only 2.3 s: the check adds about 2.5 s per path-adding push, linear in tree size. A push that adds no path skips it. Not a failure; measure in release before any speed claim | `rn2_14_*` |

## Fix hints

- RN2-8/9: when the old tree is missing (new branch) or fails, judge the new tree
  against the nearest accepted tree instead of all of it, for example the
  paths not present in the parent commit's tree. Or run the fallback for
  `old = None` using the tip's first parent.
- RN2-2/3: in the fallback, check the added paths against the full new set
  but skip only the old paths that fail alone (compare pairs, not sets); or
  fold-check each added path against a fold set of the old tree.
- RN2-12: call the same check in `pull` for a repository that holds the locks
  (as `check_received_locks` already is).

## Not tested

- Git import: it does not call `check_received_names`; it has its own
  per-commit full-path check (skipped when the first parent's path set is
  equal). Not attacked here; a legacy branch re-imported with new commits is
  likely refused for old names (the RN2-8 class).
- Private names in a real encrypted manifest (a forged client hiding a bad name
  there is unreadable on the hub by design), Windows or macOS behaviour, and release-build timings.

## Fixes (build stage, same PR)

| # | Result | Fix | Test |
|---|--------|-----|------|
| RN2-8, RN2-9 | Fixed | A new branch (and `land`, which sends its branch as a new one first) is judged against an existing branch it extends, as a move of that branch. | `rn2_8_*`, `rn2_9_*`, new `rv_10c_*` |
| RN2-2, RN2-3 | Fixed | When the old tree already fails the check, each added path is still checked against every path in the new tree: case and Unicode twins, a file where another path needs a directory, and the reverse (`check_tree_against`). | `rn2_2_*`, `rn2_3_*` |
| RN2-10 | Fixed | A landing's merge commit is judged the same way against `main`'s current tree, so a legacy `main` can take merges. | `rn2_10_*` |
| RN2-12 | Fixed | A pull in the hub checks names, with the T124 change in this PR, which also judges such a pull by the branch rules. Filling a new clone is not judged. | `rn2_12_*`, `rv_10c_*`, `redteam_freeze::rv_3c_*` |
| RN2-14 | Accepted | A push that adds paths reads the whole tree (about 2.5 s at 100,000 files in a debug build); a push that only changes files skips the check. | `rn2_14_*` |

Each fix removed on purpose fails a test:
- no base for a new branch (`rv_10c`);
- no twin check (`rn2_3`);
- no file/directory checks (`rn2_2`);
- whole-tree landing (`rn2_10`);
- no pull name check (`rn2_12`);
- clone judged (`rv_3c`).
