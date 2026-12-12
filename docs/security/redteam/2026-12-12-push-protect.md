# Red team: T127, protected branch created from unjudged commits (issue #35)

Scope: `git diff origin/main` on `claude/push-protect-35` (`arrived_protected` in `crates/sc/src/repo.rs`).
Tests: `crates/sc/tests/redteam_t127.rs`. Each test asserts the secure behaviour; a failing test is a confirmed hole.
Run: `cargo test -p sc --test redteam_t127` (about 25 s). Result: 2 fail (RP-5, RP-7), 10 pass.
Nothing under `src/` was changed. The existing suite passed on this branch before the new file was added.

| # | Severity | Attack | Result | Test |
|---|----------|--------|--------|------|
| RP-1 | - | One push moves unprotected `main` over two commits; the first adds the protection. `rel` at the middle commit and at the tip. | Refuted: one journal move, old commit unprotected. | `rp_1_*` |
| RP-2 | - | The protection-adding commit reaches `main` as second parent of a merge pushed while `main` was unprotected. | Refuted. | `rp_2_*` |
| RP-3 | - | Launder through `dev`: push `dev` (unprotected) to commits that protect `dev`, `main`, `rel`; then `rel`. | Refuted. | `rp_3_*` |
| RP-4 | - | Hub-side `undo` and a re-push to leave a journal line with a "protecting" old commit. | Refuted: undo is refused once the tip protects the branch, and the next push still has an unprotected old commit. | `rp_4_*` |
| RP-5 | Medium | A commit that was never judged or approved becomes "protected history" through a merge. On the side branch X1 changes a protected path and the rules (`approvals 2`), X2 reverts both. The merge commit's tree equals `main`'s, so it changes no protected path and needs no approval; the hub takes the push. `rel` is then created at X1 and the hub accepts it. `rel` now starts at a commit with an unapproved protected-path change and unapproved rules, and rules are read from the protected branch itself. | CONFIRMED. The journal vouches for the move `old -> merge`, but the judge only looks at the merge's diff to its first parent, so every commit under the second parent counts as judged. Same before the change; the new check does not close it, though T127 says "judged". Fix: for a creation, require `at` on the first-parent line of a journaled move (not only an ancestor), or judge the second-parent range. | `rp_5_*` (fails) |
| RP-6 | Info | A journal line with a chosen `old`. | Needs write access to the hub's `.sc` (T55: also edits `refs.json`). `audit` flags the broken hash chain; the check itself does not read the chain, so a forged line is trusted until someone runs `audit`. | `rp_6_*` |
| RP-7 | Low | The journal is the only evidence. With the hub's `journal.jsonl` missing (restore from backup, a hub older than the journal, deletion), a branch has no moves, the tip counts as "created", and the T127 attack works again. Fail-open instead of fail-closed. | CONFIRMED (T55-class to cause, but a backup restore does it by accident). Fix: no journal line for a branch that exists means "not trusted", except in the import's pending case. | `rp_7_*` (fails) |
| RP-8 | - | Clone, a pull that moves `main`, then `rel` at the clone-time tip and at an older commit (lockout check). | Refuted: `clone_from` journals each branch as a creation. | `rp_8_*` |
| RP-9 | Info | Regression: init, commit, a second commit adding `branch main release`, then `release` at that tip. Refused (error text "not on a protected branch" is misleading); after one more commit on the protected `main` it works. | Accepted cost of the fix. A first push containing both commits still works (created protected). | `rp_9_*` |
| RP-10 | Low | Cost: 1,500 journaled pushes; `rel` at the oldest commit. The check walks the journal newest first with two ancestor walks per line, so it is quadratic. 3.5 s in a debug build, under the hub's lock, and a refused attempt costs the same. Every protected `b` re-reads and re-parses the whole journal too. | Passes at 5 s but scales as n squared (about 55 s at 6,000 in debug). Not tuned. Fix: stop at the first move whose new commit has `at` as ancestor using one ancestor set per branch, and read the journal once per call. | `rp_10_*` |
| RP-11 | - | Two imports: the first moves `main` to commits that protect it, the second creates `rel`. | Refuted. | `rp_11_*` |
| RP-12 | - | Pending virtual move: a tip the journal has not reached, with a journaled older commit. | Refuted: counts from the last journaled commit (unprotected). | `rp_12_*` |

Not tested: a merge whose second parent changes protected paths with a real approval (needs an approver key, not allowed here); the order of journal lines when two pushes race; a torn journal line that swallows the next line (reasoned: both lines would be skipped, so a creation is refused, fail-closed).
Not tested: hub-side `sc pull` creating a branch (T124 stays open and records an old-is-none creation unjudged), Windows and macOS, and import from a Git repository with merge commits.

## Fixes (build stage, same PR)

| # | Result | Fix | Test |
|---|--------|-----|------|
| RP-5 | Fixed | A commit counts only if it is on the branch's first-parent line, and the move credited is the one whose first-parent segment holds it. A commit under a merge's second parent is not vouched for, because only the first-parent line is judged. | `rp_5_*`; new `t127_a_later_merge_does_not_vouch_for_an_earlier_unjudged_commit` |
| RP-7 | Fixed | A branch tip already on disk that the journal has not recorded is not trusted. Only a tip still pending in this process (an import's) counts from the last journaled commit. | `rp_7_*` |
| RP-10 | Fixed | The journal is read once for all branches, and each move is walked only down to its old commit. The 1,500-move test took about 3.5 s before the fix and 29 ms after (debug build). | `rp_10_*` |
| RP-9 | Accepted | A branch made protected by an unreviewed commit cannot be the source of another protected branch until a judged commit lands on it. That is the point of T127. The message stays the general one. | `rp_9_*` |
| RP-6 | Out of model | Writing the hub's journal is T55. | `rp_6_*` |

Sabotage runs: allowing a missing journal fails `rp_7`; crediting second parents in a move fails the new `t127_a_later_merge_*`; removing both first-parent checks fails `rp_5`.
One defensive check, that `at` must still be on the branch's line, is covered by reasoning only. It matters if a branch whose protection was removed by an approved change is undone and then protected again; building that needs an approver key, which agents never use.
Creating a protected branch on a 2,000-commit history: 2.5 ms before the change, 7.5 ms after (release build; measured before the RP fixes).
