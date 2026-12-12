# Red team: the remote's rules index (`local/rules-index`, issue #30)

Scope: `git diff origin/main...HEAD` on `claude/land-branch-scaling` (commit 49401af): `RulesIndex`, the `None =>` arm of `check_received_rules`, `bench.rs`. The branch is 2 commits behind `origin/main` (needs a rebase before merge).
Tests: `crates/sc/tests/redteam_rules_index.rs`. Each test asserts the secure behaviour, so a failing test is a confirmed finding.
Run: `cargo test -q -p sc --test redteam_rules_index`. Result at review: 5 failed, 9 passed, 1 ignored (measurement).
Platform: Linux. Nothing was fixed or pushed. Severity follows the role brief.
Headline: no way found for a pusher to create a frozen branch that was refused before. The findings are about the index as a trust boundary, its growth and its speed claim.

## CONFIRMED

| # | Sev | Finding | Test | Suggested fix |
|---|-----|---------|------|---------------|
| RR-8 | Low (documented in T125; same actor as T55) | A line `<commit> -` for a commit that has a freeze hides it: the push then creates the frozen branch. Before, the remote read the branch itself. The lie leaves no trace, unlike a hand-edited ref. | `rr_8_a_lie_in_the_index_hides_a_freeze` | The index saves only 2 object reads per branch (commit + root tree; see RR-15: 83 ms cold vs 58 ms warm at 600 branches). Keep the per-branch lookup in memory for one push and do not persist it; or on a `-` or blob hit, re-read the root tree of the branch. |
| RR-9 | Low | Entries are never dropped. A tip that moved on or a deleted branch keeps its line: 80 lines for 42 live branches after 40 moves. Growth is one line per distinct tip ever seen at a new-branch push. | `rr_9_index_keeps_lines_for_tips_that_are_gone` | Rewrite the file (write_atomic) with only the current tips when it holds more than twice the branch count. |
| RR-10 | Medium (needs ~500,000 distinct tips; one per landing, so a busy hub gets there) | Past `MAX_META` (64 MiB) `rules_index()` fails to read, so `known` is empty, every branch is recomputed and all of them are appended again on every push: the file grows without bound (650 bytes in two pushes at 42 branches), each push reads 64 MiB for nothing, and the speed-up is gone. | `rr_10_index_past_the_read_cap_stops_growing` | Compact (RR-9) before the cap; if the read fails, replace the file instead of appending. |
| RR-11 | Medium | The whole index is read and parsed on every new-branch push, and it counts tips ever seen, not branches. A hub with 3 branches and 400,000 lines (26 MB, under the cap) takes 0.78 to 1.04 s per new-branch push against 14 to 26 ms. Landing time follows the history of tip moves, the thing issue #30 set out to remove. | `rr_11_a_large_index_slows_every_new_branch_push` | Same as RR-9; or an in-memory index per push, which needs no file. |
| RR-12 | Low/Medium | The skip only works for branches that share a rules blob. A pusher (or ordinary per-branch rule edits) with a unique `.sc-governance` per branch makes each one a full snapshot read again: 150 branches of 300 files, 34 ms shared vs 186 ms unique. `line(b)` re-reads the whole tree to find a blob id the index already holds. | `rr_12_unique_rules_per_branch_defeat_the_index` | When the index gives `Public(blob)`, read that blob directly (`get_object("blob", id)`) and parse it, instead of `governance_at` (full `read_tree`). |

## REFUTED

| # | Attack | Test | Why it fails |
|---|--------|------|--------------|
| RR-1 | Format 1 flat tree: rules in a flat root | `rr_1_format_1_flat_tree_rules_still_freeze` | The flat tree keeps `.sc-governance` as a root `files` key, which is what the index reads. `later` is refused. |
| RR-2 | `.sc-governance` as a directory at the root, or as a file in a subdirectory | `rr_2_directory_or_nested_gov_is_not_rules` | Neither is the rules file in the old or the new code; `later` is created as before. Symlinks are not stored in trees. |
| RR-3 | Root tree with `.sc-governance` as both file and directory | `rr_3_file_and_directory_of_one_name_never_hide_a_freeze` | The remote refuses the branch when pushed; no such branch exists to hide a freeze. |
| RR-4 | Two branches share an unfrozen blob, a third (listed later) has a freeze | `rr_4_shared_blob_skip_does_not_hide_a_later_freeze` | The skip only `continue`s; the walk goes on. |
| RR-5 | Two branches share a frozen blob | `rr_5_branches_sharing_a_frozen_blob_both_freeze` | Same text, same answer; `later` refused, other names allowed. |
| RR-6 | A pusher makes the remote record a wrong entry | `rr_6_every_index_line_matches_the_commit_it_names` | An entry is a function of a commit id that is a hash of its content (`get_object` checks the id), and only commits already referenced by a branch are indexed. Every line checked against its commit. |
| RR-7 | Torn lines (cut at 9 positions, with or without newline, NUL hole) hide a freeze or glue onto the next entry | `rr_7_torn_index_never_hides_a_freeze` | A torn prefix plus the next line never forms two valid ids (`is_id` is 64 hex); the glued line is skipped and the entry is recomputed. A torn prefix cannot become `-` or `?`. |
| RR-13 | Eight clients push new branches at once | `rr_13_concurrent_new_branch_pushes_keep_the_index_sound` | `receive` holds the repository lock around check and save; the index has no duplicates or bad lines and `later` is still refused. |
| RR-14 | A branch with a damaged tree below the root used to block every new branch; now a `-` entry hides it | `rr_14_damage_below_the_root_no_longer_stops_new_branches` | The remote refuses such a tree at push, so it cannot be planted by a pusher. (Behaviour change remains for a damaged remote: `fsck` still reports it.) |

## Benchmark claim

`cargo run --release -q -p sc --example bench` here (last three lines), and the same `bench.rs` run against `origin/main`'s `src` (git archive, same machine, run one after the other, 4 cores, noisy):

| remote branches | origin/main src | this branch |
|---|---|---|
| 10 | 2.35 ms | 1.91 ms |
| 300 | 9.62 ms | 2.60 ms |
| 1200 | 27.07 ms | 5.21 ms |

The claim holds (the commit message's own 10-branch row is within noise). Caveats: the bench repository has no `.sc-governance`, so every branch is `None`, the best case; RR-12 is the governed worst case. The bench never fills the index with dead tips (RR-9 to RR-11).
`rr_15` (ignored, prints): 600 branches, shared rules: warm index 58 ms, index deleted before each push 83 ms. The persisted file buys about 25 ms at 600 branches and costs the trust and growth issues above.

## OPEN (reasoned, not tested)

| # | Sev | Topic | Reasoning | Suggested fix |
|---|-----|-------|-----------|---------------|
| RR-16 | Low/Medium | A commit with a public `.sc-governance` and a private manifest that also names `.sc-governance` | With the remote's vault (or a cached manifest) the private entry overrides the public one in `snapshot`. The index records `Public(blob)` and ignores `c.private`, so a second branch with the same public blob is skipped although its effective rules differ. No honest `sc commit` makes this (a private `.sc-governance` is refused, and a path has one class), so it needs a hand-made commit and manifest; not built here. | Treat `Public` with `c.private.is_some()` as `MaybePrivate`. |
| RR-17 | Low | Several Unix users on one hub | The index file is created with the creator's umask; a user with another umask cannot append (error ignored), so for them the index never warms. Speed only. | Create with a fixed group-writable mode like the lock file. |
| RR-18 | Low | No fsync | Power loss can leave a zero-filled or partial tail. Reasoned as RR-7: such lines are skipped and recomputed; no wrong entry. | None needed; say so in T125. |
| RR-19 | Low | `known()` walk after a freeze | A refused push of a frozen name still walks every branch's history under the lock; anyone can repeat it (same cost as before, no longer hidden by the benchmark). | Stop at the first branch that has the tip as ancestor (already done) and bound by commit time or generation numbers. |
| RR-20 | Low | Errors skip `save` | If `rules_of` fails for one branch (missing object), what it learned about earlier branches is not saved, so each push repeats the work. | Save in a `Drop` or before returning the error. |

## Fixes (build stage, same PR)

| # | Result | Fix |
|---|--------|-----|
| RR-9 | Fixed | The index is rewritten (atomically, under the repository lock) with the live branch tips only, whenever it learned something or holds dead tips. |
| RR-10, RR-11 | Fixed | Bounded by the branch count; a file over 16 MiB is not parsed, counts as stale and is rewritten. |
| RR-12 | Fixed | A public rules file is parsed straight from its blob, not through the whole tree. |
| RR-8 | **Not fixed (named reason)** | Checking a line costs the read the index avoids; writing `.sc/local` is already the power to edit refs and rules by hand (T55, T125). Test ignored with that reason. |
| RR-16 to RR-20 | Open | As written above. |
