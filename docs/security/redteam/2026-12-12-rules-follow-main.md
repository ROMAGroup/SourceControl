# Red team: a branch without a rules file follows main (issue #42, T128)

Scope: `Repo::branch_rules` and its callers in `crates/sc/src/repo.rs`.
Tests: `crates/sc/tests/redteam_rules_follow_main.rs` (`cargo test -p sc --test redteam_rules_follow_main`).
A failing test is a confirmed hole; a passing one is refuted. 10 of 22 tests fail.

| # | Severity | Attack | Result | Test |
|---|----------|--------|--------|------|
| RM-1 | Info | Empty `.sc-governance` added to a branch `main` protects, to escape | Refuted: the file is always protected on a protected branch; refused locally and at the hub | `rm_1_empty_rules_file_on_a_protected_branch_needs_approval` |
| RM-2 | Medium | On a branch `main` does not protect, a person adds an empty rules file; the branch then drops main's `agent-deny` and an agent edits a reserved path | CONFIRMED. The file's presence is a switch: any rules file, even empty, replaces main's rules. The decision says "no rules file", so this may be intended; report it. Fix if unwanted: merge in main's `agent-deny`, `hold` and `freeze` always, or treat a rules file that lacks main's lines as a rules change that needs approval | `rm_2_empty_rules_file_on_an_unprotected_branch_drops_mains_agent_deny` |
| RM-2b | Medium | Same with `approvals 1` | CONFIRMED (same cause) | `rm_2b_harmless_rules_file_drops_mains_agent_deny` |
| RM-3 | Medium | Agent cannot write a rules file, but merges a person's side branch that carries an empty one into a follower branch; the branch leaves main's rules | CONFIRMED. A merge is not the agent's "own change" (rule 4 check) | `rm_3_agent_merges_a_side_branch_that_brings_an_empty_rules_file` |
| RM-4 | Info | Agent deletes `.sc-governance` on a branch with its own copy | Refuted: still refused as a rules change | `rm_4_agent_deletes_the_rules_file` |
| RM-4b | Info | Hub receives a commit adding a rules file to protected, rule-less `legacy` | Refuted: needs approval | `rm_4b_hub_refuses_a_rules_change_on_a_branch_that_follows_main` |
| RM-5 | Info | Case, zero-width, trailing-text and nested variants of the file name | Refuted: only the exact root path counts, so variants leave the branch following main (stricter) | `rm_5_name_variants_do_not_count_as_a_rules_file` |
| RM-6 | Info | Branch `MAIN` without rules | Refuted: it is an ordinary follower. `branch main` does not cover `MAIN` (existing, case-sensitive branch names) | `rm_6_branch_named_main_in_capitals_follows_main` |
| RM-7 | Low | `main` is gone at the hub (T55-class access, or a hub that never had one): every rule-less branch silently loses main's rules, protected branches included | CONFIRMED. Fails open, as the spec says for a repository with no `main`; nothing warns. Suggest: refuse pushes to a branch that `main`'s last known rules protected, or record main's rules index | `rm_7_hub_without_main_fails_open` |
| RM-8 | Medium | `main` is not protected (rules protect only `legacy`). Anyone, not an approver, pushes a new `main` that drops the protection; every follower loses it | CONFIRMED. Pushing main is judged by main's own rules, which do not cover main. Followers' protection now depends on main being listed in `branch`. Needs a doc line, or a rule that a rules change on `main` always needs approval once any branch follows it | `rm_8_unprotected_main_can_be_rewritten_to_strip_followers` |
| RM-8b | Info | Same with `main` protected | Refuted: needs approval | `rm_8b_protected_main_cannot_be_rewritten_without_approval` |
| RM-9 | High | An agent merges a person's branch that deleted the rules file into an unprotected `main`: main loses its rules, so every follower loses them (was: one branch's rules) | CONFIRMED locally. Merge-brought changes are not the agent's "own change". Blast radius grew with this change | `rm_9_agent_merge_deletes_mains_rules_file` |
| RM-9b | High | Same as a hand-built agent merge commit pushed to the hub | CONFIRMED: the receiving side never checks an agent's change to the rules file | `rm_9b_hub_takes_an_agent_merge_that_deletes_mains_rules` |
| RM-9c | Info | Same when `main` is protected | Refuted: needs approval | `rm_9c_protected_main_refuses_an_agent_merge_that_deletes_its_rules` |
| RM-10 | Medium (availability) | `verify` reads `governance_at(into_tip)`, so for a follower it finds no `check` lines, while commit and merge demand checks from main's rules | CONFIRMED: a protected follower with `check` rules can never take a merge | `rm_10_verify_reads_the_branch_own_rules_not_the_followed_ones` |
| RM-11 | Low | `sc rules <path> --branch legacy` uses `governance_at`; says unprotected, needs no approval, while commits are refused | CONFIRMED: people and agents are told the wrong rules | `rm_11_sc_rules_reports_the_followed_rules` |
| RM-12 | Info | `land` onto a follower that main freezes | Refuted: refused | `rm_12_land_onto_a_branch_frozen_by_main` |
| RM-13 | Info | `undo` on a follower of main's `hold` | Refuted: refused | `rm_13_undo_on_a_branch_that_follows_a_legal_hold` |
| RM-14 | Info | New rule-less branch named in main's `freeze`, from new commits | Refuted: refused | `rm_14_new_branch_without_rules_named_in_mains_freeze` |
| RM-15 | Info | New branch main protects, made from unapproved work on a follower | Refuted: refused | `rm_15_new_protected_branch_from_unapproved_commit` |
| RM-16 | High | `import_git` still reads `governance_at(old)` for the agent's `agent-deny`: an agent imports a denied path onto a follower, which a local commit refuses | CONFIRMED: local and import disagree (`crates/sc/src/repo/git.rs`, around line 1008 and 1014) | `rm_16_agent_imports_a_denied_path_on_a_branch_that_follows_main` |
| RM-17 | Info | Cost: 120 commits, 40 files, `hold`, pushed on a follower vs a branch with its own copy | Refuted: about 1.5x in a debug build (96 ms vs 144 ms); the test bounds it at 4x. Each `judge` reads two more snapshots plus the refs, so it grows with tree size | `rm_17_cost_of_judging_a_long_push_on_a_branch_that_follows_main` |

Other callers still on `governance_at` (not tested, same class as RM-10 and RM-11): `integrity_for_merge`, `integrity_working`, the integrity check in `integrity_between` callers, and `evidence`'s summary. They show or judge a follower by the default rules.

Not tested: a rules file stored privately (new commits refuse it; an old commit that has one needs hand-built objects) and the vault path of `branch_rules`; a pull in the shared repository (T124, already open).
Not tested: concurrent pushes of `main` and a follower in one moment (read of `main` is not under the push lock in `branch_rules`), and Windows or macOS case-insensitive file systems.

## Fixes (build stage, same PR)

| # | Result | Fix | Test |
|---|--------|-----|------|
| RM-10 | Fixed | `verify` reads the branch's rules through `branch_rules`, as do `integrity_for_merge`, `integrity_working` and the evidence summary (same class, untested). | `rm_10_*` |
| RM-11 | Fixed | `sc rules --branch` reports the rules the branch follows. | `rm_11_*` |
| RM-16 | Fixed | A Git import judges an agent's changes by `branch_rules`, for an existing branch and for each branch a new one is compared with. | `rm_16_*` |
| RM-2, 2b, 3 | Fixed (#44) | An own rules file adds to `main`'s instead of replacing it (`Governance::merge`), so an empty one changes nothing, whoever brings it. | `rm_2*`, `rm_3`, `rules_add_to_main::*` |
| RM-8, 9, 9b | Accepted (#44) | `main`'s rules file needs no approval beyond `main`'s own protection. | `rm_8`, `rm_9*` (ignored with that reason) |
| RM-7 | Accepted limit | No `main`: followers have no rules. Getting there needs shell access to the hub (T55). | `rm_7` (ignored) |

Each fix removed on purpose fails its test: `verify` (`rm_10`), `sc rules` (`rm_11`), import (`rm_16`).

## Review 2 of #45 (build stage)

| Finding | Fix | Test |
|---------|-----|------|
| `sc evidence` judged a follower by no rules in a clone (branches journaled before `main`), fail-open | `branch_rules_when` never returns no rules: with no journaled `main` before the commit arrived, it uses `main` as it is now | `review2_evidence_on_a_clone_*` |
| A commit that landed on `main` before a branch existed was judged by `main` as of the branch's creation | It is judged by `main` just before the commit first came into the repository, on any branch | `review2_evidence_commit_from_before_*` |
| `sc integrity <rev>` depended on the checked-out branch | It reads the commit's own rules, or `main`'s | `review2_integrity_of_*` |
