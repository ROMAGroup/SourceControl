# Red team: Git import judges each branch after the ones before it

Scope: `git diff origin/main HEAD` on `claude/review-28-import-empty`: `Repo::import_git` sorts the moves so the repository's HEAD branch is first, and judges each branch against a copy of the refs that already holds the branches accepted before it. Test added by the change: `git_bridge::an_import_into_an_empty_repository_judges_every_branch_after_the_first`.
Tests: `crates/sc/tests/redteam_import_order.rs`. Each test asserts the secure behaviour, so a failing test is a confirmed finding.
Run: `cargo test -q -p sc --test redteam_import_order`. Result at review: 3 failed, 5 passed.
Platform: Linux. Nothing was fixed or pushed.
Not run: the three failures against `origin/main`'s `git.rs` (the swap was refused). By reading, `origin/main` judged every branch against the refs as they were before the import, so RI-1 and RI-2 were refused there; RI-3 is the same there.

## CONFIRMED

| # | Status | Sev | Finding | Test | Suggested fix |
|---|--------|-----|---------|-----|---------------|
| RI-1 | CONFIRMED | High | A protected branch can be created from unreviewed commits in one import. `rel` is protected by the rules already here and `main` is not. The import moves `main` to a new commit whose own rules protect `main`, and creates `rel` at that commit. `rel` is judged against the moved `main`: `check_new_protected_branch` reads `main`'s new tip's rules (incoming data) and finds the commit "already on a protected branch". Before the change it was judged against the old `main` and refused. A push of `main` then `rel` does the same, so this is a hole in the push rule that the change newly opens for import. | `ri_1_protected_branch_created_from_a_commit_an_earlier_imported_branch_just_brought` | Only an empty repository's first branch may add to `seen`. For a non-empty repository judge every branch against the refs as they were before the import (keep `refs`), or read protection and freezes only from branches that were here before. Also fix the push rule: `check_new_protected_branch` should take protection from rules already here, not from the tip it just moved. |
| RI-2 | CONFIRMED | Medium | A frozen branch can be created from new commits. `x` is frozen by the rules here. Unprotected `a` and `x` both point at new commits. `a` is accepted first; `known` in `check_received_rules` (`is_ancestor(tip, b)` over `seen`) then treats the commits as already here, and `x` is created. Before the change it was refused (RF-6). Push has the same order trick. | `ri_2_frozen_branch_created_from_commits_an_earlier_imported_branch_brought` | As RI-1: compute `known` and the freeze from the refs before the import, plus only the empty-repository first branch. |
| RI-3 | CONFIRMED | Low | The branch exempted into an empty repository is the repository's HEAD (`main` by default), not Git's HEAD. `refs.head` is set from Git's HEAD only when `main` is not among the imported branches. With Git HEAD `dev` and both imported, `main` is checked out and exempt. This contradicts docs/git-bridge.md ("takes Git's current branch") and the code comment ("HEAD's branch goes first"). No new power (the importer chose what to import), but the docs and the rule disagree. Same on `origin/main`. | `ri_3_empty_repository_takes_gits_current_branch_when_main_is_also_imported` | When the repository has no commits, always take Git's HEAD if imported; else say in the docs that `main` wins. |

## REFUTED (tried, did not work)

| # | Attack | Test | Why it fails |
|---|--------|------|--------------|
| RI-4 | Launder a protected branch through an empty repository: `main` from unreviewed commits is the exempt first branch, then protected `rel` is created from it | `ri_4_import_and_push_agree_on_laundering_through_the_first_branch` | Accepted, but a push of `main` then `rel` into an empty bare repository is accepted the same way. That is the stated first-push rule, not a divergence. Residual risk is the first-push exemption itself (the importer's own rules), recorded in the model already. |
| RI-5 | Re-import the same history, retry after a refused import, subset after a refusal | `ri_5_reimport_is_stable_and_a_refused_import_moves_nothing` | Refused import moves nothing, repeating it gives the same result and no new branches; a `--branch main` subset then re-import works. |
| RI-6 | Detached Git HEAD plus `--branch` subset: the exempt branch is an odd one | `ri_6_detached_head_and_branch_subset_still_judge_the_second_branch` | `symbolic-ref` fails, so `branches[0]` (user's order) is HEAD and first; the second protected branch is judged. The repository ends with a valid current branch. `sort_by_key` is stable, so the other branches keep their order. |
| RI-7 | An agent brings `.sc-governance` on a later branch of an empty import | `ri_7_an_agent_cannot_bring_rules_on_a_later_branch_of_an_empty_import` | The later branch now has a fork point under `seen`; the `.sc-governance` path check is independent of the base and refuses. (Agent-deny paths cannot exist in an empty import: an agent cannot bring the rules file.) |
| RI-8 | File lock on a file changed by commits shared by two new branches | `ri_8_a_locked_file_changed_on_shared_commits_is_refused` | `check_received_locks` walks the first branch's whole new range and refuses; `known` growing with earlier imported branches only skips commits already checked on them. |

## OPEN

| # | Sev | Topic | Reasoning | Suggested fix |
|---|-----|-------|-----------|---------------|
| RI-9 | Low | Order dependence of refusals | Branches after HEAD are judged in `for-each-ref` (alphabetical) or `--branch` order, so which of two branches is refused (and the message) depends on names. Nothing moves either way, so only the message differs. Not tested. | Name the branch and the earlier one in the error. |

## What the model is missing

- "Judged as if the earlier ones had been pushed" copies the push rule with its weaknesses: an earlier accepted branch's own (incoming) rules and commits then count as "already here" for protection and freezes (RI-1, RI-2). A push has the same flaw one push at a time; the import now lets one command do both steps with no second look.
- The exemption belongs to an empty repository's first branch only. The change applies the running copy to non-empty repositories too, where it has no purpose and only loosens the checks.

## Fixes (build stage, same PR)

| # | Result | Fix |
|---|--------|-----|
| RI-1 | Fixed | The first version of this PR judged each imported branch against the branches imported before it, in every repository. That let one import move `main` to commits whose own rules protect it and create `rel` from them. Every branch is now judged against the branches here before the import; only an empty repository's first branch is added, as a first push would be. |
| RI-2 | Fixed | Same cause and fix: a frozen branch is no longer "known" because another branch in the same import points at the same new commits. |
| RI-3 | Fixed | An import into an empty repository takes Git's current branch as HEAD (and exempts it) even when `main` is imported too. Older than this PR. |
| RI-9 | Open | Which branch is refused first, and so the message, depends on order; nothing moves either way. |
