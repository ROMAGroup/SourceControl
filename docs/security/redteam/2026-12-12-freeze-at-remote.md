# Red team: freeze held at a shared remote (T98, T99)

Scope: `git diff origin/main HEAD` on `claude/push-freeze` (`Repo::receive_locked` freeze rule, `Repo::push` sending the tip's records).
Tests: `crates/sc/tests/redteam_freeze.rs`. Each test asserts the secure or documented behaviour, so a failing test is a confirmed finding.
Run: `cargo test -q -p sc --test redteam_freeze`. Result against the current code: 12 passed, 8 failed (the 8 CONFIRMED rows).
Setup used: a bare hub; `dev` frozen 2000-01-01 to 2999-12-31 in `.sc-governance`; one approver, alice. A commit reaches `dev` locally by editing `.sc/refs.json` (T55), as `t53` does. Nothing was fixed, committed or pushed.

Severity follows the role brief: critical = plaintext or key exposure, or silent data loss.

## CONFIRMED

| # | Status | Sev | Finding | Test | Suggested fix |
|---|--------|-----|---------|------|---------------|
| RF-1 | CONFIRMED | High | The remote counts an approval from a person who wrote part of what it covers. A local merge, and `judge` on a protected branch, drop approvers who wrote any commit in `range` (`approval_problem`: `!authors.contains(&a.name)`). The new rule only calls `Approval::verify`. Alice writes commit A, bob writes X on top, alice approves X (`approve` allows it, X is bob's): both land on frozen `dev`. A local merge of the same branch is refused. | `rf_1_approver_wrote_a_commit_the_approved_tip_covers` | Share one function with `approval_problem`: valid = verifies, `override_freeze`, and name not among the authors (person and agent) of the commits the approval covers (`range(old, tip)` or `range(p1, theirs)`). |
| RF-2 | CONFIRMED | High | Self-approval. The ban on approving your own commit lives only in `Repo::approve`. A record signed with `Approval::sign` and appended to `.sc/approvals/<id>.jsonl` travels (`send_records` only parses) and the remote accepts it for a tip alice wrote. One approver can freeze-override alone. Same root as RF-1. | `rf_2_approver_approves_own_commit_with_a_hand_signed_record` | As RF-1. Also check `c.by.person`/`c.by.agent` of the approved commit itself in the remote rule. |
| RF-3 | CONFIRMED | High | A merge commit is not bound to its second parent. Only `parents[1]` is checked for an approval; M = [old, W] may hold any tree (here a `backdoor.txt` and none of W's change) and lands. This is the RT2-C07 problem again, on the freeze path (`judge` binds protected paths, this rule binds nothing). Needs a client-side bypass to build M (T55), which T67 says the remote stops. | `rf_3_merge_commit_carries_content_the_approval_never_covered` | For each merge on the walk, require its tree to equal the mechanical merge of its parents, or at least to equal W's tree for every path W changed and old's tree elsewhere. Refuse if W is already an ancestor of the first parent. |
| RF-4 | CONFIRMED | High | An override approval never expires and is not tied to a freeze. After W landed on `dev` with its approval, a new merge commit [W, W] (second parent already merged) with other content lands during the same freeze. Any approval ever given for `dev` is a standing key to the freeze. | `rf_4_old_override_approval_reused_for_a_new_merge_commit` | RF-3's fix covers the content; also refuse a second parent that is an ancestor of the first parent, and consider limiting an override to approvals made after the freeze began (`a.time >= freeze start`) or after the old tip's commit time. |
| RF-5 | CONFIRMED (design) | Medium | An approved tip covers every commit below it, so one approval of a one-line commit lets an unreviewed commit under it (here by an agent) land. docs/governance.md says "an approved tip" is accepted, so this follows the text; it is weaker than a protected branch, where a direct commit is never accepted and a merge's approval covers only `range(p1, theirs)` with authors excluded. The reviewer's "approve" shows a commit id, not a range. | `rf_5_approved_tip_covers_unapproved_commits_below_it` | Accept an approved tip only when it is a merge or fast-forward target the approver reviewed as a range: record the range base in the approval, or require one approval per new commit. At minimum say in governance.md that approving a tip approves everything under it. |
| RF-6 | CONFIRMED | Medium | A frozen branch that does not exist at the remote can be created from unapproved commits (`None => check_new_protected_branch` only knows protected branches). Branch deletion has no API, but a hand-edited remote (T55) or a branch that never was pushed gives the same state. The freeze names the branch, not the commits. | `rf_6_new_branch_with_a_frozen_name_is_created_during_the_freeze` | In the `None` arm, read the governance of the pushed tip and of the remote's other branches; if any freezes `branch` today, require the same override rule over the commits new to the remote. |
| RF-17 | CONFIRMED | Medium | Junk records poison the approval file of a commit. The tip's records now always travel, so anyone who can push can send a well-formed unsigned `Approval` line that fills the remote's file for any commit he has (here a 64 MiB line, a one-line file). Real approvals then push it past `MAX_META`; every later `approvals()` read at the remote fails, so the override rule refuses (`is_ok_and` is false) and a protected-branch `judge` errors. The commit can never land there. T99 widens it from new commits to every commit. | `rf_17_junk_records_poison_a_commit_s_approval_file_at_the_remote` | In `send_records`, verify each line before appending (signature against the governance of the remote's branch tip; check records likewise), cap lines per commit and bytes per line, and skip a commit whose file is near the cap instead of appending. |
| RF-18 | CONFIRMED | Low | The same line twice in one source file is appended twice: `have` is not updated while the loop adds. Harmless to rules, adds bulk and feeds RF-17. | `rf_18_duplicate_lines_in_one_file_are_stored_once` | Insert each accepted line into the set while looping. |

## REFUTED

| # | Attack | Why it failed | Test |
|---|--------|---------------|------|
| RF-7 | Approval for another branch (`main`) | `verify` binds the branch. | `rf_7_approval_for_another_branch_is_refused` |
| RF-8 | Approval without `--override-freeze` | Required by the closure. | `rf_8_plain_approval_is_refused` |
| RF-9 | Approval of a different commit; commit added after the approved tip | Tip must itself be approved; a non-merge, unapproved tip fails the walk. | `rf_9_other_commit_or_extra_commit_after_the_approved_one_is_refused` |
| RF-10 | Unlisted approver, listed name with another key, edited note (bad signature) | `verify` checks the listed key and the signature. A removed approver is the same case. | `rf_10_unlisted_approver_wrong_key_and_bad_signature_are_refused` |
| RF-11 | Governance changed in the same push (add approver, end the freeze) | Rules are read at the remote's old tip. | `rf_11_governance_changed_in_the_same_push_does_not_help` |
| RF-12 | `sc land` onto the frozen branch | Landing checks freezes like a local merge. | `rf_12_land_onto_a_frozen_branch_is_refused` |
| RF-13 | Protected and frozen branch: new rule skipped, old checks lost | The `judge` loop still refuses a direct commit. | `rf_13_protected_frozen_branch_still_refuses_a_direct_commit` |
| RF-14 | Freeze edges and time zones: ended yesterday, starts tomorrow, ends today, starts today | Local and remote both use UTC days, inclusive; no work refused outside the window, window held on both end days. | `rf_14_freeze_window_edges` |
| RF-15 | Other branches wrongly frozen | `main` and `feature` push normally. | `rf_15_other_branches_are_not_frozen` |
| RF-16 | T99 regression: approval given after a refused push | Records of the tip travel; the approved fast-forward then lands. | `rf_16_approval_given_after_a_refused_push_lands` |
| RF-19 | Malformed lines (non-JSON, `{}`, `null`, arrays, partial objects, invalid UTF-8) | Only lines that parse as `Approval` or `CheckRecord` travel. (Well-formed junk does: RF-17.) | `rf_19_malformed_lines_do_not_travel` |
| RF-20 | Records for a commit the remote does not have | Only new commits, their parents and the tip are sent. | `rf_20_records_for_unrelated_commits_do_not_travel` |

## OPEN

| # | Item | Note |
|---|------|------|
| RF-21 | Octopus commits | Only `parents[1]` is checked. A commit with a third parent would bring unapproved history in. Needs a hand-built commit object (the repo API makes at most two parents); not tested. Check every parent after the first. |
| RF-22 | Freeze declared on another branch | A freeze for `dev` written in `main`'s `.sc-governance` does not bind a `dev` whose own file lacks it (rules come from the branch's own tip). Probably intended; the docs do not say. |
| RF-23 | Cost | `overridden(tip)` is re-evaluated on every loop step, re-reading and re-parsing the tip's approval file per commit: O(commits x file size) under the remote's lock, and a large file (RF-17) multiplies it. Compute it once before the loop. |
| RF-24 | Delete and re-create the branch | No API deletes a remote branch; only a hand edit of the remote does, which is T55. Same outcome as RF-6. |
| RF-25 | Different time zones | Only UTC days exist on both sides, so no mismatch could be built; a client with a skewed clock affects only its own pre-check, the remote uses its own clock. |

## Model-level comments

- T98 says the remote refuses commits "unless the tip, or each merged commit, has a person's override approval". "A person" here is any listed key, including the author (RF-1, RF-2), and the approval is not tied to a range, a tree or a time (RF-3, RF-4, RF-5). The protected-branch rules already encode the answers; the freeze rule should call the same code instead of copying part of it.
- T99 makes records travel for the tip without checking them. Anything the remote later trusts to be small and well-formed is attacker-sized (RF-17).

## Fixes (build stage, same PR)

Root cause of RF-1 to RF-4: the first version checked a freeze with its
own partial rule. Now a branch that is frozen on the day a push arrives is
judged by the same `judge` and `approval_problem` code as a protected
branch, with every changed path treated as protected.

| # | Result | Fix |
|---|--------|-----|
| RF-1, RF-2 | Fixed | `approval_problem` excludes anyone who wrote a commit in the range, whoever signed the record. |
| RF-3, RF-4 | Fixed | Every path a merge commit changes must equal the approved commit's (the RT2-C07 binding), so neither new content nor a reused approval lands. |
| RF-5 | Fixed | Direct commits on a frozen branch are refused; only merge commits land. Locally, a merge into a frozen branch always makes a merge commit (was a fast-forward on unprotected branches). |
| RF-6 | Fixed | A frozen branch is not created at the remote from commits no other branch there has. |
| RF-17, RF-18 | Fixed | Records over 64 KiB are not sent, and each line is sent once. |
| RF-21 | Fixed | On judged branches a merge must have exactly two parents. |
| RF-22 to RF-25 | Open | As written above. RF-25 (clock skew): the remote judges freezes by its own date, not the commits'. |

Tests changed at the build stage, intent kept: `rf_4_*` now expects
"merged" where it expected "fast-forward"; `rf_16_*` and `rf_17_*` land
the approved work as a merge commit instead of moving `dev` to the
approved tip, which this fix deliberately refuses. The remote's refusal
now says "(frozen today)" so the reason is visible.
