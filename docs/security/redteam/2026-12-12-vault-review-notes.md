# Red team: vault review notes (#37 follow-up)

Scope: last commit on `claude/vault-review-notes` (c500bdc): `next_counter` in `copy_into` (RB-21) and the symlink-target check in `seen::refuse_inside` (RB-9, RB-10).
Tests: `crates/sc/tests/redteam_vault_review_notes.rs` (13 tests; 4 fail, all confirmed findings). Run on Linux as root. Nothing under `src/` was changed.
Threat model: T5, the attacker is the vault's storage. It controls the vault folder and its `<vault>.*` siblings. It does not control `SC_VAULT_SEEN`, the client's folders or the client's links.

Bottom line: nothing here lets the storage defeat rollback detection. The fix does what it says for links that exist and for one-hop dangling links. The four confirmed items are gaps in the path check that need the client to pick an odd counter-file path or to hard-link its own file into the vault folder; none is reachable by the storage alone. Fix 1 is complete: every counter increment goes through `next_counter`.

| # | Severity | Attack | Result | Test |
|---|----------|--------|--------|------|
| RN-1 | Low | Two dangling links (`link1 -> link2 -> <vault>/new`): the check resolves one hop, sees `link2`, passes | CONFIRMED check gap; not usable (see RN-2) | `rn_1_two_hop_dangling_chain_into_the_vault_is_refused` (fails) |
| RN-2 | Low | Use RN-1: storage creates `<vault>/new` so the counter file lands in the vault | Refuted: updates only follow a link whose target exists; the first write renames a regular file over `link1` | `rn_2_storage_creates_the_chain_target_after_open` |
| RN-3 | Medium if it worked | A directory symlink above the file, to the vault or a `<vault>.*` sibling | Refuted: the folder above is canonicalized | `rn_3_directory_symlink_above_the_file_is_refused` |
| RN-4 | Medium if it worked | Relative link targets with `..` into the vault, existing or not | Refuted | `rn_4_relative_link_targets_into_the_vault_are_refused` |
| RN-5 | Medium if it worked | Chain of existing links ending in the vault | Refuted: `canonicalize` resolves every hop | `rn_5_chain_of_existing_links_into_the_vault_is_refused` |
| RN-6 | Medium if it worked | A link whose target is the vault folder or a sibling folder | Refuted: the path check passes it but opening fails closed ("not a plain file"); nothing is written | `rn_6_link_to_the_vault_directory_itself_fails_closed` |
| RN-7 | Low | `<dir>/missing/../<vault>/ctr`: the check walks up to the deepest existing folder lexically and ignores `..`; `create_dir_all` then makes `missing` and the write lands in the vault | CONFIRMED; the path comes from the client's own environment, so it is a hole in the RB-9 check, not a way for the storage to act | `rn_7_dotdot_after_a_missing_folder_reaches_the_vault` (fails) |
| RN-8 | Low | Counter file hard-linked into the vault folder: the storage empties it in place and serves an old copy; neither check sees hard links | CONFIRMED; needs the client to link its own file in, and the next counter raise replaces the link | `rn_8_hard_linked_counter_file_lets_storage_empty_it` (fails) |
| RN-9 | Low | Retarget the link after the check (time of check to time of use) | Refuted for T5: only someone who can write the client's folder can change the link, and the storage cannot; the check is open-time only and a client that retargets its own link is outside the model | `rn_9_retargeting_after_open_is_only_possible_for_the_client` |
| RN-10 | Low | A counter file whose own name looks like a sibling (`<vault>.key.seen`) | By design (the file's own name is not checked; this is the default layout); passes | `rn_10_file_named_like_a_sibling_is_accepted_by_design` |
| RN-11 | High if it worked | The new check breaks the main check for a valid link to a file outside the vault | Refuted: rollback is still caught and the link stays a link | `rn_11_link_outside_the_vault_still_detects_rollback` |
| RN-12 | Low | Another counter increment still unchecked (fix 1) | Refuted: the three in `put`/`put_many`/`remove` and the one in `copy_into` all use `next_counter`; no other raise exists. Source scan, since a counter at the maximum cannot be written without the data key (the unit test covers rotation) | `rn_12_no_unchecked_counter_increment_remains` |
| RN-13 | Low | Counter file in a `<vault>.*` sibling folder that does not exist yet (`v.rotating/seen`): only existing folders are compared, so it passes and the client creates the folder | CONFIRMED; client-chosen path, and a later rotation refuses to run over the folder (fail closed) | `rn_13_counter_file_in_a_sibling_folder_that_does_not_exist_yet` (fails) |

Suggested fix for RN-1, RN-7, RN-13: normalize the path lexically (resolve `..`) before the walk-up, compare the whole path against `<vault>.*` by name even when the folder does not exist, and follow dangling link chains hop by hop. RN-8: refuse a counter file with more than one hard link (`nlink > 1`).

Not tested: case-insensitive and Unicode-normalizing file systems (macOS, Windows): the `<vault>.` prefix is compared byte for byte against names from `canonicalize`, so a differently normalized sibling name could slip by; and Windows (symlinks need privilege, junctions are not `is_symlink`, `\\?\` paths from `canonicalize`), reasoned only.
Not tested: a counter at `u64::MAX` through the public API (needs the data key; only the unit test covers it), network file systems, and bind mounts.

## Fixes (build stage, same PR)

| # | Result | Fix | Test |
|---|--------|-----|------|
| RN-1 | Fixed | `refuse_inside` follows a link chain hop by hop (up to 40), checking every hop, existing or not. RN-2 is now refused at open, before any write; that test was changed to expect the refusal. | `rn_1_*`, `rn_2_*` |
| RN-7 | Fixed | The folders above the file are resolved from the deepest existing one on disk, with `.` and `..` worked out by name. | `rn_7_*` |
| RN-13 | Fixed | Folders that do not exist yet are compared by name too. | `rn_13_*` |
| RN-8 | Partly fixed | On Unix, a counter file with more than one hard link is refused at open. The window between the client making the link and its next open stays: the original test is ignored as an accepted limit, with that reason. | new `rn_8b_hard_linked_counter_file_is_refused_at_open`; `rn_8_*` ignored |

Each fix was removed on purpose and a test failed: one hop only (RN-1, 2, 5), no hard-link check (RN-8b), `..` ignored (RN-7), existing folders only (RN-3, 7, 13).
Still not covered: case-insensitive and Unicode-normalizing file systems, and Windows (see above).
