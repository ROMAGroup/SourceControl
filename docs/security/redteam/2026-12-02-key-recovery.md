# Red team: key recovery, 2026-12-02

Scope: commit `b170084` (vault key slots, `sc vault init --recovery-out`,
`recover`, `rotate`, `status`): `crates/sc/src/vault.rs`, `config.rs`,
`main.rs`, [research/key-recovery.md](../research/key-recovery.md) and
threats T20, T30-T36. Tests are in `crates/sc/tests/redteam.rs`, named
`rt2_*`. A CONFIRMED row has a test that fails today. A REFUTED row has a
passing regression test, or says why none was needed. An OPEN row could not
be tested here.

Run: `cargo test -p sc --test redteam`. Result at the time of writing:
`test result: FAILED. 46 passed; 9 failed` (9 failures = the CONFIRMED rows
below; every earlier test still passes). `sc check .`: 0 blocked.

## Attacks on the model
1. **T30 "Mitigated" is wrong against anyone with an older `vault.json`.**
   `recover` re-wraps the same data key. The server, a backup, or Git history
   of a public repo keeps the old header, and the old key unwraps the data
   key from it, including data written after recovery (RK-2). A *lost* key
   that someone else *finds* is a leaked key. Slot-only revocation has this
   limit in LUKS too, so part of this is inherent; the bug is the claim, the
   CLI message "the old one no longer opens this vault", and T30's wording.
2. **T31 covers swapped and edited slots, not deleted or replaced ones.** The
   slot list itself is not authenticated, so a server can remove the
   recovery slot (RK-3) or break it while `status` still says "set" (RK-4).
   Deleting the whole vault is always possible for a server; the problem is
   that this one is silent and only shows when the user needs recovery.
3. **The storage format changed without a version bump or migration**
   (RK-1). The repo rule "storage changes ... must keep old data readable" is
   broken, and the error tells the user their vault was tampered with.
4. **`vault.json` has no rollback protection.** The index counter only
   covers the index. Detecting a rolled-back header needs client-side state
   (remembered header hash or counter); for an attacker who already holds an
   old key plus an old header, only rotation helps. Inherent; document it.
5. **Rotation assumes one process.** A handle opened before a rotation keeps
   the old data key and can write into the new vault after the rename
   (RK-5). The lock lives inside the directory being renamed.

## Findings
| Id | Attack | Status | Severity | Test | Suggested fix |
|----|--------|--------|----------|------|---------------|
| RK-1 | Vault made by the previous build (`vault.json` with `key_check`, objects under the master key) fails to open: `Corrupt("missing field slots")`, shown as "corrupt or was tampered with" | CONFIRMED | high (all existing vaults unreadable by the new build; data intact on disk) | `rt2_vault_created_before_key_slots_still_opens` | Bump `FORMAT` to 2; keep reading format 1 (data key = old master key) and offer `sc vault upgrade` that adds slots; test opening a format-1 vault. |
| RK-2 | After `recover`, restore the pre-recovery `vault.json` (server, backup, Git history): the revoked key reads data written after recovery | CONFIRMED | high (partly inherent) | `rt2_recover_revocation_undone_by_old_vault_json` | Make `recover` re-encrypt under a new data key (as `rotate` does), or at least change T30 to "only against parties without an older vault.json", reword the CLI message, and say a found key must be rotated. |
| RK-3 | Server deletes the recovery slot from `vault.json`; vault opens normally with the primary key, no warning | CONFIRMED | medium (silent loss of the recovery path) | `rt2_server_can_strip_recovery_slot_silently` | Authenticate the header: store a MAC of the canonical slot list under a data-key subkey and check it on open; refuse or warn on mismatch. |
| RK-4 | Server replaces the recovery slot's `wrapped` with junk: `has_recovery()` / `sc vault status` say "set", recovery key no longer opens | CONFIRMED | low | `rt2_status_reports_broken_recovery_slot_as_set` | Same header MAC as RK-3; until then, `status` should say "present, not verified". |
| RK-5 | Handle opened (e.g. by `recover`) before another process rotates: its `set_key` locks the *new* directory (rotate's lock moved with the old dir) and writes a primary slot wrapping the old data key. New everyday key opens to an unreadable index. Same race lets a stale `put` drop old-key objects into the new `objects/`, which `verify` then reports forever | CONFIRMED | medium (new recovery key still works; user is told the new key works) | `rt2_set_key_after_concurrent_rotate_breaks_new_vault` | Under the lock, re-read the header and check the slot this handle opened with still unwraps to `self.data` (or that the index opens) before writing; abort otherwise. Same check at the start of `put`. |
| RK-6 | `sc vault rotate --new-key-out <vault>/new.key --recovery-out <vault>/r.key` succeeds, but the key files move with the old dir into `<vault>.retired-*`; printed paths don't exist, and the advice "delete the old vault" deletes both new keys. `init --recovery-out` and `recover --new-key-out` also accept paths inside the vault dir, which is meant to be copied to a server | CONFIRMED | medium (data loss if followed; plaintext key next to synced ciphertext) | `rt2_cli_rotate_moves_new_keys_into_retired_dir` | Refuse any key output path inside `SC_VAULT_DIR` (canonicalise both; also its `.rotating`/`.retired-*` siblings). |
| RK-7 | `SC_VAULT_DIR` is a symlink: `rotate` renames the symlink, the new vault lands next to it (maybe another disk or an unsynced folder) and the symlink target keeps the old vault | CONFIRMED | low | `rt2_rotate_through_symlinked_vault_dir` | Canonicalise the vault dir before rotating, or refuse a symlinked vault dir with a clear message. |
| RK-8 | Two rotations in the same second pick the same `<vault>.retired-<secs>`; the rename fails after the full copy and leaves `.rotating` behind | CONFIRMED | low | `rt2_rotate_twice_in_one_second` | Add random bytes (or a counter) to the retired name, and check it does not exist before copying. |
| RK-9 | Rotation that fails mid-copy (one damaged object) leaves the partial `<vault>.rotating`; the CLI deletes the new keys, so it is junk that blocks every later rotation of a possibly leaked key | CONFIRMED | low | `rt2_failed_rotate_leaves_rotating_dir` | Remove the `.rotating` dir on any error before the first rename. Consider letting rotation skip (and report) unreadable entries so one damaged object cannot block rotating a leaked key. |
| RK-10 | Pre-plant `<vault>.rotating` as a dangling symlink to steer the new vault outside | REFUTED (`create_dir_all` does not follow it; an existing target is refused by `exists()`) | n/a | `rt2_planted_rotating_symlink_is_not_followed` | Keep. A race between the `exists()` check and `create_dir_all` remains; use `create_dir` (not `_all`) for the leaf. |
| RK-11 | Rotate while another writer holds `index.lock` | REFUTED (Locked, nothing created) | n/a | `rt2_rotate_refused_while_locked` | Keep. |
| RK-12 | `set_key(Recovery, k)` with `k` equal to the primary key | REFUTED | n/a | `rt2_set_recovery_equal_to_primary_refused` | Keep (T33 only tested the primary direction). |
| RK-13 | `recover` with the everyday key relabelled `sc-recovery-key-v1:` | REFUTED (opened via primary is refused; no key file left; vault unchanged; key not echoed) | n/a | `rt2_cli_recover_refuses_relabelled_primary_key` | Keep. |
| RK-14 | Recovery key in `SC_VAULT_KEY` used for everyday commands | REFUTED (prefix refused, not echoed) | n/a | `rt2_recovery_key_in_env_refused_not_echoed` | Keep. |
| RK-15 | Server forges a slot, moves a wrap between slots, or renames a slot | REFUTED (slot name in AAD; server holds no user key) | n/a | `t31_slot_records_cannot_be_swapped_or_edited` | Keep. |
| RK-16 | Crash (or failed `rename`) between the two renames in `rotate`: `SC_VAULT_DIR` is missing, the error is "not a vault (no vault.json)" with no hint, there is no resume or roll-back, and on a returned error the CLI deletes the new keys while `.rotating` may already be complete | OPEN (needs fault injection; data stays readable in `.retired-*` with the old keys) | low | none | On error after the first rename, rename back; on open of a missing vault, look for `<name>.retired-*` / `<name>.rotating` and say what to do. |
| RK-17 | `rotate`'s `IndexLock` is dropped after the renames, so it deletes `<vault>/index.lock` of the *new* vault, which another writer may have taken in that window | OPEN (narrow race; not deterministic) | low | none | Release the lock explicitly on the retired path and `mem::forget` the guard, or hold a lock outside the renamed directory. |
| RK-18 | `recover`: header rename succeeds but the directory fsync fails, `set_key` returns Err, CLI deletes the new key file although the old primary is already revoked | OPEN (fault injection; see RT-34) | low (recovery key still works; re-run `recover`) | none | Treat post-rename fsync failure as success-with-warning, or keep the new key file and say so. |
| RK-19 | Zeroisation: `write_new_key_kind` builds the key hex with a temporary `crypto::hex(...)` String that is never wiped; `vault_key_from_env` drops the key text unwiped when both sources are set; the OS keeps its own copy of `SC_VAULT_KEY` in the environment (inherent) | OPEN (inspection) | low (T23) | none | Hex into a `Zeroizing<String>` directly; zeroize `text` in every branch; document that env keys live in the process environment. |
| RK-20 | Timing of trying slots in order reveals which slot matched | REFUTED by inspection | n/a | none | Keys are random 256-bit; which slot matched is not secret from the local user. |

## Fixes (same PR)
| Id | Fix | Test now |
|----|-----|----------|
| RK-1 | `FORMAT` is 2. Format-1 headers still open: the key is checked against `key_check` and used as the data key. Changing a key on such a vault rotates it into format 2. | `rt2_vault_created_before_key_slots_still_opens` passes |
| RK-2 | `set_key` (and so `sc vault recover`) re-encrypts under a new data key, keeping the other slot's key. The vault must be opened with the *other* key. CLI message rewritten: says where the old vault is kept and that copies made elsewhere stay readable with the old key. | `rt2_recover_revocation_undone_by_old_vault_json`, `t30_*` pass |
| RK-3 | `vault.json` carries `names_mac`, a keyed BLAKE3 MAC (data-key subkey) over the sorted slot names; open fails with `Corrupt` on mismatch. `t31` now expects a renamed slot to be refused instead of ignored. | `rt2_server_can_strip_recovery_slot_silently`, `t31_*` pass |
| RK-4 | Each slot carries `check`, a MAC over its name and wrapped key. `has_recovery` is true only when the recovery slot's check verifies. | `rt2_status_reports_broken_recovery_slot_as_set` passes |
| RK-5 | `ensure_current` re-unlocks the header with the handle's key and compares data keys; called in `put` (before writing objects and again under the lock), `remove`, `has_recovery`, `set_key` and `rotate`. | `rt2_set_key_after_concurrent_rotate_breaks_new_vault`, `rt2_stale_handle_cannot_write_after_rotate` pass |
| RK-6 | CLI refuses key output paths inside the vault directory or a `<vault>.*` sibling (canonicalised). | `rt2_cli_rotate_moves_new_keys_into_retired_dir` passes |
| RK-7 | `rotate` canonicalises the vault path first, so the symlink keeps pointing at the rotated vault. | `rt2_rotate_through_symlinked_vault_dir` passes |
| RK-8 | Retired name is `<vault>.retired-<random>-<secs>`, checked free before copying. | `rt2_rotate_twice_in_one_second` passes |
| RK-9 | A failed copy removes the `.rotating` directory (only ever one this call created: an existing path, including a symlink, is refused first via `symlink_metadata`). | `rt2_failed_rotate_leaves_rotating_dir`, `rt2_planted_rotating_symlink_is_not_followed` pass |
| RK-16 | If the second rename fails, the old vault is renamed back and the error says where each copy is. A crash between the renames is still not handled on next open. | none (needs fault injection) |
| RK-17 | The lock guard is forgotten after the swap and the moved lock file is removed from the retired directory, so a lock another writer takes in the new vault is never deleted. | `t32_*` checks the retired lock is gone |
| RK-18 | `rotate` no longer reopens after the swap (it cannot fail after the swap now). The CLI deletes new key files on error only if the old vault still opens with the old key. | none (needs fault injection) |
| RK-19 | The temporary hex string is wiped; the env key text is wiped when both sources are set. The OS copy of the environment remains (T23). | inspection |

Still open: RK-16 crash-between-renames recovery on next open; one damaged
object still blocks a rotation (by design for now: rotating past unreadable
entries would silently drop them).

## Not tested
- Windows: no permission check on key files, `rename` over an existing
  directory behaves differently, so `rotate` has not been run there.
- Network sync of the vault directory (no server yet): whether `.retired-*`
  and `.rotating` siblings get uploaded depends on how the sync step picks
  files.
