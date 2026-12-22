# Red team: vault OS index lock, vault format 3, shared lockfile module

Scope: `git diff 671428f HEAD` on `claude/vault-lock` (lockfile.rs, vault.rs, repo.rs, changed tests, threat rows T95 to T97).
Tests: `crates/sc/tests/redteam_vault_lock.rs`. Each test asserts the secure behaviour, so a failing test is a confirmed finding.
Run: `cargo test -q -p sc --test redteam_vault_lock`. Result at review: 7 failed, 10 passed (about 13 s).
Platform: Linux only (root in a sandbox). Windows, macOS and NFS are reasoning (marked "reasoned").
Nothing was fixed, committed or pushed. Severity follows the role brief: critical = plaintext or key exposure, or silent data loss.
Threads share one process but each lock opens its own file description, so flock excludes threads exactly as it excludes processes; the one cross-process test (RV-10) kills a real holder.

## CONFIRMED

| # | Sev | Threat | Finding | Test | Suggested fix |
|---|-----|--------|---------|------|---------------|
| RV-1 | Medium | T96 (claimed mitigated) | `put` and `put_many` check the key, then write chunks and manifest into `self.dir/objects` by path with no lock. If the vault is rotated in that window, the stale writer's objects (sealed under the retired data key) land in the NEW vault. The later check under the lock refuses the index write, so no entry is lost, but the junk stays forever (no GC) and `verify()` reports the healthy new vault as damaged (2 bad objects in the test). T96 says "a writer that waited ... writes with the old key into the new vault: Mitigated"; true for the index, false for objects. The test holds the writer inside `store()` with a gated reader. `t95` cannot see this: it only lists names. | `rv_1_stale_writer_leaves_old_key_objects_in_the_rotated_vault` | Resolve the objects dir once (hold an open dir handle, or write objects only after taking the lock for small puts); or have `verify`/rotation ignore and prune objects not reachable from the index; and make t95 also assert `verify()` is clean. |
| RV-2 | Medium | T95, format bump claim | A format 1 (legacy) vault is never marked format 3: `open` calls `upgrade_header` only when `!legacy`. This build locks it with the OS lock, an older build (reads format 1, locks by `create_new` of `index.lock`) still opens it, and the leftover never-deleted `index.lock` makes the old build say "delete it if no writer is running". After the person deletes it, old and new builds both write with no common lock (see also RV-9). The format 2 to 3 bump's whole purpose (older sc must refuse) holds only for format 2 vaults. After the test's put the header is still format 1. | `rv_2_legacy_format_1_vault_stays_open_to_older_builds` | Migrate format 1 to a slots header on first write (it is already supported by `recover`/`set_key` paths), or write a marker the old build refuses (rename its lock path, e.g. use `index.lock2`/a new name so the old `create_new` never conflicts and the old build refuses on format). |
| RV-5 | Low-Medium | availability, new | Opening a format 2 vault to only read it now takes the write lock and rewrites `vault.json`. With a writer holding the lock, `sc vault list` fails after `SC_LOCK_WAIT` (60 s by default) although readers never needed the lock; a read-only mount or copy of a format 2 vault (backup, other user's vault) fails to open with a permission error (reasoned: the sandbox is root, which ignores modes). One-time per vault, but it is also the first thing every old vault hits after upgrading. | `rv_5_reading_a_format_2_vault_needs_the_write_lock` | Make the upgrade best effort: try the lock with zero wait and ignore `Locked`/`PermissionDenied`/read-only errors; upgrade on the first write instead of on open. |
| RV-6 | Low | symlink at lock path | The lock file is created with `create(true)`, which follows symlinks; the old code used `create_new` (O_EXCL, never follows). A dangling symlink planted at `index.lock` (or `.sc/lock`) makes the victim create an empty file at the target outside the vault, as the victim. Limited to creating an empty file; a symlink to an existing file just locks that file (two vaults can then share one lock, harmless but surprising). | `rv_6_dangling_symlink_at_the_lock_path_creates_a_file_elsewhere` | Create with `create_new` (retry open on `AlreadyExists`), and open with `O_NOFOLLOW` where available (`OpenOptionsExt::custom_flags`); refuse a lock path that is not a regular file (`symlink_metadata`). |
| RV-7 | Low | DoS, ignores `SC_LOCK_WAIT` | `File::open` is read-only and blocking: a FIFO planted at `index.lock` (or `.sc/lock`) blocks `open` forever, before the deadline loop starts. The old `create_new` could not hang. Same actor can already destroy the vault (T55), so low, but the T97 promise "stops after SC_LOCK_WAIT" is false for it. | `rv_7_fifo_at_the_lock_path_hangs_past_the_wait` | Open with `O_NONBLOCK` (Unix) and check `metadata().is_file()` after opening; refuse otherwise. |
| RV-9 | Medium | T95/T96 mutual exclusion | "The file is never deleted" is assumed, never checked. If `index.lock` is removed while a command holds it (older sc's own advice, a temp cleaner, a restore from backup, `git clean`), the next command creates a new file and locks it: two holders, so lost updates to the index return. The same applies to `.sc/lock`. The test holds the lock, removes the file, and a second lock succeeds. | `rv_9_deleting_the_lock_file_gives_two_holders` | After `try_lock` succeeds, compare (dev, inode) of the open file with `symlink_metadata(path)`; if different, drop it and retry. Windows: compare file ids, or rely on the open handle blocking delete (reasoned). |
| RV-11 | Low | T97, edge value | `SC_LOCK_WAIT` that is not a whole number ("1s", "1.5", "-1", "") is silently replaced by 60 s. A person who asks for a short wait waits a minute with no message. `0` and a huge value behave (RV-12). | `rv_11_unparseable_lock_wait_silently_becomes_sixty_seconds` | Refuse an unparseable value with an error naming it (or warn on stderr and use the default). |

## OPEN (reasoned, not tested)

| # | Sev | Topic | Reasoning | Suggested fix |
|---|-----|-------|-----------|---------------|
| RV-17 | High on Windows | Rotation cannot rename the vault directory | `rotate_inner` holds an open `File` (the lock) inside `dir`, then `fs::rename(&dir, &retired)`. On Windows a directory with an open file handle inside it generally cannot be renamed (access denied, even with FILE_SHARE_DELETE), so every rotation and `set_key` fails at the rename. Before this change the lock held no handle (it was just a file's existence). Every waiting writer or opener also holds a handle in the directory and blocks the rename for as long as it waits. Not testable here; needs the Windows CI job. | Take the lock on a file outside the vault directory (a sibling `<name>.lock`, which also fixes RV-9 and the "lock moves with the directory" confusion), or release before renaming and re-check after. |
| RV-18 | Medium | NFS and SMB | Read-only `File::open` plus `try_lock`: on Linux NFS, `flock` is emulated with byte-range locks, and an exclusive byte-range lock needs a file open for writing, so a read-only descriptor can fail with EBADF (a hard error, not `WouldBlock`). The commit that went read-only to fix RA-17 trades a permissions problem for a network-file-system one. macOS local disks and Windows `LockFileEx` accept a read-only handle (reasoned). | Document local disks only (design.md already says so for the repo); or on `EBADF`/`EINVAL` fall back to opening for write. |
| RV-19 | Low | Transient failure during rotation | Between `rename(dir, retired)` and `rename(tmp, dir)` the vault path does not exist: every concurrent `open`/`get` fails with "not a vault" or NotFound (pre-existing, but the new wait makes rotations longer-lived relative to waiters). `upgrade_header` adds one more caller of `read_capped` that surfaces a raw `Io` NotFound instead of `Setup`. No data effect; callers must retry. | Retry reads for a short time on NotFound when a `<name>.rotating` sibling exists. |

## REFUTED (tried, did not work)

| # | Attack | Test | Why it fails |
|---|--------|------|--------------|
| RV-3 | Format 2 header with a slot removed gets "upgraded" into a valid format 3 header; format 99 accepted | `rv_3_*` | `unlock` runs the slot and names MAC checks before `upgrade_header`; Corrupt is returned and the file is byte-identical. Unknown formats are refused. |
| RV-4 | Downgrade 3 to 2 (format is not MAC'd) to confuse this build | `rv_4_*` | This build re-verifies the MAC under the unlocked data key and rewrites format 3 with the same slots. Data intact. The only gain for an attacker is letting an older build in, which is the pre-existing rollback power over `vault.json` (RK-2); and that older build then sees the leftover `index.lock` file and refuses (fails closed) until someone deletes it (then RV-2/RV-9 apply). |
| RV-8 | Directory planted at `index.lock` | `rv_8_*` | Linux: flock works on a directory, still excludes, no crash. Windows cannot open a directory with `File::open`; reasoned error, not a hang. |
| RV-10 | A killed (SIGKILL) holder leaves the vault locked (T95) | `rv_10_*` | A real child process holds the lock; after `kill -9` the parent locks within 2 s and writes. Note: T95 cites no test that kills a holder; this is it. |
| RV-12 | `SC_LOCK_WAIT=0` and `=18446744073709551615` | `rv_12_*` | 0 fails at once with the message; the huge value waits without limit, no panic. |
| RV-13 | Starvation: one waiter against six writers hammering `put` | `rv_13_*` | The waiter got in well under 5 s. No fairness guarantee exists (polling 1 to 25 ms, no queue), so with a lock held for most of each cycle it could starve; not reached at this load. |
| RV-14 | Four writers re-opening and putting while the vault is rotated six times; every acknowledged put must survive and the final vault must verify | `rv_14_*` | No acknowledged write lost; `ensure_current` under the lock stops every stale writer. (Orphan objects from RV-1 did not appear in this run because the window is narrow; RV-1 forces it.) |
| RV-15 | Four openers of one format 2 vault upgrade at once | `rv_15_*` | The re-check of the format under the lock makes the second and later upgrades no-ops; header valid after 20 rounds. |
| RV-16 | `upgrade_header` racing a rotation writes the old header over the new vault | `rv_16_*` | The rotated vault is created as format 3, the lock serialises, and the MAC check against the caller's data key fails for the new header. Old key gets WrongKey, new key reads data, 20 rounds. |
| RV-20 | A crash in the middle of the upgrade write | reasoning | `write_header` uses `write_atomic` (temp file, fsync, rename, dir fsync): the old or the new header, never a mix. |
| RV-21 | Writer waiting on the old lock inode acquires it after rotation and writes with the stale key | `rv_1`, `rv_14`, agents `t95` | `ensure_current` after taking the lock compares the data key with the one on disk and refuses. The old inode lives on in the retired directory; waiters there never write to the new vault's index. (RV-1 is the objects, not the index.) |

## Changed tests: are they weaker?

- `rt_parallel_writers_*` is stronger (asserts all 16 succeed). Keep.
- `rt2_rotate_waits_while_locked` replaces "refused" with "waits then succeeds". It keeps the no-early-start check and adds the stale-file check. Fine, but timing based (250 ms) and it never kills a holder.
- `t32` end: the old assertion (no `index.lock` in the retired copy) is replaced by "retired copy lockable". It no longer checks that the NEW vault's lock is free and that its writers work, nor that the retired lock file's absence/presence matches the format. Acceptable.
- `agents::t95_*` accepts both outcomes (write acknowledged before the rotation, or refused after). The queue order is decided by polling, so on a given run the "refused" branch may never execute; it also never calls `verify()`, which is why RV-1 slipped through. Make the order deterministic (gate the writer's reader as in RV-1) and assert `verify()` is clean.
- `agents::t96_*` only checks the happy upgrade, not a legacy vault (RV-2), a read-only vault (RV-5), or a lock held by another process.
- No existing test kills a lock holder (T95's stated mitigation) or forces a rename while a waiter exists; RV-10 and RV-1 do.
- `concurrent_writer_waits_and_is_not_lost` (unit) is fine.

## What the threat model is missing

- The lock file's integrity: T95 to T97 assume it exists, is a regular file and is the same file for everyone. Deletion (RV-9), symlink (RV-6), FIFO (RV-7), and directory (RV-8) at the lock path need a row, as does "who can write the vault directory" (same actor as T55/T94).
- Mixed-version fleets: old and new builds on one vault or repository, including format 1 vaults (RV-2) and a `format` field that is not authenticated (RV-4). The row should say what stops an older build and which vault formats it does not cover.
- Non-local file systems (NFS, SMB) and Windows semantics for the lock and for renaming a directory with an open handle (RV-17, RV-18). design.md says "local disk" for repos; the vault has no statement.
- Writes that happen outside the lock (objects before the index, RV-1): the model treats "write with a stale key" as only an index problem.
- Environment values as input beyond overflow (RV-11): malformed values silently change a safety timeout.
- Fairness and starvation of the polling lock (RV-13): no bound is promised or measured under many writers; T97 only covers the give-up path.
- Readers: T95 to T97 do not say that opening a format 2 vault is no longer read-only (RV-5).

## Fixes (build stage, same PR)

| # | Result | Fix |
|---|--------|-----|
| RV-17 | Fixed (by design; not run on Windows) | The vault's lock moved out of the vault directory to `<vault>.lock` next to it, so a rotation holds no file open inside the directory it renames. Waiters through a rotation now wait on the same lock as everyone after it. CI runs on Linux only; a Windows run is still owed. |
| RV-1 | Fixed | A writer that finds the vault rotated under its lock removes the objects it wrote before taking the lock (their ids are keyed by the retired key, so they cannot be the new vault's). `agents::t95_*` now also calls `verify()`. Not new with this change: the window existed before. |
| RV-2 | Fixed | A format 1 vault is not written: the error says to run `sc vault rotate`, which makes a format 3 vault. Test adapted to assert that. |
| RV-5 | Fixed | Opening upgrades a format 2 vault only if the lock is free and the write succeeds; every write upgrades under its own lock. |
| RV-6, RV-7, RV-8 | Fixed | `lockfile::lock` takes only a plain file: checked before opening, created with `create_new`. A FIFO or directory is refused, not opened. Tests adapted: `rv_7` only unblocks the FIFO when stuck; `rv_8` expects the refusal. |
| RV-9 | **Partly, named reason** | A waiter re-checks (Unix) that the file it locked is still the one at the path, so it never holds a deleted file while someone locks the new one. A holder whose file is deleted cannot notice on every OS; deleting a held lock is tampering, like editing `.sc` by hand. `rv_9_*` ignored with that reason; threat T101. |
| RV-11 | Fixed | A malformed `SC_LOCK_WAIT` is an error, not 60 s. |
| RV-18 | Open | NFS behaviour unchanged; documented. |
| RV-19 | Open | Unchanged: the vault path is briefly absent during the swap. |

## Found later, on Windows CI (2026-12-22)

| # | Severity | Finding | Test | Fix |
|---|----------|---------|------|-----|
| RV-22 | Medium on Windows | `rotate` renames the vault directory while readers, which take no lock, may have a file in it open. Windows refuses, so the rotation fails with "Access is denied" (`rv_14_*`, 1 of the last 29 runs). Nothing is lost: the old vault stays and the copy is removed. | `rv_22_*` | The rename waits like every other file replacement (`retry_io`: at least 2 s, longer on a busy machine). A reader that holds a file longer still makes it fail, with the old vault in place. |
| RV-23 | Medium on Windows | The same for the second rename (copy to vault path) and for the one that puts the old vault back. If both fail there is no vault at its path until a person moves it; the error names both folders. | `rv_23_*` (second rename), `vault::tests::rv_24_*` (roll-back) | Same. When both wait, there is no vault at the path for twice as long. |
