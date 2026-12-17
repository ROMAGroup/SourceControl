# Red team: streamed object copy in push and pull

Scope: `send_objects`, `copy_object_from`, `put_object_file`, `get_framed`,
`sync_dirs` and the directory flushes in `write_batch` and `write_in_order`
(crates/sc/src/repo.rs). Reviewer: a fresh agent session that did not write
the change. Attacks were run in a throwaway copy of the tree.
Platform: Linux. Windows and macOS are reasoned.

## Verdict
No regression. The one confirmed finding hangs the old read path the same
way, and three open gaps are older than this change.

## CONFIRMED

| # | Sev | Finding | Status |
|---|-----|---------|--------|
| SP-1 | Low | A source whose object is swapped, between the plain-file check and the open, for a symlink to a FIFO blocks the copy forever. A symlink swapped in the same window lets a hostile source test whether a file the receiver can read exists and what it holds (the id check fails or passes). `get_object` and `get_framed` have the same window. | Not fixed here (named reason): the old path has the same hang, so this change does not make it worse, and the fix (open with `O_NOFOLLOW` and `O_NONBLOCK`, then check it is a plain file) needs a new crate such as `libc`, since the standard library does not name those flags portably. Left to the separate bug audit of SourceControl. |

## REFUTED
- Wrong bytes or kind under an id: every byte written is hashed; the id and
  the `sc-<kind>` header are checked after the last byte, before the rename.
- Bad ids and paths: `is_id` runs before any path is built; trees refuse
  blob names that are not ids before `send_objects` uses them.
- A file growing past `MAX_OBJECT`: checked before reading and as a running
  total; at worst a temporary file of that size is written, then deleted.
- Leftover temporary files after an error: removed on every error path;
  only a crash leaves one, and `fsck` skips `.tmp-` names.
- Order on disk: blob directories are flushed before trees are written,
  and tree directories before commits, as before.
- Checks the old path did: id format, plain file, size, hash, kind and
  de-duplication are all kept; trees and commits are passed on as the exact
  stored bytes the old code rebuilt.
- Windows and macOS: `sync_dirs` does nothing off Unix, exactly as the old
  `write_atomic`; macOS flushes the directory the same way as before.

## OPEN (older than this change)
- `write_in_order` renames commit objects without flushing their
  directories, so after a crash the branch can name a commit whose file is
  gone. Flushing them costs one more disk sync per push (10 to 11 in a small
  push), which made `100 agents land at once (pull+merge+push)` about 8%
  slower in `cargo xtask bench`, so it is left to the bug audit to weigh.
- The entry for a new shard directory in `objects/` is never flushed.
  ext4 and XFS keep it through their journal; btrfs may not.
- `write_batch` renames trees in parallel, so an error or a reordering
  filesystem can leave a parent tree without a subtree, and the next push
  stops at the parent.
- `write_in_order` names its temporary files `.tmp-<id>-<pid>` and
  truncates, so two pushes of one commit inside one process can truncate a
  file the other already renamed.
