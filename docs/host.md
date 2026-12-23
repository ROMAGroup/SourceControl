# The host

`sc-host` (`crates/sc-host`) is the program that will run on ROMA's own
machine, keep the shared repositories and let people and agents reach them
from other computers ([design.md](design.md), "Where it runs"). This page says
how it works, how to run it and what it does not do yet. What it protects
against: threats T220 on in [security/threat-model.md](security/threat-model.md).

## What there is
| Part | State |
|------|-------|
| Database, backups | built |
| Accounts, tokens, limits, record | next |
| Job queue | after that |
| Server, push and pull over the network | after that |

## The data directory
One directory holds everything: `--data DIR` or `SC_HOST_DATA`, an absolute
path outside any repository, on a disk of the machine itself.
```text
host.db            the database (with host.db-wal and host.db-shm while it runs)
backups/           copies of it, each with a .json note beside it
host.lock use.lock who is using it; the system frees them when a program ends
replaced-<time>-*  what a restore put aside; delete it when you no longer need it
```
It is refused when that is safer than going on: other users can open it or a
file in it, a file is a link or has a second name, it is inside a repository
or on a network drive, someone could swap it from a parent directory, the
database is missing but its log is there, or another host runs on it. On
Windows a new directory takes its access list from the parent, which is not
checked: make it where only the host's own user has access.

## The database
SQLite, built in. The repositories stay files; the database holds what the
host itself must remember.
- **One thread writes.** SQLite allows one writer anyway; a queue in front of
  it makes waiting fair and gives it an end. The queue has a fixed length
  (1024). When it is full the answer is "busy, try again in N ms", at once.
- **A write is all or nothing,** also when its code fails or panics. Writes
  that wait together are saved with one flush to disk (`synchronous=FULL`),
  and none is answered before it. That makes many small writes fast without
  giving up that an answered write survives a power cut.
- **Everything has a time limit.** Work nobody waits for any more is not
  started. If it had already started when the caller's time ran out, the
  caller waits for the end, or is told that it may have been saved.
- **The same request twice is done once.** A request with an id keeps its
  answer for 24 hours; sent again, it gets that answer. Another request under
  a used id is refused.
- **Reads** have their own connections, which cannot write, see one moment in
  time and are stopped after 5 seconds.
- **The write-ahead log stays small** (64 MB). Overlapping reads would keep
  SQLite from ever emptying it, so at that size new reads wait a moment.
- **After a failed flush nothing more is written** until a restart: nobody
  knows then what reached the disk, and a restart reads back what did.
- **Slow operations** are remembered by name and time, never with their values.
- **Tables change in numbered steps** (`src/migrations/`), each in one
  transaction, after a copy of the database was made. A step that shipped is
  never edited: its checksum is stored, and a database made by other steps or
  by a newer version is refused.

## Backup and restore
```sh
sc-host db backup                     # also while the host runs
sc-host db restore --check <backup>   # rehearse: checks it and opens a scratch copy
sc-host db restore <backup>           # the host must be stopped
sc-host db check                      # looks for damage in all of it
sc-host db status --json
```
- A backup is one moment in time. It gets its name only after it was read back
  and every table compared with the original.
- **Kept:** the newest 8, one a day for 14 days, one a week for 8 weeks, and
  the last 3 copies made before an update. Mistakes are often seen late, so
  old ones thin out instead of ending; made hourly that is at most 30 files.
  Other files in `backups/` are never touched.
- A restore checks the backup first, puts the present database aside and only
  then moves the new one in. If it is cut off, the host refuses to start until
  it is run again.
- **Copy `backups/` to another disk.** On the same disk it helps against
  mistakes, not against losing the disk. The repositories' files need a backup
  of their own; there is no command for it yet.

## Speed
`cargo run --release -p sc-host --example bench`. Numbers are in the pull
requests that changed them.

## Not done yet
- Everything marked "next" above.
- Power cuts are not tested, only `kill -9` (which leaves the system's own
  buffers intact), a full disk and damaged files.
