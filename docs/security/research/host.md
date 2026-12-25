# Research: a small server's database

Questions that needed sources before the host was built. Read 2026-12-23
unless a line says "unverified".

- **Is SQLite enough?** One machine, tens of people, hundreds of agents. Its
  own guide names "many concurrent writers" and "data on a network drive" as
  the cases for something else ([whentouse](https://www.sqlite.org/whentouse.html)).
  We queue writes in one thread and refuse network drives. A database server
  would add a second program to run, secure and back up.
- **What does a saved write survive?** In WAL mode `synchronous=NORMAL` can
  lose the latest transactions in a power cut; `FULL` flushes at each commit
  ([pragma](https://www.sqlite.org/pragma.html#pragma_synchronous)). We use FULL
  and share one flush among waiting writes.
- **Why does the log grow?** A checkpoint cannot pass a reader's position, so
  readers that always overlap let the log grow without end
  ([wal](https://www.sqlite.org/wal.html#avoiding_excessively_large_wal_files)).
  Hence time limits on reads and a short pause for new ones.
- **How do SQLite files get damaged?** By copying a live file, by separating
  it from its log, by links and second names, by locks that a network drive
  does not honour ([howtocorrupt](https://www.sqlite.org/howtocorrupt.html)).
  Each has a check in `dir.rs`; copies go through the
  [backup API](https://www.sqlite.org/backup.html).
- **A file from elsewhere** can carry triggers and views that run code; SQLite
  advises `trusted_schema=OFF`, `DEFENSIVE` and `cell_size_check=ON`
  ([security](https://www.sqlite.org/security.html)).
- **After fsync fails** a later fsync can succeed though the data never
  reached the disk (found in PostgreSQL in 2018, unverified here). So the
  first failure stops all writing until a restart.
