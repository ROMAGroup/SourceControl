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
| Accounts, tokens, limits, record | built; the server that applies them is not |
| Job queue | built; nothing uses it yet |
| Server: sign-in, health, numbers | built |
| Push and pull over the network | next |

## Running it
```sh
export SC_HOST_DATA=/var/lib/sc-host/data SC_HOST_CERT=... SC_HOST_KEY=...
sc-host run
sc-host ask ready --host <name>:7420 --ca ca.pem     # exit code 0: it can work
SC_TOKEN=... sc-host ask numbers --host <name>:7420 --ca ca.pem
```
**Settings** come from the environment only:

| Name | Usual | Meaning |
|------|-------|---------|
| `SC_HOST_DATA` | none | the data directory |
| `SC_HOST_LISTEN` | `127.0.0.1:7420` | address and port; the usual one is reached from this machine only |
| `SC_HOST_CERT`, `SC_HOST_KEY` | none | certificate chain and private key (PEM); the key for its owner only and outside any repository |
| `SC_HOST_CLIENT_CA` | none | with it, a client also needs a certificate signed by this CA |
| `SC_HOST_FREE_GB` | 2 | disk space that always stays free |
| `SC_HOST_STOP_SECONDS` | 30 | how long running work gets at a stop |

It does not start with settings that would leave a door open or let nobody in.
- **A new certificate** is used within 30 seconds of the files changing. If it
  cannot be read, the old one goes on and the log says so.
- **Stopping** (Ctrl-C, SIGTERM, a Windows shutdown): no new connections, idle
  ones are told, running requests and jobs get their time, jobs not done go back
  to the queue, the database is closed.
- **Linux:** `crates/sc-host/deploy/sc-host.service` runs it under systemd with
  a user of its own and no access to anything but its directory and the
  network.
- **Windows:** run it from Task Scheduler at start-up, as a user of its own
  that owns the data directory. There is no Windows service yet.
- **The log** (standard error) has our own words, names and numbers. What
  failed inside is only there; a client is told that something did.

## The conversation
`sc/1` frames (`crates/sc/src/packet.rs`) over TLS 1.3. No HTTP and nothing
for a browser, so what browsers can be tricked into does not apply.
1. The client says hello with a version and a token. The host answers with the
   account's name.
2. The client asks, one request at a time (`crates/sc/src/sync.rs`), and gets an
   answer or a fault with a kind and, if waiting helps, for how long. A fault
   ends the connection only when the token stopped working or what follows
   could not be understood.
3. Without a token it can ask for `health` (something answers) and `ready`
   (the host can work: a row was written and read back, the disk has room, no
   job has waited for 15 minutes). Both answer in words only.

**What each connection gets:** 10 seconds for TLS and again for its hello, 2
minutes of silence, a minute for one message in either direction, an hour for a
request. 1024 connections in all, of which strangers can hold 256, 16 for one
address; addresses someone signed in from lately, and the host's own machine,
have 256 each. Messages of all connections share 256 MB: room is taken
before a message is read, and one too large for its step is refused unread.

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

- **A restore never gives back a right that was taken away.** Tokens revoked,
  people switched off and permissions removed since the backup stay so: they
  are read from the database being replaced. If that one is gone or damaged,
  all tokens end and new ones have to be made; `--keep-tokens` lets them live
  if you know that none was revoked.

## People, agents and tokens
```sh
sc-host account add ada --host-admin             # a person, by GitHub login
sc-host account add builder --agent-of ada --model <exact model id>
sc-host repository add game
sc-host grant ada game push                      # read, push, admin or nothing
sc-host token new ada --label laptop             # shown once
sc-host token new builder --only game=read --days 1
sc-host token rotate 3 --overlap-hours 24
sc-host token revoke 3
sc-host account off ada                          # and all her agents, at once
```
These work beside a running host, and only on the host itself: whoever can
write its data directory is in charge of it anyway.
- **Names** are About's
  [org-model](https://github.com/ROMAGroup/About/blob/main/org-model.md)'s. The
  permissions are `repositories.read`, `.push` and `.admin`, each containing
  the ones before it, given for each repository. There are no roles yet.
- **A token** is `sct_` and 256 random bits. Only its BLAKE3 hash is stored.
  A person's works for 90 days and an agent's for 7 unless you say otherwise,
  a year at most. `sc` refuses to commit one to a public file.
- **The token decides the name** that a push, a lock or the record gets. What a
  client says about itself counts for nothing.
- **An agent never may more than its person**, whatever it was granted itself,
  and stops with them. A token with `--only` never may more than that, nor
  more than its account.
- **Every request asks the database** (`accounts::allow`, the only place that
  decides), so taking something away works at once. Someone who may not read a
  repository gets the same answer as for one that does not exist.

## Limits
`limits.rs`: buckets that refill, for each token, person, address and
repository, counting requests, bytes, heavy work, new connections and failed
sign-ins. A request takes from all its buckets or from none, and a refusal
says how long to wait.
- IPv6 counts by /64, since one machine has all of it, and more loosely by /48.
- Failed sign-ins count against the address, never against a name, so a
  stranger cannot lock anyone out.
- At most a set number of addresses is remembered; further ones share a
  bucket. People, tokens and repositories have a space of their own.

`quota.rs`: every repository and person has a largest size (`--max-gb`), and
part of the disk always stays free so that the database can be saved. An
upload gets a promise of room first, and promises count, so many at once
cannot pass a limit together.

## The record
Who did what, when, and how it ended: `sc-host log show`, `sc-host log verify`.
- A change to accounts, tokens or permissions is recorded in the same write,
  so there is never one without the other. A longer act (a push) is written
  down before it begins and again when it ends; after a crash the next start
  adds "cut off".
- Each line holds the hash of the one before, so a changed or missing line is
  found. Someone who can write the file could still compute all of it anew: note the
  tip that `verify` prints somewhere else and pass it with `--tip` later.
- Floods of the same thing become one line a minute with a count.
- No token, file name or text from a stranger goes in. It is never shortened;
  a line takes about 300 bytes.

## Jobs
`jobs.rs`: work that outlives a request, kept in the database and done by a
few worker threads. It is **not** the landing queue, which decides what reaches
a repository's `main` and keeps its own files; this one does the host's
short work around it (taking in a push, cleaning up).
```sh
sc-host jobs list --dead     # given up, with the reason
sc-host jobs requeue 12
sc-host jobs cancel 12
```
- **A job runs at least once and counts exactly once.** Only who holds it can
  end it, and what it changes in the database belongs into the write that ends
  it. So a job's code must be safe to run again from the start.
- **Holding** is a lease of 60 seconds that a running worker keeps renewing.
  If it goes silent, the job goes to another and the late answer is refused.
  When the host starts, everything the last one held is taken back.
- **The same key is the same job,** as long as it is remembered (7 days after it
  is done, 30 after it was given up).
- **Failures** are tried again after 2 seconds, doubling up to 10 minutes, with
  a random part so that they do not all come back together. After 5 tries a
  job is given up, with its last reason. A try that could not run for a reason
  outside it (disk full, repository locked) does not count. One the host died
  in does, or a job that kills the host would do so for ever.
- **Turns.** Repositories take turns, at most 2 jobs of one at a time, and
  never two that change it. Within one, more urgent work passes the rest by a
  minute or two, so nothing waits for ever.
- **Limits:** 10,000 waiting in all, 1,000 for one repository, 500 for one
  person. More is refused with "try again later".
- **Stopping** takes no new jobs, waits for the running ones for a set time and
  gives the rest back without counting the try.

## Speed
`cargo run --release -p sc-host --example bench`. Numbers are in the pull
requests that changed them.

## Not done yet
- Everything marked "next" above.
- Power cuts are not tested, only `kill -9` (which leaves the system's own
  buffers intact), a full disk and damaged files.
