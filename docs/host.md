# The host

`sc-host` (`crates/sc-host`) is the program that runs on a machine of your
own, keeps the shared repositories and lets people and agents reach them
from other computers ([design.md](design.md), "Where it runs"). This page says
how it works, how to run it and what it does not do yet. What it protects
against: threats T320 on in [security/threat-model.md](security/threat-model.md).

## What there is
| Part | State |
|------|-------|
| Database and its backups | built |
| Backup of everything to another disk | built |
| Accounts, tokens, limits, record | built |
| Job queue | built |
| Server: sign-in, health, numbers | built |
| Clone, push and pull over the network | built, for public files |
| Private files, which the host cannot read | [private-files.md](private-files.md) |
| File locks | built: [locks.md](locks.md) |
| `sc land` and the landing queue | built: [queue.md](queue.md#on-a-host); the host runs no checks |
| Agent runs started from anywhere | built: [runs.md](runs.md); a runner does them, never the host |

## Using a host
Whoever runs the host makes an invite (`sc-host invite ada`) and sends it to
you. Nothing else is needed: no account anywhere else, GitHub included.
```sh
sc host join -                       # then paste the invite; or a file with it
sc clone sc://studio/game game       # `studio` is what the host calls itself
cd game && sc pull && sc push        # as with a directory
sc remote sc://studio/game           # for a repository you have already
```
- **An invite** has the host's addresses (8 at most), its CA and a code that works once,
  within 3 days unless said. `sc` makes a new token of its own and the host
  exchanges the code for it, so the token that lasts was never in a mail or
  chat. Whoever uses the invite first is that person to the host: if yours
  "does not work", tell whoever sent it at once. If joining broke off, join
  again with the same invite on the same computer.
- **Joined hosts** are in `~/.sc/hosts.json` (or `$SC_HOME`), for you alone to
  read: addresses, CA and token. A working copy holds `sc://studio/game` only.
- **From any network.** A host can have several addresses: at home, in a VPN,
  from outside. `sc` tries them a third of a second apart and takes the first
  that shows the right certificate. The token goes to no other: in another
  network, the same address can be somebody else's computer. When an address
  changes, `sc host at studio <address>...`; `sc host test studio` tries each.
- **The sign-in goes on by itself.** A person's token lasts 90 days, or what
  `--days` said, and in the last half of that time the next clone, pull or push
  replaces it by one that lasts as long, for a year from the invite. So a
  person's `--days 1` token goes on a day at a time while it is used, and ends
  after a day in which it was not: to end it for sure, `sc-host token revoke`
  it. After the year a new
  invite is needed, so that a token stolen and never missed has an end. The old
  one goes on until a day after the new one was first used. When renewing
  fails, `sc` says so, and tries again the next time. An agent's token and one
  with `--only` are never replaced.
- **A lost computer:** `sc host devices studio` lists the sign-ins that are
  yours or your agents', those that work first, and
  `sc host revoke studio <number>` ends one now, from anywhere: with every
  token that was renewed from it, by whomever, and every one before it.
  `sc host forget studio` ends and removes the one you are at.
- **Settings copied to another computer** are one sign-in, not two: only the
  computer that renews it first goes on, and the other is told. Make an invite
  for each.
- **Without an invite,** the address can be written out,
  `sc://host.example[:port]/game`, with the CA's file in `SC_HOST_CA`, the token
  in `SC_TOKEN` and, if the host asks for one, a certificate of your own in
  `SC_HOST_CLIENT_CERT` and `SC_HOST_CLIENT_KEY`. `sc host add` keeps these
  under a name. The port is 7420 unless said.
- `sc` talks only to a host whose certificate that CA signed. The CAs of web
  browsers do not count. An address with a name or password in it is refused.
- Exit codes as always: 1 the host's rules say no, 3 trying again later may
  work, 2 anything else.
- **What a host says is only text.** Notes, reasons, labels, names and refusals
  lose what acts on a terminal, breaks a line or cannot be seen, in words and in
  `--json`; accents, every script and emoji stay. Branches, file names and ids
  are never changed, since they would mean something else then: an answer with
  one that no repository can have is refused as a whole. All of it happens once,
  where `sc` reads an answer (`crates/sc/src/heard.rs`). What a commit says is
  cleaned where `sc` shows it, and stays as it is in `--json`: its id is made
  of it.

## Running it
Step by step from an empty machine, with a checklist: [host-setup.md](host-setup.md).
```sh
export SC_HOST_DATA=/var/lib/sc-host/data SC_HOST_LISTEN=0.0.0.0:7420
sc-host setup --name studio --at host.example --at 192.0.2.7   # once
sc-host run
sc-host ask ready                    # exit code 0: it can work
SC_TOKEN=... sc-host ask numbers     # for a host admin
```
**`setup`** makes what a host needs, on the machine itself: its name, its
addresses, a certificate authority of its own and a certificate. Nobody else
issues or sees any of it. The certificate is for the name `sc-host`, not for an
address, so a changed address needs no new one. It lasts 90 days; a new one is
made at each start and every 30 days. The authority lasts 30 years and is what
everyone who joined trusts: its key (`tls/ca.key` in the data directory) is
as precious as the data. Run `setup` again to change the name or addresses;
later invites have the new ones, and the authority stays.

A certificate from elsewhere works too: name it with `SC_HOST_CERT` and
`SC_HOST_KEY` in place of `setup`, and give people a token and the CA.

**Any machine will do:** nothing about one is built in. Its address, name,
certificate and directory are settings, and so is what a client needs to reach
it. They stay outside every public repository, this one too: `cargo xtask
details` looks for ones that got in here. What a clone, pull or push writes
down about the host is its address in the working copy's `.sc/local/remote`,
which is never sent anywhere. To move the host, stop it, copy its data directory
with the permissions (`cp -a`), and start it there; or put its backup there
("Backup of everything"). The certificate authority is
in it, so everyone who joined goes on trusting it; if its address changed, they
say so with `sc host at`. Tokens and permissions go on working.

**Settings** come from the environment only:

| Name | Usual | Meaning |
|------|-------|---------|
| `SC_HOST_DATA` | none | the data directory |
| `SC_HOST_LISTEN` | `127.0.0.1:7420` | address and port; the usual one is reached from this machine only |
| `SC_HOST_CERT`, `SC_HOST_KEY` | what `setup` made | certificate chain and private key (PEM); the key for its owner only and outside any repository |
| `SC_HOST_CLIENT_CA` | none | with it, a client also needs a certificate signed by this CA |
| `SC_HOST_FREE_GB` | 2 | disk space that always stays free |
| `SC_HOST_STOP_SECONDS` | 30 | how long running work gets at a stop |
| `SC_HOST_BACKUP_TO` | none | directory on another disk to which the running host copies everything |
| `SC_HOST_BACKUP_HOURS` | 6 | how often |

It does not start with settings that would leave a door open or let nobody in.
- **A new certificate** is used within 30 seconds of the files changing. If it
  cannot be read, the old one goes on and the log says so.
- **Stopping** (Ctrl-C, SIGTERM, a Windows shutdown): no new connections, idle
  ones are told, running requests and jobs get their time, jobs not done go back
  to the queue, the database is closed.
- **Linux:** `crates/sc-host/deploy/sc-host.service` runs it under systemd with
  a user of its own and no access to anything but its directory and the
  network. Started another way, it may need `ulimit -n 4096` first: many
  systems allow 1024 open files, and the host says at its start if that is
  too few.
- **Windows:** run it from Task Scheduler at start-up, as a user of its own
  that owns the data directory. There is no Windows service yet.
- **The log** (standard error) has our own words, names and numbers. What
  failed inside is only there; a client is told that something did.

## The conversation
`sc/1` frames (`crates/sc/src/packet.rs`) over TLS 1.3. No HTTP and nothing
for a browser, so what browsers can be tricked into does not apply.
1. The client says hello with a version and a token. The host answers with the
   account's name and until when the token works.
2. The client asks, one request at a time (`crates/sc/src/sync.rs`), and gets an
   answer or a fault with a kind and, if waiting helps, for how long. A fault
   ends the connection only when the token stopped working or what follows
   could not be understood. The host looks every second whether each token that
   is signed in still works: when it was ended, expired or its account was
   switched off, its connections are closed, also silent ones and those in the
   middle of something.
3. Without a token it can ask for `health` (something answers) and `ready`
   (the host can work: a row was written and read back, the disk has room, no
   job has waited for 15 minutes). Both answer in words only. And it can ask to
   join with an invite; a wrong code counts like a wrong token and ends the
   connection.

**What each connection gets:** 10 seconds for TLS and again for its hello, a
minute in all if nobody signs in on it, whatever it asks meanwhile, 2 minutes of
silence, a minute for one message in either direction, an hour for a
request. Messages of all connections share 256 MB: room is taken before a
message is read, and one too large for its step is refused unread.

**Who gets one of the 1024 connections.** Each group has places of its own, so
none can take those of another:

| Group | Places | For each |
|-------|--------|----------|
| Before a sign-in, from an address nobody signed in from for a day | 256 | 16 for an address |
| Before a sign-in, from another address or this machine | 256 | 32 for an address |
| Signed in | 496 | 64 for a person with all their agents |
| This machine, when it gets no other | 16 | |

An IPv6 address is a /64 here, and its /48 has twice as many places as one of
those. All addresses of the machine itself count as one. Who has too many is
told so and when to try again. A sign-in makes its address known, for one
person at most the last 16: a token used from everywhere does not open the
door to everywhere.

**How fast new connections may come,** since each costs a handshake before
anyone knows who it is:

| From | At once | Then each second |
|------|---------|------------------|
| An address nobody signed in from for a day | 20 | 1 |
| All of those together | 200 | 50 |
| Another address, or this machine | 200 | 20 |

A /48 may have eight times what one address may. One that comes too fast is
closed at once, before TLS.

A flood from one group can still keep new connections of that group out for
as long as it lasts: many strange addresses use up what strangers share, eight
known addresses that never sign in fill the door for the others, and a program
on the machine itself fills its last 16 places. The commands that need no
network (`sc-host account`, `token`, `jobs`) work then too.

**A firewall or VPN still belongs in front.** All of this starts only once a
connection has reached the program. It does nothing against a flood that fills
the line or the system's own tables, and strangers can still try the door.
So before the host can be reached from outside the studio's own network, let
through only the addresses that need it, or put it behind a VPN, and set
`SC_HOST_CLIENT_CA` so that a client also needs a certificate.

## Push and pull
**A push**
1. The client asks for the branches and works out which objects they lack. It
   announces the branch, the commit and how much is coming. The host checks
   the permission and that all of it fits now, or says no before anything is
   sent. It promises room only a little ahead of what has arrived, so if others
   fill the repository meanwhile, a large push can still be refused half way.
2. The client offers ids, the host answers which it lacks, and those are sent
   in messages of up to 256 KB. Each object is checked against its id as it
   arrives and gets its name only when all of it is there. Approvals and
   check results go the same way after them, named by commit and contents.
3. The objects wait in a directory of their own (`uploads/<n>`), where no
   other request looks. When the client says it is done, a job lets the
   repository judge them by its own rules (docs/governance.md) where they lie,
   approvals that came along included. Only once every rule has said yes does
   anything get into the repository, under the same lock: each object gets a
   second name there, files first and commits last, and the branch moves. So a
   refused push leaves nothing behind, whatever the reason, its files in
   `uploads/` go right after the answer, and one that lands
   takes its room once. (On a disk without second names, like exFAT, the files
   move.) A landing that was stopped halfway goes on in its next try; if it has
   none, what it put there stays, whole, and counts for who sent it.
   Whoever sends the same commit again meanwhile gets that landing's answer. If
   they have an approval or result by now that it lacks, the answer is "busy":
   `sc` waits and sends it after.

**What the host checks on top,** because only it knows who is there:
- **Private files only encrypted.** A commit that has some is taken once they
  are there, on a branch that may only grow
  ([private-files.md](private-files.md)).
- **No shared private files taken away unread.** A commit with others than its
  parent's, or none, says that its maker could read those; one that does not,
  as from an older `sc`, is refused ([private-files.md](private-files.md),
  "What the host insists on").
- **Nothing readable where the rules say private.** That is the repository's
  own check, for every way in ([governance.md](governance.md)): a push, a
  landing, the queue's push. `sc` never sends such a commit, but whoever may
  push can run another client. No flag lets one through; an old history that
  has such files comes in on the host's own machine, as made-up keys do (below),
  with `--allow-exposure`.
- **Every new commit is by the token's person,** and by the same agent if the
  token is an agent's. Else someone could write a change in another's name and
  approve it themselves. Bringing in others' commits (an imported history)
  takes a person with `admin` in that repository, never an agent. A yes to
  making files public in such a commit counts like any other, though nobody at
  the host can tell whether that person gave it. So the push names each of
  these commits and whose yes it is (20 at most), and the repository's journal
  keeps them (`yes_brought`, 1,000 for one push; `sc journal` in the hosted
  repository's folder). Whoever pushes them answers for them.

**What a person can let through, and how the host hears of it.** Both are
judged as on every other way into a branch ([merge.md](merge.md),
[governance.md](governance.md)); but a host cannot know that a person typed a
flag, so `sc push --allow-exposure`, `--allow-secret` and the like send nothing to
one and say so.
- **Rules that make public what was private:** the host reads a person's yes
  from the commit that changes the rules (`sc commit --allow-exposure`). It
  counts only in a commit by a person, and that is who the token says, so no
  agent can give or make up one. It is part of the commit: it holds for that
  exact change, until the path is closed again on the branch where it was given
  ([governance.md](governance.md#a-yes-to-making-files-public)). When a commit
  came about without one, a person puts the rule back in one commit and changes
  it again in the next.
- **What looks like a secret:** nobody can let one through to a host over the
  network, not an admin either, though it may be none. Write that line so that
  it does not look like one. For a history with made-up keys that its tests
  need, whoever runs the host does it once on its machine: as the host's user,
  in a working copy there, `sc push --to` the hosted repository's folder
  (`repositories/<number>` in the data directory, counted from 1 in the order
  they were added) with a list a person read
  ([git-bridge.md](git-bridge.md#keys-that-are-made-up)). Its journal keeps who
  said so, and from then on those files are like any others there.

**A clone or pull** asks for what is missing, puts it in a directory beside
the working copy's objects, checks every id again and hands it to the
ordinary pull. A host that sends wrong objects changes nothing here. The host
says first how many objects it has for you and their bytes; `sc` takes only
objects it asked for, each once, and no more than that. It does not judge
whether that is too much: a host can hold more than your disk. The current
branch comes last, so a clone that was stopped goes on when it is run again.

**When it breaks.** `sc` connects again, 7 times with growing pauses (two
minutes in all), and the tries count anew whenever something arrived for good.
Objects that arrived are not sent twice, and a file goes on where it was once a
megabyte of it came, also after `sc` itself was stopped. A push whose answer was lost asks for the answer: it is done once,
and that is remembered for 7 days. An upload nobody goes on with ends a day
after its last bytes, or after 10 minutes if none came, and gives its room
back. The same push from two connections at once: the later one goes on, the
other is told that it is over.

**Requests that need much memory** (a fetch of more than 500 commits, a
landing, a lock, a change to the queue) run two at a time on the whole host.
The others wait up to 30 seconds and then try again; a small pull never waits
for them. One person has one turn, so nobody keeps the others from theirs. The
turns are not per repository: landings or locks of two people that wait for one
busy repository keep large requests for all the others waiting meanwhile.

**What it counts as.** Bytes on the wire count against the limits of the token,
person, address and repository: 4 GB at once for a person, then 64 MB a
second; a transfer that is over is slowed, not refused. Asking which of 16,384
objects are there counts like a push, and fewer in proportion. Stored bytes count
against both sizes, and each object 4096 bytes more, since the smallest file
takes that on disk. Each commit's approvals, and its check results, are a file
too and count the same way. **The same contents are there once in a repository
and paid for once,** by whoever's push landed first. Two people who send them at
once both need the room until one of the pushes has landed. In another
repository they are there and paid for again: to be let off would tell somebody
what others have in one that they may not see.

## Approvals and check results
They belong to a commit and are stored beside it, one line each. There may be
as many as there are commits; only what one commit has is bounded, or anybody
who may push could fill the repository with them.

**What is taken.** An approval has a real signature by the key it names, over
this commit in this repository. A check result reads as one, and if it is
signed the signature is real. Whoever sends one that is not, or more than 1 MB
of a kind for one commit, has the push refused and nothing of it stored.
Whether a record counts is judged where it is used
([governance.md](governance.md)). A clone does not judge them: what a host has
from before stops nobody.

**Places for one commit.** Who is named in the rules on `main` has places that
nobody else can take:

| Records | Places for each commit |
|---------|------------------------|
| Approvals of a person whom `main`'s rules list, for one branch | 16, and 2 MB; the newest stay |
| Results of a runner whom `main`'s rules list | 256, and 2 MB; the newest of each kind of check stay |
| All others together, of each kind | 64, and 256 KB; those that count by the rules of their branch stay first, then the newest results and the first approvals |

The rules of a branch that `main` protects count like `main`'s. A push says how
many of its records found no place. **One gap:** an approver whom only the
rules of a branch name that `main` does not protect shares the 64 places with
everybody that branch's rules name. Whoever can change that branch can fill
them. Protect the branch in `main`'s rules (`branch <name>`) and it has its own.

## The data directory
One directory holds everything: `--data DIR` or `SC_HOST_DATA`, an absolute
path outside any repository, on a disk of the machine itself.
```text
host.db            the database (with host.db-wal and host.db-shm while it runs)
repositories/<n>   the shared repositories, changed only by `sc`'s own code
uploads/<n>        pushes that are coming in; empty when none is
backups/           copies of it, each with a .json note beside it
host.json tls/     what `setup` made: name, addresses, certificate authority
backup.json        which host this is to its backup, and when that was made last
host.lock use.lock who is using it; the system frees them when a program ends.
                   On Linux and macOS the directory itself is locked too, so
                   deleting them lets no second host in
replaced-<time>-*  what a restore put aside; delete it when you no longer need it
```
It is refused when that is safer than going on: other users can open it or a
file in it, a file is a link or has a second name, it is inside a repository (a
`.sc` in your home directory, where `sc` keeps your settings, makes it none)
or on a network drive, a directory above it belongs to anyone but root and the
host's user or can be changed by others (its group too; `chmod go-w`), the
database is missing but its log is there, or another host runs on it. On
Windows a new directory takes its access list from the parent, which is not
checked: make it where only the host's own user has access.

## The database
SQLite, built in. The repositories stay files; the database holds what the
host itself must remember.
- **One thread writes.** SQLite allows one writer anyway; a queue in front of
  it makes waiting fair and gives it an end. The queue has a fixed length
  (1024). When it is full the answer is "busy, try again in N ms", at once.
- **A command beside the host goes first.** `sc-host account off`, `token
  revoke`, `grant`, `invite` and the others are programs of their own, and
  SQLite lets whoever looks at the right moment write next. So such a command
  locks `turn.lock` in the data directory until its change is saved, and the
  host stands back before its next save. It gets its turn when the save under
  way ends, whatever clients do. A command that hangs holds the host up for 2
  seconds, and is then not heeded for 30.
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
- **The write-ahead log has an end.** Overlapping reads would keep SQLite from
  ever emptying it, so at 64 MB new reads wait a moment. Another program that
  reads one moment for long (a backup, or one that hangs) keeps it growing all
  the same; at 1 GB writes are refused as busy until that program is done.
- **After a save whose flush failed nothing more is written** until a restart,
  also not what already waited. Nobody knows then what reached the disk, so
  its callers are told just that; a restart reads back what did.
- **A log that lost changes stops the start.** SQLite would take what is before
  the damage and drop the rest in silence. Before it opens the database the
  host looks whether a later save followed the damage, whether the index
  beside the log names more than is there, and whether the log of a database
  that was in use is gone. A torn last save that nobody was told about is
  fine. Restore a backup, or go on without the lost changes with
  `sc-host db accept-loss`, which puts the files as they were aside. Not
  noticed: damage to the very last save after a power cut (the index is then
  not reliable), a log emptied to nothing, and a database file that was
  replaced together with its log.
- **Time does not go back.** The latest time is kept every minute and at a
  stop, and a start goes on from it, so a clock set back makes no expired
  token work again (after a kill: except one that expired in the last minute).
  If the clock is more than an hour behind, the start is refused: set it
  right, or run `sc-host db accept-clock` if it was wrong before and is right
  now.
- **Slow operations** are remembered by name and time, never with their values.
- **Tables change in numbered steps** (`src/migrations/`), each in one
  transaction, after a copy of the database was made (one, however often a
  failing update is tried). A step that shipped is
  never edited: its checksum is stored, and a database made by other steps or
  by a newer version is refused.

## Backup of everything
The host is the only home of what is in it: no copy is on GitHub or anywhere
else but in people's clones. So give it a second disk.
```sh
sc-host backup --to /mnt/backup/sc-host      # also while the host runs
sc-host restore --from /mnt/backup/sc-host --check   # rehearse: reads all of it
sc-host restore --from /mnt/backup/sc-host   # into an empty data directory
```
With `SC_HOST_BACKUP_TO` set, the running host does it by itself every 6 hours
and says in its log how it went. `sc-host db status` and `ask numbers` say when
the last good one was made.
- **What is in it:** repositories with their history, approvals and locks,
  private files as the host has them (encrypted), the database, and what
  `setup` made. Not in it: pushes that are still coming in, settings from the
  environment, and a certificate of your own (`SC_HOST_CERT`).
- **Each backup copies only what is new,** since an object never changes. Every
  object is checked against its id on the way. Kept are the same number of
  moments as below, each complete, however few files it added.
- **Stopped at any point,** it leaves the earlier ones as they were. A file gets
  its name when it is whole and on the disk, and a moment is written last.
- **A damaged or busy repository** does not end the backups of the others. It
  is named, the command fails, and the last good copy of it stays until there
  is a better one.
- **Something that vanished here** (an object, a key) is named by every backup
  from then on, and its last copy stays. Each looks whether the branches have
  all that they need: at first for all of a repository, then for what is new.
- **The disk may hang,** as a network drive does that went away. The backup is
  made by another program that the host starts, and no repository is locked
  while anything is written to that disk. So people go on, and the host stops
  and starts as always; its log says that the backup is still not done. That
  other program may stay until the disk answers or the machine starts again.
  Meanwhile no other backup is made there: one waits `SC_LOCK_WAIT` seconds
  (60 unless set) for another to end. `restore` and `db restore` find the data
  directory in use.
- **On any machine:** `restore` fills an empty data directory, before `setup`.
  The certificate authority comes along, so people's computers go on trusting
  this host; if the address changed, `sc host at` tells them. It ends with a
  check of every repository. Until it is done no host starts there; run it
  again if it was stopped, also for another moment: then nothing of the first
  one stays.
- **Damage in the backup** does not keep the rest away: `restore` brings back
  all that is good, names what is not, and fails at its end. Only without the
  database of a moment it stops; take another one with `--at`.
- **Rights:** the machine that is gone was the only one to know which were
  taken away since the backup. So nobody has any after a restore, and each
  person gets a new invite. `--keep-tokens` lets those of the backup count.
- **What was pushed since** comes back with the next push of whoever has it.
- **An older moment:** `--list`, then `--at`. One damaged or spoiled repository:
  restore into another directory and take it from there.
- **Where to put it:** another disk of this machine, or a network drive. The
  best is one that is somewhere else, since a fire or thief takes both. The
  host never writes to a place that was its backup and is suddenly empty:
  then the disk is not attached. Two hosts cannot share one.
- **Whoever has it has the studio:** all code that is not private, and the
  authority's key. It must be for the host's user only, like the data
  directory; it is not encrypted, so encrypt a disk that leaves the house. What a killed backup or rehearsal
  left there goes with the next command that uses the place.
- Repositories are copied one after the other, each at one moment of its own,
  after the database. Objects of old backups stay for good, as they do on the
  host.

## Backup and restore of the database alone
```sh
sc-host db backup                     # also while the host runs
sc-host db restore --check <backup>   # rehearse: checks it and opens a scratch copy
sc-host db restore <backup>           # the host must be stopped
sc-host db check                      # looks for damage in all of it
sc-host db accept-loss                # only after a start was refused: see
sc-host db accept-clock               # "The database"
sc-host db status --json
```
- A backup is one moment in time. It gets its name only after it was read back
  and every table compared with the original.
- **Kept:** the newest 8, one a day for 14 days, one a week for 8 weeks, and
  the last 3 copies made before an update. Mistakes are often seen late, so
  old ones thin out instead of ending; made hourly that is at most 30 files.
  Other files in `backups/` are never touched.
- A restore checks the backup, makes the new database beside the present one
  and checks that too. Only then does it put the present one aside and move
  the new one in. If it fails before that, nothing has changed. If it is cut
  off while it moves files, the host refuses to start until it is run again,
  with any backup: it first puts back what was there.
- **On the same disk** it helps against mistakes, not against losing the disk:
  that is what a backup of everything is for.
- **A restore gives back no right that was taken away.** Tokens revoked,
  people switched off and permissions removed since the backup stay so: they
  are read from the database being replaced, also when a restore that was cut
  off is run again. If that database is gone, damaged, of a newer version or
  lost changes from its log, nobody can tell. Then every token ends, every
  account is off and no permission is left, and the command says so; the
  backup shows what there was. `--keep-tokens` takes all three from the backup
  instead, if you know that nothing was taken away.
- **What came after the backup** is no longer known: repositories, accounts,
  lines of the record. The files of such a repository stay in
  `repositories/<n>`, and its number is never given out again, so no new
  repository opens them. The replaced database keeps the rest.

## People, agents and tokens
```sh
sc-host account add ada --host-admin             # a person
sc-host account add builder --agent-of ada --model <exact model id>
sc-host repository add game
sc-host grant ada game push                      # read, push, admin or nothing
sc-host invite ada --label laptop                # one text, for one computer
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
  a year at most. `sc` refuses to commit one to a public file. **A person's goes
  on by itself while it is used, for up to a year, also one made with
  `--days 1`** ("Using a host"). One that has to end after a day: `--only`, or
  `token revoke`.
- **Each token belongs to a line,** which begins with an invite or a
  `token new`; a renewed one is the next in the same line. `token revoke` with
  any number of a line, also the invite's or one that ended long ago, ends all
  of it. At most two of a line work at once, and together they take one of the
  50 places an account has. `token rotate` begins a new line and lets the old
  one run out: it can't be renewed any more.
- **What is over goes.** Renewing again before the new token was used puts the
  next one in its place, and the row of the one before is removed. A line that
  works keeps its beginning and every token that was used. Of one that is over
  the last and the one used last stay for 30 days, for 200 lines of an account
  at most. The record keeps what was done with each number.
- **The token decides the name** that a push, a lock or the record gets. What a
  client says about itself counts for nothing.
- **An agent never may more than its person**, whatever it was granted itself,
  and stops with them. A token with `--only` never may more than that, nor
  more than its account. It reads nothing about the host or its owner's other
  sign-ins either: not the numbers, also when a host admin has it.
- **Every request asks the database** (`accounts::allow`, the only place that
  decides), so taking something away works at once. Someone who may not read a
  repository gets the same answer as for one that does not exist.

## Limits
`limits.rs`: buckets that refill, for each token, person, address and
repository, counting requests, bytes, heavy work, new connections and failed
sign-ins. A request takes from all its buckets or from none, and a refusal
says how long to wait.
- **The host's time** has a bucket as well: how long its disk and database
  worked for a person, whatever was asked. One person with all their agents gets
  2 seconds of it each second, a token 1, and 120 and 60 at once; who had more
  waits until that is made up for. One connection asks for one thing at a time
  and never gets there. Nor does one person ever have more than 16 of the 64
  hands that do this work, also when it only waits.
- IPv6 counts by /64, since one machine has all of it, and more loosely by /48.
- Failed sign-ins count against the address, never against a name, so a
  stranger cannot lock anyone out.
- At most a set number of addresses is remembered; further ones share a
  bucket. People, tokens and repositories have a space of their own.

`quota.rs`: every repository and person has a largest size (`--max-gb`), and
part of the disk always stays free so that the database can be saved. An
upload gets a promise of room before its bytes are stored, and promises count,
so many at once cannot pass a limit together.
- **A promise is for what has arrived and at most 16 MB more** (a sixteenth of
  the repository's largest size if that is less, but not under 1 MB). So
  announcing a huge push takes little from the others, and one honest push can
  still fill an empty repository.
- **Branches:** the names of all go out at each clone, pull and push, so a new
  one is refused when they would be over 8 MB (about 48,000 of the longest
  names, 80,000 of usual ones). `sc branch --remove --remote <name>` makes room
  again; `--restore` in its place brings one back, with `--at <commit>` one that
  was removed before the last of that name (an older host refuses that)
  ([design.md](design.md), "Removing a branch"). Whoever may push may do both,
  for other people's commits that are on no other branch only a person with
  `admin`, and the record has a line for each. What such a branch brought stays
  and counts as before. An older host says that it does not know this request.
- **One person** can have 32 uploads under way, and promises for what has not
  arrived in at most a quarter of a repository, however often they announce.
  Then the host says to try again later. Several people together can still take
  more, and whoever may push can fill a repository with real pushes.

## The record
Who did what, when, and how it ended: `sc-host log show`, `sc-host log verify`.
- A change to accounts, tokens or permissions is recorded in the same write,
  so there is never one without the other. A longer act (a push) is written
  down before it begins and again when it ends; after a crash the next start
  adds "cut off".
- Each line holds the hash of the one before, and the database keeps the
  number and hash of the last one, so a line that was changed or is missing,
  also at the end, is found. Someone who can write the file could still compute
  all of it anew, or put an older copy of the whole file there: note the tip
  that `verify` prints somewhere else and pass it with `--tip` later.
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
- **Holding** is a lease of 60 seconds, renewed for as long as the job's code
  runs, also after it was cancelled. A lease that ends gives the job to
  another, and a late answer is refused. When the host starts, everything the
  last one held is taken back.
- **A try has a longest time,** an hour for a push and 10 minutes for the
  rest. Past it the job is told to stop and taken away, the try counts, and a
  new thread does the other work. Nothing can end a thread that hangs, and it
  may still change its repository: until its code returns or the host
  restarts, neither that job nor another that changes that repository runs. At
  most 16 threads are replaced so. If more hang, fewer work, and when none does
  the queue stands still, which `ready` says after 15 minutes. The log and
  `sc-host ask numbers` say how many hang.
- **The same key is the same job,** as long as it is remembered (7 days after it
  is done, 30 after it was given up).
- **Cancelling** ends a waiting job at once and asks a running one to stop. A
  push looks for that before it lands, not while it does. Its promised room and
  its upload go, and the record says how it ended, also when it was given up.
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

## How large a repository may get
Measured with `cargo run --release -p sc-host --example years` on 2026-12-25
(4 shared cores, one run each, host and `sc` in one program on this machine, no
network between them). Every commit has a check result.

| Step | 5,000 commits, 1,000 branches, 12,500 files, 1,500 locks | 20,000 commits, 5,000 branches, 50,000 files, 5,000 locks |
|------|------:|------:|
| Clone | 8.3 s | 59 s |
| Pull after a long time (99 of 100 commits are new) | 6.6 s | 34 s |
| Pull when nothing is new | 0.1 s | 0.2 s |
| Push one commit | 0.4 s | 1.1 s |
| Push a tenth of the commits, made without a network | 0.6 s | 1.7 s |
| Land them | 0.1 s | 0.3 s |
| The lander's first copy | 9.7 s | 46 s |
| The lander, after one branch moved | 0.7 s | 3.3 s |
| Take the locks | 0.1 s | 0.2 s |
| `sc evidence` of the last 100 commits | 1.7 s | 21 s |
| First backup | 6.4 s | 29 s |
| Next backup | 0.5 s | 1.6 s |
| Restore | 7.6 s | 30 s |

With 40,000 branches and 40,000 locks (1,000 commits) each step also worked:
push one commit 1.2 s, clone 9 s. Nothing larger was tried.

**What still has an end:**

| What | How many |
|------|----------|
| Files in one commit | 1,000,000. More are refused, or a few directories inside each other could be millions of millions. While the host judges a push it needs about 0.7 MB of memory for 1,000 of them (measured with 500,000: 350 MB, 2.3 s), for up to four pushes at a time |
| Locks at the same time | the table may have 8 MB: more than 40,000 with short paths. Then the host says to unlock some |
| Changes waiting in the queue | 1,000 ([queue.md](queue.md)) |
| Directory with its names, in one object | 64 MB: about 700,000 names in one directory |
| Branches | the list may have 8 MB: about 48,000 of the longest names; 40,000 were tried |
| Approvals and check results | none, but for the places of one commit above |
| Commits with private files | none, but each pull reads the list of all their packs and looks at those that this person cannot open: 50 ms for 1,900 of them (measured 2026-12-25), about 1 s for 20,000. Rubbish that somebody pushed there counts as such, and stays. Each takes at least 4 kB of its sender's room |

**What grows with the whole and not with the change:** each push reads all
names in its newest commit (about 4 ms for 1,000 files) and writes the list of
branches anew; each lock writes the table of locks anew; `sc locks --log` and
`sc queue log` read all of their log; `sc evidence` reads all files' names for
each commit that it lists. None of these grows faster than the repository.

**Memory of the host:** 200 MB while it works out a clone of 20,000 commits,
which two do at a time. What a clone takes while it is being sent was not
measured by itself. Where
it runs without the systemd unit, set `MALLOC_ARENA_MAX=2` on Linux: without it
eight such clones at once left the program with 1.2 GB, with it 0.6 GB. Past
about 100,000 commits give it more than the 4 GB of the unit; that is
computed, not tried.

## Speed
`cargo run --release -p sc-host --example bench`. Numbers are in the pull
requests that changed them.

## Not done yet
- Forgetting objects no branch needs, on the host and in its backup.
- **Windows** was compiled for, never run.
- Power cuts are not tested, only `kill -9` (which leaves the system's own
  buffers intact), a full disk and damaged files.
