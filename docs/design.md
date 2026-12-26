# Design

How SourceControl works today and why. Security detail lives in
[security/](security/); what comes next in [../BUILD.md](../BUILD.md).

## Pieces
| Module | Does | Key choice and why |
|--------|------|--------------------|
| `crypto` | Seal/open, subkeys, object ids | XChaCha20-Poly1305 with random nonces: safe without nonce bookkeeping. HKDF for one-key-per-job. See [security/crypto.md](security/crypto.md). |
| `vault` | Encrypted content-addressed store | Server can hold it without the key. 1 MiB chunks so memory stays flat for big files and identical chunks are stored once. Every object id is in its AAD, so swapping objects fails. Writes are temp-file + fsync + rename so a crash never leaves half a file. |
| `packet` | Wire frames | 12-byte header, 1 MiB payload cap checked before allocation. Stream ids let many transfers share one connection. No crypto here: TLS does it. |
| `transport` | TLS 1.3 connections | rustls, TLS 1.3 only, only our CA trusted, optional mutual TLS to identify agents. Frames can be queued and flushed together so many small objects cost one write. |
| `policy` | public / private / never per path | Fail closed: unmatched paths are private; keys and `.env` files are always never. |
| `scan` | Secret scanner | Pattern + entropy rules for known token shapes; findings never carry the value. A safety net, not a proof. |
| `config` | Env-only settings, key files | Nothing secret in the repo; key files must be owner-only on Unix. |
| `repo` | History: commits, branches, merge, journal | See "History" below. |
| `merge` | Three-way line merge, unified diffs | Our own longest-common-subsequence line diff, exact by construction (`similar` 2.7 misreported positions, see RT-H13); overlapping edits become conflict markers. |
| `integrity` | Finds changes that weaken tests | Byte patterns over old and new text of each changed file. See [integrity.md](integrity.md). |
| `audit` | Audits and red teams a project names (`audit` lines) | Built-ins plus any shell command in a clean copy, findings as JSON lines, fail closed. See [audits.md](audits.md). |
| `gov` | Governance rules, signed approvals | See [governance.md](governance.md). Ed25519 from `ring`. |
| `repo::git` | Git bridge: import and export | Drives Git's own plumbing (`cat-file --batch`, `fast-import`) instead of a Git library: no new crate, and Git checks its own formats. See [git-bridge.md](git-bridge.md). |
| `repo::locks` | File locks | A table plus a hash-chained log in the shared repository, written under its repository lock; checked at commit and again when a push arrives. See [locks.md](locks.md). |
| `env` | A project's environment: `.sc-env` and this computer's half | A line format like the other rule files: no parser to add, easy to merge. Secrets and settings go by the project's folder, never by a name in the repository. See [environment.md](environment.md). |
| `jobs` | Commands with a record, their output kept, in the background or not | A watcher process per command outlives whoever started it and ends all of it. Output is masked before it reaches the disk. |
| `hide` | Masks secrets in a stream | Holds back only as much as may be the start of a value, so output stays live. |
| `files` | Files for an editor or a harness elsewhere | Paths stay inside the project, links included; a save names the state it was based on. |
| `sc-host` (own crate) | The program on a machine of your own: database, backups, accounts, jobs, the server, push and pull | SQLite with one writing thread; repositories stay files changed only through `repo`. See [host.md](host.md). |
| `report` | HTML report | Self-contained, CSP-locked, escapes everything. Design rules in [ui/DESIGN.md](ui/DESIGN.md). |

## History
A repository is a `.sc/` directory at the root.
- **Objects.** Public objects (blobs, trees, commits) live under
  `objects/`. Each is named by the BLAKE3 hash of `sc-<kind>\n` plus its
  bytes, and the hash and kind are checked again on every read, so a
  damaged or swapped object is an error, never wrong data.
- **Trees.** One tree object per directory, listing public files and
  sub-directories. A directory that did not change keeps its id, so a
  commit writes only the directories on the path to what changed. (Format 1
  wrote one flat tree per commit. It is still read; a repository is marked
  format 2 the first time this version opens it, so an older `sc` refuses it
  instead of misreading it.)
- **Private files.** These go into the vault: their contents as
  `sc-repo/<id>/blob/<hash>`, and a manifest of their paths as
  `sc-repo/<id>/snap/<token>`. All of them are written in one index update
  (`Vault::put_many`), so they appear together or not at all. A commit holds
  only the random `token`, so public history shows neither the names nor the
  contents of private files. A commit whose token is not that of a parent that
  has one also holds `"replaces_private": true` if whoever made it could read
  that parent's list. It is left out otherwise, so commits of before keep their
  ids, and an older `sc` passes over it.
- **`never` files** are not stored.
- **Refs.** The current branch and all branch tips are one JSON file,
  `refs.json`, replaced atomically. One file means no ref can be half
  updated, and no branch name ever becomes a file path.
- **Journal.** `journal.jsonl` is append-only and is written before refs
  move, so `sc undo` can always find the previous tip. Each line carries the
  BLAKE3 hash of the line before it (`sc audit`).
- **Removing a branch** (`sc branch --remove <name>`, with `--remote` in the
  shared repository, a directory or on a host; `repo/removed.rs`) takes the
  name away and nothing else. The journal gets a line `remove` with the commit
  it was at and who did it, and all its objects stay, so that commit can still
  be named there and nobody hides work this way: `sc branch --restore <name>`
  puts the branch back where it was last. If that name was removed more than
  once, at other commits, it lists them (20 at most: commit, when, who), and
  `--at <commit>` brings back that one, by the same rules. `main` stays, whose rules hold for the others, and so do
  the current and the only branch, `sc`'s own, one in the landing queue, and
  one that is protected, frozen or held ([governance.md](governance.md)). Who
  asks names the commit they mean; if the branch moved since, nothing happens.
  - What is on no other branch goes out of sight. So an agent removes only a
    branch where that is all its own, and no file its rules deny it. On a host
    other people's takes a person with `admin`. If somebody else has a lock on
    a file such a commit changed, the branch stays until they unlock it.
  - A branch that changed `.sc-visibility` stays in `refs.json` as gone: what
    goes on from its commits later is asked about what it opens as if the branch
    were there.
- **Lock.** A command that changes the repository holds an OS lock on
  `.sc/lock` (format 3); the vault does the same on `<vault>.lock`, next
  to the vault directory, not inside it (vault format 3): a rotation
  renames the directory while holding the lock, which Windows refuses
  with a file open inside, and writers waiting through a rotation must
  wait on the same lock. Both use `lockfile.rs`, which takes only a plain
  file (never a link, directory or pipe). Reading a vault never needs the
  lock; a format 2 vault is upgraded on open only if the lock is free,
  and always before a write. A format 1 vault is not written until
  `sc vault rotate` moves it to format 3. Another command waits for it, polling with a
  jittered pause of 1 to 25 ms, for up to `SC_LOCK_WAIT` seconds (default
  60), then refuses with a clear message. The OS drops the lock when its
  holder exits or crashes, so a dead command never blocks anyone, and the
  file is never deleted, so two commands can never lock two different
  files. Format 2 used the file's existence as the lock; it is ignored now,
  and an older `sc` refuses a format 3 repository instead of racing. On a
  network drive this relies on the drive's lock support (SMB and NFS with
  locking have it; some NFS mounts silently do not, RA-18). The file is
  opened read-only, so whoever created it, everyone can lock it.
  Commands that read state before locking re-check it under the lock
  (`merge`: RA-7). `t80_*` to `t82_*`.
- **Crash safety.** Writes go to a temp file, then fsync, then rename
  (`vault::write_atomic`). A crash before the refs update leaves the old
  history as it was, and orphan objects are harmless. Covered by
  `history::t40_*` and `t41_*`.
- **Local state.** `local/` is never synced. On a shared remote it holds
  `rules-index`: each commit's `.sc-governance` blob (or none), so a push
  of a new branch checks freezes in every branch's rules without reading
  every branch's tree again (issue #30). Entries are per commit and hold
  only its own file, never `main`'s merged in (issue #44), so they never go
  stale. On a client `local/` holds:
  - each commit's private manifest, so `sc status` works without the vault
    key (a bare repository never writes this);
  - the stat cache (below), the journal tip, any merge in progress, and
    the remote's location.
- **Stat cache.** `local/index.json` remembers each file's size,
  modification time, change time, inode and hash. A file whose stamps are
  unchanged is not read again, so `status` and `commit` cost a directory
  listing, not a re-hash of the tree.
  - A file is trusted only once it was modified and changed two seconds
    before the listing that built the cache began, so an edit in the same
    clock tick is never missed, even with one-second file times and a slow
    tree (`t60_*`).
  - The change time (Unix ctime) and inode catch a same-size copy that puts
    the old modification time back (`cp -p`, `rsync -t`, `tar`,
    `touch -r`): no tool can set the change time (`c2_*`).
  - Windows has no change time or inode in stable Rust, so there, as in
    Git, an edit that keeps both the size and the modification time is not
    seen. Delete the file to force a full re-read.
  - Files that differ from the parent are always re-read at commit, and the
    commit is keyed from those bytes.
  - An index from before the change time was kept does not parse and is
    rebuilt once.
  - Open: the two seconds are measured on this computer's clock, but a
    network drive stamps files with the server's. A server more than two
    seconds behind can still hide a same-second edit (Git compares with a
    time the filesystem stamped instead).
  - Anything that changes the change time without the contents (`chmod`,
    indexers writing extended attributes, new hard links) costs a re-read.
- **Writes.** A commit prepares its small objects in memory, then writes them
  in parallel under temporary names, flushes them, and renames them into
  place with the commit object last. The journal line is flushed at the
  same time, and the branch moves after both. So wherever a commit object
  exists on disk, everything beneath it does too.
- **Private files without the key.** A commit made with `--skip-private`
  and no vault keeps its parent's private manifest: private files the
  committer cannot see are carried forward, never dropped. A commit whose
  private files did not change reuses the parent's manifest and does not
  write to the vault at all.
- **Merge.** Three-way from the best common ancestor: file by file
  (following moves), line by line, then word by word. Conflicts are kept as
  data. On a branch with checks, the merged result is checked before it
  commits. See [merge.md](merge.md).
- **Log order.** Newest first, and a parent is never listed before its
  children.
- **Paths from trees** are checked before any file is written. A path is
  refused if it contains `..`, is absolute, has a drive letter or a
  backslash, or contains `.sc`/`.git` (in any case, at any depth, including
  8.3 short names like `GIT~1`). Device names, a trailing dot or space, and
  paths that collide by case are refused too. New commits, landings and Git
  imports also refuse `" < > | ? *` (Windows cannot write them) and names
  equal under Unicode NFC plus case; reading history does not, so trees an
  older build stored stay readable. Git imports keep this refusal rather
  than storing such names for exact Git round trips (studio lead,
  2026-12-17: "Keep the refusal"). Commit applies the same rules,
  so a tree that works on one OS works on every OS (`t42_*`, `rt_h3*`).

## Large files
Memory use does not grow with the size of a file or of a change, only (by
about 2 KB each) with the number of files. `repo/stream.rs`.
- **Commit reads a changed file twice.** The first pass works out its
  hashes and scans it for secrets. The second reads it into the store or the
  vault, and fails unless every byte is what the first pass read: "changed
  while it was being committed; run it again", exit 1, no branch moved. So
  what was scanned is what is stored. Files up to 8 MiB, 128 MiB in all, are
  kept in memory instead and not read again.
- **No judge is skipped because a file is large.** Conflict markers are
  looked for in the first pass. Test integrity reads one file at a time,
  checked against the first pass, up to the 32 MiB it always read; a test
  past that, or with a NUL byte, is refused (`test-unreadable`), as before.
  Contents are compared by hash. An audit's "before" of over 32 MiB counts
  as absent, so every line of the new file counts as added.
- **The secret scan has no size limit.** It used to skip files over 8 MiB.
  Now it cuts them into blocks of whole lines, and a line longer than 1 MiB
  into pieces that share 64 KiB. Each block is searched once for something
  every rule needs (`TRIGGERS`), and only lines with one are read rule by
  rule: 290 to 420 MB/s per core, binary files included. (Slow case: a line
  of a megabyte or more with non-ASCII letters and near misses in it, about
  8 MB/s.) Not covered: a secret longer than 64 KiB in a line longer than
  1 MiB; compressed or encoded secrets, as before.
- **A large file is refused for what a small one is, except values that are
  not text, values that start in the lines below their name**
  (`scan::assigned_below`) **and values given in less common ways**, such as
  `password: &str = "..."` (`scan::assigned_quoted`); only a small file is
  refused for the last two. Two rules, `assigned-secret` and `url-credentials`, take any
  character but white space in a value, so random bytes match them about once
  in 2 GB, which would refuse every large commit of game assets. In a file
  over 8 MiB they let through exactly this: an assigned value with a control
  byte (below 0x20, or 0x7F) before its 12th character, or whose first 12 or
  more characters are never at most one in eight not UTF-8; and a URL that
  has a control byte, or more than one character in eight not UTF-8, from
  the user name to the first character of the host. White space of any kind
  around the value does not matter, and text in Latin-1 with a few umlauts
  still counts (one in a value of 12 to 15 characters, two from 16). With
  that limit chance matches are expected about once in 7 TB (worked out from
  8 million random values); none came in 240 GB of random bytes and 3.5 GB
  of gzip and xz output.
- **Code that only leads to a secret is not refused** in files up to 8 MiB:
  `let key = read_key(&path)?`, `KEY=$(server gen-key)`,
  `KEY_FILE=/run/secrets/app.pem`. What follows such a call is judged
  itself, so a default given to `env.get` is refused like any password. A
  call that goes on in the next line is refused where a secret could be
  there: with a bracket open, or with `.unwrap_or("...")` below it. The exact
  rule is at `scan::is_assigned_secret`. In a larger file all of these are refused.
- **Findings are cut at 1,000 of each severity a file.** The first are named
  and the rest counted ("and N more"), in `sc check`, its HTML and JSON,
  `sc leaks` and the secret audit. A secret after a million addresses is
  still named and still blocks. Addresses have a search of their own, one
  pass over the bytes: a 285 MB log of them scans in about half a second.
- **Checkout is all or nothing up to the renames** (`Repo::place`). Every
  file a switch, pull, clone, merge or `merge --abort` writes, merged texts
  too, is first written under a hidden name and checked against its id. Then
  every file the command will replace **or remove** is checked to be what it
  was when the command found the tree clean: by size, times and inode, and
  by its contents when those differ or were too fresh to tell. If one was
  edited meanwhile, the command refuses and nothing has changed. Only then
  come the renames, a new directory as a whole, and the removals. A damaged
  object, a full disk or a crash before that leaves every working file as it
  was. The price: a switch needs free space for all the files it writes, not
  one at a time. Not covered: an edit in the moment between that check and
  the file's own rename (under a second for 20,000 files), as before.
- **A staged file is made in the folder it is for**, as
  `.sc-stage~0-<random>-<n>`, so it gets the permissions, access list
  (inherited ones on Windows, default ones on Linux) and group any new file
  gets there, and is never readable by more people than the file it becomes.
  Staging in one place and moving files out gave them that place's instead.
  No list, status, check, scan or commit of `sc` sees such names, no commit
  can hold one, and an older `sc` refuses to commit one (`~0` is not allowed
  in a stored name). After a crash an empty mark, `.sc/local/stage-<random>`,
  tells the next command that takes the repository lock to search the tree
  for that one name and remove it; no running command shares the lock. Until
  then Git, in a folder that is a Git repository too, does see such a name,
  and `sc guard` refuses it: it says nothing of what the file is.
- **Private files** are sealed chunk by chunk from the working file, and
  travel vault to vault chunk by chunk, each checked against its hash. The
  chunks get their names in the vault only when all of a write is good, so
  a refused commit leaves none, and large public files are read again before
  the vault is written at all. (Removing them afterwards could take one
  another writer had just found and relied on.)
- **A pipe, device or link put in a file's place** meanwhile is a file that
  changed: working files are opened without waiting and without following
  links, and what was opened is checked to be a plain file. (On Windows a
  link put there between the listing and the read is followed, as before.)
- **Limits.** A file can be 512 GiB (a private one's vault manifest must
  stay readable). What needs a whole file in memory (`cat`, `diff`, a merge
  of two texts, the Git bridge) stops at 2 GiB with a clear error. Large
  binaries changed on both sides are a conflict without being held.
- **No new repository format for files over 2 GiB.** An older `sc` refuses
  such an object ("larger than allowed") and never reads it wrongly, so only
  commits that hold one are out of its reach. A new format would lock it out
  of every repository.

## Commit graph
Ancestry questions (`is_ancestor`, the commit range governance judges, the
merge base) use generation numbers (`repo/graph.rs`): 1 for a root, else 1
+ the largest of the parents'. They let a walk skip everything older than
what it looks for, and visit commits newest first so each commit's marks
are final when it is read.
- **Worked out, never received.** A pusher writes commit objects, so
  generations are computed from parents on the side that asks, and kept in
  `local/commit-graph/<ab>`, one file per first two hex digits of the id
  (`<commit> <generation> <check>`, appended under the lock; a torn line
  fails its check and is skipped, and the next append starts a new line).
  A command reads only the shards its walks touch; a shard over 4 MiB is
  started again. A file found inconsistent is removed and rebuilt.
- **A "no" is confirmed.** Every "no" from the fast walk is checked with
  the old walk from the newer commit, which never reads below the older
  one. Checking only the two commits' numbers was not enough: one wrong
  number in the middle of a line passed every check (PR #36 review). So a
  refused push costs what it did before generations. `land` is the one
  caller that takes the fast "no" unconfirmed, because it needs the exact
  merge base anyway: a base equal to the branch's own commit means it was
  a fast-forward after all, and a base equal to the new commit means it
  had already landed. Merge landings stay fast (2.5 ms at 6,000 commits;
  52 ms if every "no" were confirmed). A contradiction removes the file,
  so a tampered one cannot refuse pushes for good.
- **Wrong numbers cannot loosen a rule.** Every commit a walk reads is
  checked against its parents' numbers; a mismatch drops the cache and the
  answer comes from the commits. Even numbers that pass those checks can
  only make a range larger (more commits judged), make `is_ancestor` say
  no, or add merge-base candidates, which an exact check then reduces.
  Property tests compare every answer with the slow one on random
  histories with merges, and with random wrong numbers.
- Landing one change that fast-forwards `main` (release, median of 9): 1.9
  / 10.0 / 40-44 ms at 10 / 1,500 / 6,000 commits before; 2.1-2.7 / 3.1-3.8
  / 5.9-6.4 ms after. Loading the file still grows with history (about
  0.7 us a commit).

## Sync
A remote is another copy of the repository reachable as a directory: a
folder on a shared drive, a mounted server path, or `sc init --bare` on this
machine. `sc clone`, `sc push`, `sc pull`.
- **Only what is missing travels.** The sender walks from the branch tip
  and stops at any commit or directory the receiver already has.
- **Checked on the way.** Every object is checked against its id as it is
  read, and every new directory's names are checked before it is accepted.
- **Order.** Files, then directories, then commits oldest first; the branch
  moves last. A crash leaves extra objects, never a branch pointing at
  missing ones.
- **Private files** travel vault to vault (`<remote>/vault`), as ciphertext
  the remote cannot read. The remote never holds private names in
  plaintext. A host has no vault: there they are on a branch, encrypted for
  its members ([private-files.md](private-files.md)).
- **The receiver applies its own rules** (see governance.md): branches only
  move forward, and protected branches re-judge every change. It is asked
  before anything is sent, reading from the sender what it judges
  (`Repo::judged_there`), and again under its lock when all is there. So a
  refused push leaves nothing, unless the branch moved or a lock was taken in
  between. Where private files are needed to judge and only the receiver's
  vault will have them, it is asked only the second time.
- **No readable file comes in under a private path** (`repo/readable.rs`): the
  same commits are judged, each by its own rules, as `sc commit` judges.
- **No secret comes in with commits made elsewhere** (`repo/brought.rs`). The
  sender scans every public file of the commits no branch there has yet,
  before it copies any, and what differs from the branch as it was; the
  receiver asks again. A secret that a later commit moved or took out counts:
  the history goes along. What a branch has already is not asked about.
  - A false alarm in an old commit would keep a project out of every new shared
    repository. So a person, never an agent, can let one through:
    `sc push --allow-secret COMMIT:PATH:LINE:COLUMN`, as the refusal names it.
    Each is one place in one version of one file, so a yes says nothing of a
    secret beside it. The journal there keeps it with who it was
    (`secrets_allowed`), and `sc journal` shows it. That version is not asked
    about again there, on whichever branch. For many at once, and for imports
    and commits: [git-bridge.md](git-bridge.md#keys-that-are-made-up).
    `sc land` and `sc queue` have no such flag: a file that is there now can be
    changed, or let in by a push of the branch. A merge has none either: what
    it makes of a file that both sides changed is let in by the `sc commit`
    that finishes it.
  - A first push of 2,000 files takes about 10% longer; a landing and a small
    push no more than before, also from a clone that is behind.
- **Landing (`sc land`).** Pushes a branch, then asks the remote to merge
  it into another branch (default `main`) under one hold of the remote's
  lock. Many agents can land on one branch at once without racing: the
  merge is a short step on the remote instead of a pull, merge and push
  that loses whenever someone else got there first. The remote only does
  merges that need no judgment and no key: a fast-forward, or changes to
  different files. It refuses, so the agent merges locally as before, when
  a file changed on both sides, a `.sc-` file (visibility, rules) changed,
  private files changed, the branch is protected or held, or the result
  cannot be checked out on every OS. Agent rules and freezes apply as for
  any merge, fast-forwards included. A landing writes no new file
  contents, only directories and a merge commit by the agent that asked,
  and is journaled as `land`. `t83_*` to `t89_*`.
- **The landing queue (`sc queue`)** lands branches on a protected branch one
  after another, each tested as `main` will be with it: [queue.md](queue.md).
- **Both sides moved:** `sc pull` changes nothing and says so;
  `sc pull --take-remote` takes the remote's version and keeps yours on a
  `backup/...` branch.
- **Over the network** (`sc://host/name`): the sender finds out what is
  missing, the objects wait apart until all are there and right, and then the
  same push or pull as from a directory takes them. So there is one set of
  rules, not two. How: [host.md](host.md), "Push and pull".
- **Landing over the network:** the host keeps the line, a lander on another
  computer tests: [queue.md](queue.md#on-a-host).
- **Not built yet:** partial clones.

## Where it runs (direction)
Decided by the studio lead, 2026-12-22: SourceControl's home is **a machine
ROMA runs itself**, the studio's own "cloud". GitHub is only a place it reads
from (repeated 2026-12-23): no project has its home there, and nothing is
sent there. The agent program (harness) may run on another computer, and the
host passes results back to it. The host is `crates/sc-host`
([host.md](host.md), [host-setup.md](host-setup.md)); what is built must not
stand in its way.

Rules for new work:
- **Do not assume one computer.** The repository, the person, the GitHub
  sign-in and the harness can each be on a different one. What a feature
  needs from another machine goes through a command or a message with a
  documented form, never through a shared disk path.
- **Shared state lives with the shared repository**, not in one person's copy.
- **A sign-in or key stays on the machine that uses it.** The host talks to
  GitHub with its own; a harness elsewhere gets results, never the sign-in.
- **The host works without a private key.** It stores private files as
  ciphertext (see "Sync"), so nothing it must do may need to read them.
- **No server details in the repo** (AGENTS.md).

How today's parts fit, and what is missing:
| Part | Today | Missing for the host |
|------|-------|----------------------|
| Shared repository | `sc init --bare`; everyone clones, pushes, pulls and lands through a directory | nothing: all of it works over the network under the name of a token ([host.md](host.md)) |
| GitHub | The shared repository can follow GitHub itself (`sc github connect`, `pull` in it); people then need no GitHub access (`github::a_shared_repository_follows_github_for_everyone`) | pulling on a schedule or when GitHub calls; new files from GitHub landing by themselves once `main` holds private files (their names cannot be read there). Nothing is sent to GitHub, and none of it is planned |
| Imported files | Their record is a file in the repository, so it goes wherever the repository goes | nothing |
| Limits and record of what agents reach | In the folder of the person who runs `sc` (`~/.sc`) | one set per person and agent on the host, set by an owner |
| Agents' tools | A harness starts `sc` and talks to it over standard input and output, so the two can be joined by anything that carries bytes, SSH included | nothing: also through a host's sign-in ([runs.md](runs.md)) |
| Agent runs | Harness and copy on one computer, or `sc agent open`: the copy, commands and secrets here and the harness elsewhere, working through `sc agent mcp --run ID` over anything that carries bytes ([environment.md](environment.md#a-harness-on-another-computer)) | nothing: `sc agent open --on HOST` starts one on a runner of the host, with the host's sign-in alone ([runs.md](runs.md)) |
| Build and test environment | In the project (`.sc-env`) and on the computer that builds (`~/.sc/env`): secrets are used on the host and never sent to a harness | settings and secrets per person on one host |
| Private files | Unreadable for the host, keys sealed for each member ([private-files.md](private-files.md)) | nothing |

## Vault rollback
The server stores the vault, so it can serve an older copy that still
authenticates (threat T5). Every index write raises a counter; the client
remembers the highest counter per vault and refuses a lower one.
- **Where it is remembered:** `SC_VAULT_SEEN`, else `<key file>.seen` next
  to the everyday key, else `~/.sc/vault-seen`. One line per vault,
  `<vault id> <counter>`, at most 4,096 vaults (least recently written
  forgotten first). The id is a MAC under the vault's data key.
- **Checked on every index read and write.** A low read is read once more,
  against the highest seen before that read began: a reader that raced a
  writer is not a rollback.
- **When a person restored a backup on purpose,** the error names the line
  to delete from the file.
- **Cost:** one extra small synced write per vault write (0.48 to 0.81 ms
  per put on the cloud test machine); reads add about 5 µs.
- **Writes refuse** unless the counter file can be updated; reads still
  check when it cannot. The file must be outside the vault and its
  `<vault>.*` siblings, and `SC_VAULT_SEEN` must be absolute.
- **Not caught:** first contact; forks (T19); a lost counter file; the last
  copy from before a rotation ([research](security/research/vault-rollback.md));
  a crash between the index write and remembering it, followed by a
  rollback of exactly that write (RB-5: remembering first would turn every
  such crash into a false alarm); a vault only read while 4,096 others were
  written (RB-6); a wiped remote vault re-created by the next push (RB-1);
  a client with no key file and no home directory (RB-22). Red team:
  [2026-12-12-vault-rollback](security/redteam/2026-12-12-vault-rollback.md).

## Speed
`cargo xtask bench` prints the numbers below (release build). They come
from the development PC (Windows 11, NTFS, antivirus on), a tree of 2,000
files, measured back to back with the previous version. This machine takes
2 to 3.6 ms to write, flush and rename one small file, which is the floor
for anything that must survive a power cut.

| Operation (2,000 files) | Before | After |
|---|---|---|
| First commit, every file new | 21,083 ms | 4,607 ms |
| `status`, nothing changed | 179 ms | 14 ms |
| `status`, one file changed | 208 ms | 20 ms |
| Commit, one file changed | 16,425 ms | 52 ms |
| 100 commits of one file each | 87,823 ms | 5,501 ms |
| `log` of 102 commits | 32 ms | 0.6 ms |
| Branch and switch | 40 ms | 21 ms |
| Merge, two sides, no conflict | 5,851 ms | 92 ms |
| `fsck`, every object | 37,863 ms | 600 ms |
| Push, nothing new | (no sync) | 4 ms |
| Pull, nothing new | | 2 ms |
| Push one small commit | | 66 ms |
| Pull one small commit, files updated | | 137 ms |
| Push 20 small commits | | 258 ms |
| Push everything to an empty remote | | 3,704 ms |
| Clone | | 4,950 ms |

Many agents at once (BUILD.md section 1), measured on the Linux cloud
container (4 cores), release build, 100 agents each in its own clone
landing a branch on `main` at the same moment:

| 100 agents land on `main` at once | Total | Per second | Slowest agent |
|---|---|---|---|
| Pull, merge, push, retry when another agent won | 10,046 ms | 10 | 10,041 ms |
| `sc land` | 320 ms | 312 | 312 ms |

The PC was busy with other builds during this run, which hurts the old
version most (it re-read every object on each commit). On a quiet run
earlier the same day the old version took 629 ms for a one-file commit and
the new one 37 ms; `status` went from 147 ms to 16 ms.

Large changes, measured back to back on the Linux cloud container (4 cores,
15 GB memory), release build, main before and after files were streamed:

| | Before | Peak memory | After | Peak memory |
|---|---|---|---|---|
| Commit 20,000 files, 87 MB (median of 6) | 4,686 ms | 126 MB | 2,488 ms | 136 MB |
| Clone them (median of 6; runs vary by 1 s) | 2,710 ms | 116 MB | 2,850 ms | 36 MB |
| Switch to a branch that adds them (median of 12) | 240 ms | | 206 ms | |
| Switch that replaces all of them (median of 16) | 1,109 ms | | 1,135 ms | |
| Switch that replaces one of them (median of 60) | 130 ms | | 126 ms | |
| Commit one file more (median of 18) | 191 ms | 40 MB | 201 ms | 42 MB |
| Commit 200,000 files, 1.6 GB (2 runs)* | 59-62 s | 1,815 MB | 22-35 s | 468 MB |
| Commit one 1.5 GB file | 2,552 ms | 1,440 MB | 3,674 ms | 67 MB |
| Clone it | 2,670 ms | 1,438 MB | 1,940 ms | 11 MB |
| Commit a 285 MB log of addresses | 447 ms | 283 MB | 1,033 ms | 62 MB |
| Commit a 285 MB web server log | 452 ms | 288 MB | 978 ms | 62 MB |
| Commit 40 files of 50 MB* | 1,853 ms | 1,917 MB | 3,100 ms | 55 MB |
| Clone them* | 2,406 ms | 1,917 MB | 1,652 ms | 11 MB |
| Commit a private 1.5 GB file | 6,628 ms | 1,443 MB | 4,800 ms | 25 MB |
| Switch to it | 3,233 ms | 1,441 MB | 2,284 ms | 12 MB |

(*) and the table below: measured before staged files moved into their own
folders and the scan of addresses got its own search.

Committing large files got slower because they are now scanned for secrets;
before, they were not.

One change of 10.1 GB in 200,001 files:

| | Time | Peak memory |
|---|---|---|
| Commit | 46 s | 515 MB |
| Push to an empty remote, killed (SIGKILL) after 25 s at 6.5 GB | | |
| Push again: 199,937 objects had arrived and were left alone; the 236 MB of half-written files went again | 4.6 s | 156 MB |
| Clone | 38 s | 245 MB |
| `fsck` of the clone | 7 s | 164 MB |

Until the second push the remote had no branch and a clean `fsck`; every
byte of the clone matched. On disk the store is 4% larger than the files.

What limits a commit now is the number of file operations (about fifteen),
not hashing or scanning. See "Choices worth revisiting".

## Choices worth revisiting
- Chunks are fixed-size. Content-defined chunking would dedupe edited large
  files better; decide with the large-commit work in BUILD.md.
- The packet decoder copies payloads; zero-copy may matter at bulk scale.
  Measure first.
- **One file per object.** A small commit writes a file, two or three
  directory objects and the commit as separate files. Packing a commit's
  objects into one file would cut its file operations by about two thirds.
  It changes storage, so it needs its own crash and corruption tests.
- **The first commit or clone of a big tree** writes one file per object
  (about 0.7 ms each here, in parallel).
- **`status` lists every directory** each time (about 8 ms for 2,000
  files). A file-system watcher would make it independent of tree size.
- **A public file is one object**, streamed but not split. So a push cut
  off inside a 10 GB file sends that file again from the start, and an edit
  stores all of it again. Splitting blobs into chunks would fix both; it
  changes storage, so it belongs with content-defined chunking above.
- **Half-written objects a crash leaves** (`objects/*/.tmp-*`) are harmless
  but never removed. With large files they can be gigabytes. A push writes
  them without the receiver's lock, so nothing can tell yet whether one is
  still in use.
- **A file that becomes a folder**, or the other way round, cannot be
  switched over: refused before anything is written (it always failed).
- Moves are followed only when the contents are identical.
- `log`, `who` and `evidence` walk the whole history. An index of commits
  will be needed at scale. A landing that merges (not a fast-forward)
  also walks both histories to find the merge base while it holds the
  remote's lock, so landing time grows with history length; generation
  numbers in commits would bound it.
- Lock waiters poll; there is no queue, so under heavy load one waiter can
  lose many times in a row. 100 agents at once showed no starvation.
- Governance is enforced on the client only until the server exists (see
  [governance.md](governance.md) "Limits").
- One vault per key. Sharing private data between people needs key sharing,
  which is not designed yet.
