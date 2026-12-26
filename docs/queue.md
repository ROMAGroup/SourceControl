# The landing queue

`sc queue` puts branches in line for `main`. One process, the lander, merges
each with `main` as it is at that moment, runs `main`'s checks on exactly
the merged files, and lands it when they pass. What breaks `main` is sent
back with the reason. Nobody rebases, waits or watches.

Code: `crates/sc/src/repo/queue.rs` (the line), `repo/lander.rs` (what works
through it), `cli_queue.rs`. Tests: `crates/sc/tests/queue.rs` and `queue_batch.rs`,
attacks in `redteam_queue.rs`, `redteam_batch.rs`, `redteam_queue_box.rs` and
`redteam_who.rs`. Over the network: `remote/landing.rs`,
`crates/sc-host/src/landing.rs`, tests in `crates/sc-host/tests/landing.rs`. Threats T200 to
T214, T363 to T365 and T600 in [security/threat-model.md](security/threat-model.md). Why this
and not something else:
[security/research/landing-queue.md](security/research/landing-queue.md).

## The promise
**Every commit the queue moves `main` to passed the checks (`check` lines)
`main` then has, on exactly the files it holds, and holds everything `main` had
before.** Two changes that each work
and only break together do not both land, though no line of theirs collides.

## Use it
On the computer that holds the shared repository (or one that can reach its
folder; for one on a host, [below](#on-a-host)), once:
```sh
sc queue run                 # keeps working; Ctrl-C ends it, nothing is lost
```
The tests of what waits run in [a sandbox](#the-sandbox), because nobody may
have read them. Where there is none yet (Windows, macOS, Linux without
`bwrap`), it does not start, says why, and leaves it to a person to start it
with `--whole-computer`, or on Windows with half a sandbox,
[`--writes-only`](#on-windows).

Anyone, person or agent, from their own clone:
```sh
sc queue add my-branch       # its commit as it is now; again after a fix
sc queue add --wait          # and wait: exit 0 landed, 1 sent back
sc queue                     # the line, what is tested now, does main work?
sc queue show 12             # one entry, with what the failing check printed
sc queue remove 12           # take your own out
sc queue log                 # everything that ever happened to it
```
People only: `sc queue first 12`, `sc queue pause --reason "..."`,
`sc queue resume`. `--json` works everywhere (`sc.queue/1`), `--onto` names
another branch than `main`.

In the app it is the Landing screen ([app/README.md](../app/README.md)). (It
signs with the key that `SC_QUEUER_KEY_FILE` names where it was started.)

The queue needs a shared repository (`sc init --bare`) whose rules have at
least one `check` or `audit` line: without one nothing would be proven.
Where the rules list runners, start it as one of them:
`sc queue run --as ci --runner-key <file>`. An agent cannot.

## Who may put a branch in line
Putting a branch in line makes another computer run its code. Usually whoever
can write to the shared repository may do that (on a host: who has `push`).
`queuer` lines in `main`'s `.sc-governance` leave it to the people and agents
they name:
```text
queuer ann     <public key hex>    # a person or an agent, by key
queuer claude  <public key hex>
queuer *                           # or: everyone who can write there, as with no line
```
`sc queue keygen <file> --as <name>` makes a key and prints its line. Then
`sc queue add --key <file>`, or `SC_QUEUER_KEY_FILE`, signs for that commit of
that branch, onto that branch, in this repository, and for nothing else.

- **The lander looks at the signature before all else,** by the rules on the
  branch at that moment (`main`'s, and its own where it has some), never by
  those of the branch in line: not at the name, nor at what the record says. So
  does a host, before it takes anything into the line. An entry that nobody
  named signed is sent back as `not-allowed`: none of its files come to the
  lander's bench, and nothing of it is merged or run. Whoever may can put the
  same commit in line.
- **Who it was:** `sc queue` shows the name of the key that signed, or
  `(not signed)`; in `--json` it is `signed_by`. `by` is what somebody said.
- **An agent has a key of its own,** unlike a runner's or an approver's: it
  only says "test this". What lands is decided by the checks, approvals and
  other rules as before.
- **Taking a line out ends that key's use,** for what waits too, also while it
  is tested. Until then a signature holds: somebody who can write there can put
  back what you took out of the line. Write the first line while nothing waits,
  or put it in line again: what is there unsigned is sent back.
- **It is as strong as what guards the rules.** Where `main` is not protected
  (`branch main`), whoever may push to it can change these lines. And whoever
  can change the shared folder's files by hand, past `sc`, can move `main`
  itself to other rules ([T55](security/threat-model.md)): against them only a
  host helps, where nobody has the folder.

## On a host
Where the shared repository is on [a host](host.md), all of the above works
from a clone in any network, with the same commands. `sc land` does too: it
pushes the branch, and the host lands it by its own rules.

The host keeps the line and never runs a check: it would be running other
people's code beside everyone's work. A lander runs on another computer that
has a clone:
```sh
sc-host account add ci && sc-host grant ci game push && sc-host invite ci   # on the host
sc host join -                              # on the lander's computer, as its own user
sc clone sc://studio/game game && cd game
sc queue run                                # keeps working, also when the host is away
```
The checks of what waits run in [the sandbox](#the-sandbox) there too: they see
neither its sign-in to the host nor its copy, and cannot reach the host. So it
runs Linux with bubblewrap, or a person starts it with `--whole-computer`: then
whoever puts a branch in line can do what its token may, and `sc queue` says so
to everyone. **Either way, give it an account of its own, on that computer and
on the host,** with `push` to this one repository and no more.

- **It works with a copy**, beside its bench in `~/.sc/queue/`: branches, what
  is in line with its approvals, and the line. It asks again before each
  step. It merges and tests there, and lands with a push, which the host
  judges like any other. `main` may have moved: then it starts again.
- **Private files:** it needs to read them, or it could not test what others
  work with. `sc private setup` there, then `sc private share` by someone who
  reads them. `sc land` leaves a branch that changes private files to you,
  because the host cannot merge what it cannot read.
- **Who asks is who the token says,** whatever the client says. Reading the
  line needs `read`, everything else `push`.
- **What it says is checked.** A lander can say how its work on an entry went:
  that something landed is looked up on the branch, and it cannot add, take out
  or reorder entries, change whose they are, or stop the line. The host runs no
  checks, so it has the lander's word for how they went: it can send a good
  branch back, call something tested that was not, or hold the place and do
  nothing. The log names its account; `sc-host grant ci game nothing` ends it.
- **One at a time.** It says every 15 seconds that it works. One that was silent
  for a minute has lost its place; the same one started again on the same
  computer has it at once.
- **Killed, or without the host,** it loses nothing: what waits stays in line
  and nobody is blamed. It tries again by itself every few seconds.

## The sandbox
A check runs what a branch brings, as whoever started the lander. So every
check, audit and red team of the queue runs in the sandbox that agents'
commands run in ([environment.md](environment.md#the-sandbox)): bubblewrap,
and by the same rules.

| | A check in the queue |
|---|---|
| **Files** | reads the system and your installed tools; changes its copy, `$TMPDIR` and caches of its own, which are new for every test and gone after it. The shared repository, the bench, the runner's key, the clone you start it in, your home folder and all else that is closed to agents: not there |
| **Network** | https to package registries, GitHub's file hosts and the hosts in your access file, each on record (`sc reach log`) |
| **Variables** | yours, but for `SC_...` and what looks like a credential |
| **Programs** | its own only, which end with it, or with the lander |

When something it needs is closed, the entry says what and how you open it:
| It needs | You start the lander with |
|---|---|
| another host | `host NAME` in `~/.sc/access` (read at the start) |
| to read a folder, such as a compiler in an unusual place | `--see FOLDER` |
| to change one | `--write FOLDER`. What one branch's tests leave there, those of the next one find: never a cache that something is built from |
| Docker, a sandbox of its own, a device, a credential, plain http | `--whole-computer` |

**`--whole-computer` runs them with all your rights**, the shared repository
included: then a test can put a commit on `main` that no rule, test or person
has seen. Only where everyone who can put a branch in line is trusted. `sc
queue run` says so at the start, and `sc queue` shows it to everyone while it
runs.

All three are a person's to say. An agent can start a lander in the sandbox,
and opens nothing.

It costs next to nothing: 20 landings with an empty check took 1.5 to 1.6 s
in it and 1.4 to 1.5 s without (4 cores, release build, three rounds each,
2026-12-24).

### On Windows
SourceControl has no whole sandbox for Windows yet, so a lander does not start
there by itself. A person can start one with `sc queue run --writes-only`.
**That stops writing. It does not stop reading, nor the network**:

| A branch's tests | With `--writes-only` |
|---|---|
| change files | only their copy, a temporary folder and caches of their own, new for every test and gone after it. (And what is open to all such programs: `AppData\LocalLow`) |
| **change what is on a drive without Windows' rights (FAT, exFAT) or on another computer** | **count on yes, where your account can.** (Tried on FAT32: they can make folders there, and neither make, change nor remove files) |
| change the registry, tasks, services | no, but for `HKCU\Software\AppDataLow` |
| **read files** | **all that your account can: your keys, your sign-ins, the vault's key, the shared repository** |
| **use the network** | **all of it, so they can send away what they read** |
| variables | yours, but for `SC_...` and what looks like a credential |

So it keeps a careless test, or one that goes wrong, from doing harm, and no
test changes the shared repository by itself. It does not keep a secret from a
branch that wants it, nor what that secret opens: with your sign-in to a host,
or a key, it can do there what you can. Start a lander like this only where
everyone who can put a branch in line may see what your account can, or from an
account that has nothing to hide. `sc queue run` says so at the start, `sc queue`
shows it to everyone while it runs, an agent cannot choose it, and `--see` and
`--write` do not go with it.

It runs one test at a time (`--lanes` is refused), because what one such test
may write, every other one at work may too. For the same reason, run no second
lander like this on that computer at the same time.

It is Windows' own integrity levels (`crates/sc/src/boxed/low.rs`): each
command is started as "low", which writes only to what is marked so. At the
start, and when a check fails, the lander has such a command make a file and a
folder, change a file, remove one and restore one from a backup, and none of it
may work: beside where the tests run, in the shared repository, in the clone it
was started in, and through this computer's own file shares. Where any of it
works, it does not start. So all of these have to be on a drive that has
Windows' rights (NTFS), not on a USB stick with FAT or exFAT and not in another
computer's folder. What else you have in such places is not held: unplug it, or
start the lander from an account that cannot write there.

It does not start from an administrator's prompt ("Run as administrator"):
Windows gives such a program rights that go past every level, and what it starts
has them too.

**The programs that come with Git for Windows (Git Bash) do not start in it while
others of them run**, in a Git Bash that is open, say: `sh`, `test`, `grep`,
`sed` and the like all share something that is closed to such commands then.
`git` itself works. A check that needs one of them sends branches back, and says
why; give it a command that Windows or the project has, such as `if exist broken
exit 1`, a `.cmd` file or a program of your own.

A test can have Windows ask you for an administrator's rights, in a window of
its own. Say no: with a yes it can do all.

**Why there is no whole one yet.** Windows' own containers (AppContainer) do
stop reading and the network, and an ordinary account can make one. But in one,
with or without `LPAC`, nothing may open `NUL` (tried on Windows Server 2025,
2026-12-26: even `echo x> nul` is refused). Cargo, Git and Rust's own
`Command::output` open it, so none of them starts a program there, and a check
could build nothing. What is left needs an administrator: an account of its own
for the tests, with a firewall rule.

## What happens to an entry
1. **Can it land at all?** Locks, freezes, `agent-deny` and approvals are
   looked at first, before any time is spent on tests. One that waits for a
   person, a lock or a key stays in line and holds nobody up.
2. **Merge.** On the bench, a private copy only the lander uses. A conflict
   sends it back with the files. So does text that was private or given out in
   the shared repository and would become public: a person merges that by hand.
3. **Test** with `sc verify`: `main`'s checks, the original tests against new
   code, audits. What a person has to approve waits for that. On a branch that
   is not protected nobody can approve, so it is sent back.
4. **Land.** The tested commit is merged into `main` and pushed. A change to
   the rules or to held-out tests is judged by the old ones in step 3, so
   what would be on `main` is tested by the new ones too before the push (new
   audits look at this change only). A change that leaves no `check` line is
   sent back: the queue could not go on. If
   `main` moved meanwhile (someone pushed by hand), it is merged and tested
   again.

Results other people pushed do not stand in for a test: they may be made up.
When one of them says that a commit fails which passed here, the lander tests
it once more, and what it finds then is the newest result.

When a check fails, `main` is tested by itself, unless it passed here before:
- **`main` fails too:** nobody is blamed. The queue says `main` is broken and
  tries what is in line for a change that mends it. Every ten minutes it
  tests `main` again: the cause may have been outside.
- **Only with the change:** it goes to the back of the line and is tried once
  more (`--retries`), then sent back, after `main` passed by itself once
  more. A check that failed and then passed on the very same files is named
  as unreliable.
- **No check failed, but it could not be tested** (two names that differ only
  in case, a check that wrecks its own folder): the same, as long as `main`
  can still be tested on a new bench. When it cannot, or the shared repository
  cannot be read or written, the fault is not the entry's: the lander stops
  with the error and nobody is blamed. (While another command only keeps it
  locked, it waits.)
- **The computer has run out of something:** the disk is full (less than
  16 MiB left right after a check failed counts), no memory, a shell or
  program that does not start. The lander stops, `sc queue` says why, and
  everything stays in line, no try counted.
- **The check was killed** (`kill -9`, as Linux does when memory runs out):
  `main` is tested right after. Killed too, it is the computer, as above. If
  not, the change goes to the back once and is then sent back as
  `check-killed`: it may need too much memory. Anyone, agents too, can put it in
  line again as it is.

After 20 tries by itself an entry is sent back whatever the reason. A test that was cut
short is no try: not when the lander was told to stop, nor when it was killed.
(Killed while it tested several, the next lander takes each of them alone;
killed twice during the same change, it takes the others first.) A newer commit of a
branch in line, put there by whoever added it or a person, takes its place, or
goes to the back when the older one was tried already.

Results other people pushed are not used, since they may be made up: the
lander goes by its own. An agent whose branch fails six times without landing
(a try, another and being sent back, three times over) has to ask a person to
put it in line again, and has at most 100 branches in line.

When it was sent back over a check and nothing else waits, the lander looks for
what it clashes with: whether it fails by itself, or the first landing since it
began with which it does, and of several that landed as one, which
(`why.clash`, and in `sc queue show`).

An approval covers one exact commit, so an approved change is tested as
itself, merged into `main`, and tested again when others landed since.

## Several at once
Testing each change by itself makes the line as slow as the checks. So up to
eight (`--batch`) are merged into a chain, each on top of the one before, and
its end is tested once. When it passes, all of them land as one merge. When it
fails, states in between are tested until one entry is left that breaks a good
state; that one is treated as if it had failed alone, and the rest lands.

`--lanes` tests that many states at the same time, each on a copy of its own
(default: one for every 8 processors, since a build usually keeps several
busy). Tests whose answer no longer matters are stopped, also when an entry in
them is taken out or the line is stopped.

Alone, and in its turn, goes what needs care: approved changes, changes to the
rules or held-out tests, one that failed before or was replaced while it was
tested, and those of anyone whose change was taken out during a test. So does
one that edits or weakens a test which a change ahead of it brought.

`sc verify` also runs the tests as they were before a change, so that a new
helper cannot switch them off. Of several changes that all touch tests, the end
is tested again for each of them but the last, without what those behind it
changed there: so each one's tests run once with no later helper about, not two
that only together hide something either. Eight that each bring tests take 9 runs
instead of 16; changes that touch no tests take none of these.

Checks and audits judge what lands together. So a change that only passes with
its neighbour lands with it, as it would as one branch, where one by one it
would come back. Otherwise the same things land
(`queue_batch::batches_decide_the_same_as_one_by_one`), and `main` never stands
at a state that did not pass: it moves only to exactly the files of a run that
passed, and private text that is given out during a test is asked about again
before anything lands (`redteam_batch::rb_h_21_*`, `rb_20_*`).

32 changes from 32 agents at once, a check of 1 s, two of them clashing
(`cargo run --release -p sc --example queue_bench`, 4 processors, 2026-12-25,
the queue's checks in the sandbox):

| | 1 in 16 broken: seconds | tests | 1 in 100 broken: seconds | tests |
|---|---|---|---|---|
| By hand, 32 computers | 32.9 | 442 | 35.8 | 508 |
| Queue, one by one | 41.7 | 38 | 38.3 | 34 |
| Queue, 8 as one | 24.1 | 21 | 11.7 | 10 |
| Queue, one by one, 4 lanes | 17.4 | 40 | 12.8 | 35 |
| Queue, 8 as one, 4 lanes | 17.4 | 32 | 7.9 | 15 |

By hand (without the sandbox) every landing makes the others test again. One
run each; the check only waits, so real builds that share processors gain less
from lanes.

## No power of its own
The lander only calls what a person can: merge, `sc verify`, push. The rules
judge each change twice, on the bench and again in the shared repository. It
cannot approve, does not skip a check, and never moves `main` back. If the
lander had a bug, the shared repository would still refuse what the rules
refuse.

## Files, and what survives a crash
In the shared repository's `.sc/queue/`:
- `log.jsonl` is the record: append-only, each line naming the BLAKE3 hash of
  the one before (as for [file locks](locks.md)).
- `state.json` is a copy that names the last log line it includes. Missing or
  behind, it is rebuilt from the log. Naming a line the log lacks is
  corruption, and the queue stops.
- `live.json` is what is being tested now. It decides nothing.

A lander killed at any moment loses nothing: what it was testing is still in
line, a change that reached `main` before that was written down is found
there, and a half-written bench is made again. The bench is by default in
`~/.sc/queue/`; a directory the lander did not make is never cleared.

## What everyone can read
The queue is as public as the shared repository, so:
- What a check printed is kept (its last 2,000 characters) only when the
  tested commit and the branch have no private files and the secret scanner
  finds nothing in the last 64 KiB of it.
- A reason that names a private file, or a folder of only private ones, or
  looks like a secret is replaced by where to see it.
- Where `.sc-visibility` is itself private in a commit that comes in or on the
  branch, a refusal over its rules is replaced in the same way: it quotes them.
- A check sees the lander's environment, except `SC_...` and what looks like a
  credential by its name or value. One that prints a variable puts it in the
  queue, unless the scanner knows it for a secret: keep keys out of the
  environment you start the lander in.

## Limits
- **The whole sandbox is on Linux only** (Windows has
  [half of one](#on-windows)), and not another computer: the kernel is shared,
  and [what holds for agents](environment.md#limits-stated-plainly) holds here.
  A test beside private files can send them to a host that is open (T235).
- `sc verify`, `sc audits` and `sc merge`, which a person starts on a branch by
  name, run its checks without a sandbox, as before (T131).
- With `--whole-computer`, an account of its own keeps the checks from the rest
  of the computer, not from the shared repository, which that account must be
  able to write to.
- Where the shared repository has files of its own (`sc init` without
  `--bare`), its `.sc/local/held.json` must be readable for the lander: it
  says what was private there.
- A check that prints more than 64 MiB is stopped and has failed. What it left
  running can print nothing more once it ended.
- One lander per shared repository.
- Lanes share the computer: its memory, its processors, and every `--write`
  folder. A build folder that all copies use can mix up two states' builds:
  leave each copy its own. With `--whole-computer` one branch's tests can also
  change another's copy while both run; `--lanes 1` rules that out.
- When many changes are broken (more than about one in eight), testing them
  together saves little: `--batch 1` is then as good.
- Checks run in a fresh copy each time, so a build starts cold, and in the
  sandbox it downloads its packages anew. So does every edit of
  `builtin:mutants`.
- Killed with no warning (`kill -9`, power), a lander leaves the copy it tested,
  private files too, in the bench's folder until the next one starts.
- Without the sandbox it then also leaves the check it ran running until that
  ends by itself. Ctrl-C and a plain `kill` end both, but not what a check
  moved into a session of its own (`setsid`), and on Windows not what a check
  left running after it had ended.
- An audit that looks at all files instead of what changed refuses an approved
  change again when `main` moved since: that approval covers one commit, not
  the merge.
- Where the rules keep agents from some paths, a person or CI starts the
  lander: what it merges counts as its own.
- **Names are what people say they are** (T56): an agent that calls itself
  someone else, or uses another branch name, gets around the limits meant for
  agents. They keep honest agents from wasting the machine. What lands is
  decided by the rules, not by these. Who may put a branch in line can be left
  to [a key](#who-may-put-a-branch-in-line) instead.
- Two merge commits per landing when `main` had moved: one that was tested,
  one that lands it.
