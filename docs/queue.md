# The landing queue

`sc queue` puts branches in line for `main`. One process, the lander, merges
each with `main` as it is at that moment, runs `main`'s checks on exactly
the merged files, and lands it when they pass. What breaks `main` is sent
back with the reason. Nobody rebases, waits or watches.

Code: `crates/sc/src/repo/queue.rs` (the line), `repo/lander.rs` (what works
through it), `cli_queue.rs`. Tests: `crates/sc/tests/queue.rs`, attacks in
`redteam_queue.rs`. Over the network: `remote/landing.rs`, `crates/sc-host/src/landing.rs`, tests in
`crates/sc-host/tests/landing.rs`. Threats T200 to T212 and T363 to T365 in
[security/threat-model.md](security/threat-model.md). Why this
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
**Only where everyone who can put a branch in line is trusted.** The tests in
a branch run with the lander's rights, and nothing keeps them from writing to
the shared repository itself: then a commit is on `main` that no rule, test or
person has seen. `sc queue run` says so at every start. Running checks where
they cannot reach it comes next ([Limits](#limits), T210).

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

The queue needs a shared repository (`sc init --bare`) whose rules have at
least one `check` or `audit` line: without one nothing would be proven.
Where the rules list runners, start it as one of them:
`sc queue run --as ci --runner-key <file>`. An agent cannot.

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
**Give it an account of its own, on that computer and on the host.** The checks
of every branch in line run with its rights, and can use its token: whoever
puts a branch in line can then do what that token may. So `push` to this one
repository, no more, and only branches of people and agents you trust.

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

After 20 tries an entry is sent back whatever the reason. A newer commit of a
branch in line, put there by whoever added it or a person, takes its place, or
goes to the back when the older one was tried already.

Results other people pushed are not used, since they may be made up: the
lander goes by its own. An agent whose branch fails six times without landing
(a try, another and being sent back, three times over) has to ask a person to
put it in line again, and has at most 100 branches in line.

An approval covers one exact commit, so an approved change is tested as
itself, merged into `main`, and tested again when others landed since.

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
- A check sees the lander's environment, except `SC_...`. One that prints a
  variable puts it in the queue, unless the scanner knows it for a secret: keep
  keys out of the environment you start the lander in.

## Limits
- **It runs the repository's checks with the rights of whoever started it**,
  on code nobody may have read yet (T131, T210). An account of its own keeps
  them from the rest of the computer, not from the shared repository, which
  that account must be able to write to. Where that one has files of its own
  (`sc init` without `--bare`), its `.sc/local/held.json` must be readable for
  the lander too: it says what was private there. A runner's key file is within their
  reach too. Until checks run in a sandbox: only branches of people and agents
  you trust, and the rules list runners.
- A check that prints more than 64 MiB is stopped and has failed. What it left
  running can print nothing more once it ended.
- One lander per shared repository, testing one change at a time: with slow
  checks the line is as slow as they are. Testing several together comes
  next.
- Checks run in a fresh copy each time, so a build starts cold.
- Killed with no warning (`kill -9`, power), a lander leaves the check it ran
  running until that ends by itself, and the copy it tested, private files too,
  in the bench's folder until the next one starts. Ctrl-C and a plain `kill` end both, but
  not what a check moved into a session of its own (`setsid`), and on Windows
  not what a check left running after it had ended.
- An audit that looks at all files instead of what changed refuses an approved
  change again when `main` moved since: that approval covers one commit, not
  the merge.
- Where the rules keep agents from some paths, a person or CI starts the
  lander: what it merges counts as its own.
- **Names are what people say they are** (T56): an agent that calls itself
  someone else, or uses another branch name, gets around the limits meant for
  agents. They keep honest agents from wasting the machine. What lands is
  decided by the rules, not by these.
- Two merge commits per landing when `main` had moved: one that was tested,
  one that lands it.
