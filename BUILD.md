# BUILD.md: what to build next

A brief for the agent that builds SourceControl's next stage. It says **what**
is needed and how to know it works. It deliberately does **not** say how:
architecture, algorithms, formats, libraries and languages are your
decisions. Make them, write each big one down in `docs/design.md` with the
reason, and mark anything only the studio lead can decide as `TODO(lead)`.

## Before you start
1. Read this repo's [AGENTS.md](AGENTS.md) and the handbook page it starts with.
2. Read what exists: `crates/sc` already has encryption, the vault, wire
   framing, TLS transport, the public/private policy and the secret scanner.
   Build on them; replace one only with a written reason.
3. Anything touching security goes through
   [docs/agents/workflow.md](docs/agents/workflow.md): research, threat model,
   build and test, audit, red team.
4. Pick one section below per task, one branch and one PR per section. Some
   sections depend on others; the order below is a suggestion, not a rule.

## Rules for every section
- Never lose data. Crash, power loss and full disk must leave history readable.
- Works on Windows, macOS and Linux. Test on Windows and Linux when the code
  differs by OS; macOS testing is paused until a Mac tester is hooked up
  (studio lead, 2026-12-18), so say "macOS: not tested (paused)".
- Private by default: nothing reaches a public view unless the policy says
  `public` and the scan passes (`crates/sc/src/policy.rs`).
- Agents first, people still served: every action has a command with `--json`
  output and exact exit codes, and a readable form for people.
- Measure speed claims with a benchmark in the repo, with numbers in the PR.
  "Fast" without a number is not done.
- Config and secrets from the environment only. No server details in the repo.

---

## 0. Core version control (needed by everything below)
**Built (offline)**: see "History" in docs/design.md. Left: a commit index
for very long histories.
- **Need:** snapshots of a tree, history between them, named lines of work,
  and merging. Public and private files in the same snapshot, using the
  vault for private ones.
- **Done when:** a repo can be created, changed, committed, branched, merged
  and its history read back, entirely offline, with tests covering crash
  mid-commit and corrupted objects.

## 1. Many agents working at once
**Started**: each agent works in its own clone and lands with `sc land`;
the shared repository merges under an OS lock that crashed commands cannot
leave held. 100 agents land at once with nothing lost (`agents::hundred_*`,
numbers in docs/design.md "Speed"). Work for a branch with checks goes
through the landing queue (`sc queue`, docs/queue.md), whose tests run in a
sandbox on Linux. Left: that sandbox on Windows and macOS; the queue tests
one change at a time; workspaces that share one object store instead of full
clones; landing time grows with history (threat T92: needs a commit-graph
index). The vault's lock waits and survives crashes like the repository's.
- **Need:** dozens to hundreds of agents (and people) working on their own
  tasks in the same repository at the same time, without stepping on each
  other or waiting on each other more than needed.
- **Must:** each agent's work stays isolated until it is ready; it is always
  clear who (which agent, which model, which person started it) did what;
  one agent's crash or bad output cannot corrupt another's work.
- **Done when:** a test runs at least 100 simulated agents making concurrent
  changes and all their work lands or is cleanly rejected, with no lost or
  mixed-up changes. Report throughput and the slowest agent's wait time.

## 2. Rapid bulk push, pull and merge
**Started**: push, pull and clone between directories, sending only what is
missing (docs/design.md "Sync" and "Speed" have the numbers). Left: sync over
the network, the 100-client benchmark, and packing objects.
- **Need:** very many small updates (thousands of small commits from many
  agents) sent, received and integrated quickly.
- **Done when:** a benchmark pushes and pulls at least 10,000 small commits
  from 100 concurrent clients against a local server, and integrates them;
  the PR reports the numbers and what limits them.

## 3. Extremely large push, pull and merge
**Started (offline)**: files are streamed everywhere, up to 512 GiB each, so
memory does not grow with the size of a change; a 10 GB, 200,000-file change
was committed, pushed, killed halfway, resumed without resending whole files,
cloned and checked (docs/design.md "Large files" and "Speed"). Left: resuming
inside one file (needs chunked blobs), memory that still grows with the
number of files (about 2 KB each), the same over the network, and a test of
this size that runs by itself.
- **Need:** single changes with huge files and huge file counts (game assets,
  generated data): many gigabytes, hundreds of thousands of files. A change
  of any size must eventually land: if it is too big to send in one go, the
  system splits it into as many pieces as it needs, sends them (in parallel
  where that helps), and assembles them into one change on the server.
- **Must:** resumable after a dropped connection without resending what
  already arrived; memory use does not grow with change size; partial data is
  never visible as a finished change (the change appears all at once or not
  at all); pieces already on the server are not sent again.
- **Note:** wire frames are capped at 1 MiB on purpose (`crates/sc/src/packet.rs`):
  the cap bounds what a hostile peer can make us allocate. It is not a limit
  on change size. Big data travels as many frames and many objects.
- **Done when:** a test pushes and pulls a change of at least 10 GB and
  200,000 files on one machine, kills the connection halfway, resumes, and
  verifies every byte. Report time, peak memory and disk overhead.

## 3b. Repository size
- **Need:** one repository can hold at least **1 TB** of content and history
  (studio lead, 2026-12-01). The server is a machine ROMA runs itself, so
  storage must not need a cloud provider.
- **Must:** clone, fetch and status stay usable at that size (people and
  agents don't download the whole terabyte to work on a part of it).
- **Done when:** a test or benchmark fills a repository past 1 TB (generated
  data is fine) and reports clone-of-a-part, fetch and commit times, and
  server disk overhead.

## 4. Code safety monitor (server side)
- **Need:** a service an agent talks to while committing or pushing. The agent
  can ask it for information (is this path private, has this secret been seen
  before, what changed upstream, is this dependency known-bad) and ask it to
  run small server-side jobs (scans, checks) instead of doing them locally.
- **Must:** it is not an agent (it may use rules, scanners and scripts);
  every request is authenticated and logged; it never receives private file
  contents in plaintext unless a decision by the studio lead allows
  it; it answers
  fast enough to sit in the push path.
- **Done when:** an agent can query it and get answers during a push, a
  blocked secret is refused with a reason, and the request log shows who
  asked what. Include a red-team pass on its API.

## 5. Built-in development environment
**Started**: a project's build, tests, variables, secrets and settings;
agents with every permission that work until everything passes, in the
harness you choose or from another computer; an editor, output and
environment in the app ([docs/environment.md](docs/environment.md)), and
help from language servers and a debugger in it
([docs/language.md](docs/language.md), [docs/debug.md](docs/debug.md)).
Missing: the sandbox for its commands on Windows and macOS, many machines at once.
- **Need:** a development environment that is part of SourceControl, not an
  add-on: people can write and test code in it, and agents can run massive
  parallel operations (builds, tests, edits across many workspaces) quickly.
- **Must:** Windows, macOS and Linux; connected directly to the repository
  (workspaces come from it and changes go back to it); isolates agents from
  each other and from secrets they were not given; usable by a person without
  reading docs first.
- **Done when:** a person can open a workspace, edit, build, test and commit on
  each OS; and a test starts at least 50 parallel agent workspaces on one
  machine, runs a build and tests in each, and reports total time and resource
  use.
- **UI:** Dart (AOT) + Flutter (studio lead, 2026-12-18), replacing scui.
  Every screen is readable, parseable, operable, watchable, simulatable and
  runnable by agents (handbook standards/agent-operable-ui.md), keeps
  Flutter's budgets in docs/ui/engine.md, and calls `sc` for all logic. Steps:
  handbook improvement/stack-plan.md.

## 6. Agent-first review and merge
**Partly built**: protected paths, owners, signed person-only approvals,
freezes and evidence (docs/governance.md); the receiving side of a push
enforces them. Left: a review view for people.
- **Need:** a way for changes to be proposed, checked, reviewed and merged that
  is built for agents (fast, machine-readable, many at once) and still clear
  for people. It does not have to look like GitHub pull requests; pick
  whatever model fits.
- **Must:** a person can always see what changed, why, who or what made it,
  what checks ran, and can stop or undo a merge; rules decide which changes
  need a person (for example anything touching security, the policy file or
  CI); agents never approve their own work.
- **Done when:** agents can propose, review and merge changes end to end with
  no person for routine work; a change in a protected area waits for a
  person; and both flows are covered by tests.

## 7. Build state (scripts, no agent)
**Mostly built**: `check` lines, `sc verify`, results stored with the
commit, signed by a runner and required before a merge (docs/integrity.md).
Left: warnings, test counts and artifact sizes as recorded facts.
- **Need:** every change shows whether it builds and passes tests, plus other
  build facts (duration, warnings, test counts, artifact sizes), produced by
  plain scripts and tools, not by an agent.
- **Must:** the results are machine-readable and attached to the change;
  they come from the same commands a developer runs locally; a result cannot
  be marked passed by the change's author.
- **Done when:** a change shows build status and the listed facts in the CLI
  and in the review flow, and a failing build blocks merge.

## 8. Large binary assets and file locking
**File locks built (offline)**: `sc lock`, `sc unlock`, `sc locks`; the
shared repository refuses commits and pushes over someone else's lock
(docs/locks.md). Left: large binary storage and transfer; locks for
private files; identities checked by a server.
Not asked for by name, but a game studio needs it: art, audio and level files
cannot be merged line by line.
- **Need:** efficient storage and transfer of large binary files, and a way to
  lock a file so two people or agents don't edit the same asset at once.
- **Done when:** a second editor of a locked file is warned before they start,
  locks survive restarts, and a stale lock can be broken with a record of who
  broke it.

## 9. Signed history and provenance
**Partly built**: every commit records person, agent and model; the
journal is hash-chained. Left: signed commits and fork detection.
Closes threat T19 (server shows different history to different clients).
- **Need:** clients can verify that history came from who it says, unchanged,
  and that everyone sees the same history; each change records the agent,
  model and person responsible.
- **Done when:** a test server that forks history for two clients is detected.

## 9b. The host
**Started** ([docs/host.md](docs/host.md)): its database with
backups, accounts, tokens, limits, the record, the job queue and the server.
It takes clones, pushes and pulls of public
files over the network. Left: private files, file locks and the landing queue
over it, a backup of the repositories themselves.

## 10. Permissions and roles
**Started** in the host ([docs/host.md](docs/host.md)): read, push and admin
for each repository, people and agents apart. Left: paths, roles.
- **Need:** who can read, write, merge and administer each repository and
  path, for people and agents separately, with roles that can be added and
  configured.
- **Done when:** permission checks happen on the server for every operation,
  with tests for each role.
- **Model:** people, agents, roles and permissions use the names and meanings
  in About's [org-model.md](https://github.com/ROMAGroup/About/blob/main/org-model.md),
  coded per the Handbook's
  [data-models.md](https://github.com/ROMAGroup/DevelopmentHandbook/blob/main/standards/data-models.md).

## 11. Git bridge
**Built (offline)**: `sc git import` and `sc git export`; a round trip
keeps every all-public Git commit identical (docs/git-bridge.md). Left:
Git LFS, symlinks and submodules; files over 2 GiB.
- **Need:** import existing Git repositories (ROMA's are on GitHub today), and
  export to a folder, so that nobody is locked in. Never a push to GitHub
  (studio lead, 2026-12-23).
- **Done when:** a round trip Git -> SourceControl -> Git keeps history and
  file contents identical for public files.

## 12. Vault follow-ups
- Built: each client remembers the highest index counter per vault and
  refuses a rolled-back vault (T5, docs/design.md "Vault rollback").
- Garbage collection of objects no entry uses, including retired vaults.
- Key recovery exists (primary and recovery key slots). Team-level recovery
  is a TODO(lead) in `docs/security/crypto.md`.

## Open decisions
- TODO(lead): which sections to build first.
- TODO(lead): which machine the server is and who operates it. Decided: it is
  one ROMA runs itself, not a cloud provider's service (docs/design.md, "Where
  it runs"), and it must hold at least 1 TB per repository.
- TODO(lead): whether the code safety monitor may ever see private contents.
