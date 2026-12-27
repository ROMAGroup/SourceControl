# The coding environment

SourceControl is also where the code is written, built and tested, by people
and by agents, with the same commands (studio lead, 2026-12-22). An agent has
every permission it needs: it runs anything, changes this project's settings
and variables, builds and tests on every core, and asks nobody. It does so in
a [sandbox](#the-sandbox): your keys and other files are not in it.

What works: one description of how a project is set up, built and tested;
variables, secrets and settings; commands in the background with their
output kept; agents that work until everything passes; agents whose harness
is on another computer; and the desktop app's Code and Environment screens.

## Try it
```sh
sc env                     # what was worked out from the files here
sc build && sc test        # on every core
sc env put test cargo test --workspace     # say it yourself, for everyone
printf %s "$KEY" | sc env secret API_KEY   # kept on this computer only
sc exec -- 'any | command' # in this environment; --detach leaves it running
sc jobs show ID --follow   # what it prints
sc agent run "Make the tests pass"         # it does all of the above itself
```

## Two halves
**`.sc-env`, in the project**: committed, so everyone and every agent has it.
Reading it runs nothing; only `setup`, `build`, `test`, `task` and an
agent's run do.
```text
setup npm ci                     # steps before the first build, in order
build cargo build --workspace    # `sc build`; `build off`: there is none
test  cargo test --workspace     # `sc test`
task  lint cargo clippy          # `sc task lint`
var   MODE=dev                   # {root} and {cores} are filled in
path  tools/bin                  # goes in front of PATH
secret API_KEY                   # its name only: "this project needs it"
cache build                      # output worth keeping between agents' runs
build@windows build.bat          # @windows, @linux, @macos or @unix
```
Without a `build` or `test` line, `sc` works them out for Cargo, Go,
Flutter, Dart, npm, CMake and Make. `sc env init` writes them down.

**This computer's half**, in `~/.sc/env`: variables that win over the
project's, secrets, settings and the list of changes. It goes by the
project's folder and a mark in its `.sc/local`, never by a name in it, so a
repository from elsewhere cannot ask for another one's secrets, also not one
put where a deleted project was. `sc settings` lists what can be set:
| Setting | Default | |
|---|---|---|
| `jobs` | `all` | cores for builds and tests |
| `inherit` | `most` | which of your own variables an agent's commands get: `most` leaves out what looks like a credential, `all`, or `basic` |
| `agent.permissions` | `full` | or `confined`: edit files and nothing else |
| `agent.harness`, `agent.model` | first installed | |
| `agent.minutes` | 240 | longest run |
| `agent.rounds` | 3 | how often work that does not pass goes back |
| `agent.merge` | `off` | `on`: merge what passes, where the branch's rules allow it |
| `agent.cache` | `on` | runs start from the build output of the last one |

An agent may change these too, but not turn `agent.merge` on,
`agent.permissions` to `full` or `inherit` to more: a person says when agents
may do more. A variable or secret an agent sets counts for agents' commands in
their sandboxes. Your own commands get it once you set it too: one like
`RUSTC_WRAPPER` would make your next build run the agent's program.

**Any computer will do**, and the project need not name one. What is true of
one computer only (an address, a user name, where a tool lies) goes in
`~/.sc/env` there: `sc env set --here NAME=VALUE`. If everyone in the project
needs it but nobody else may see it, make `private .sc-env` the last line of
`.sc-visibility` (the last that fits counts): it is kept encrypted, and a clone has it only with the key.
An agent gets it with `--with-private`. It is private as a whole or not at
all.

**An agent can still send secrets out.** Its commands get the project's
secrets and what `inherit` lets through, and they reach package registries,
GitHub and the hosts you listed. Hiding keeps secrets out of logs and the
history; it does not stop an agent that was talked into sending one to such a
place. Give a project only secrets you could replace, or use `confined`: such
an agent gets none.

## What an agent does
`sc agent run` gives it a copy of the project ([outside.md](outside.md#agents)).
There it has the harness's own tools and these: `run`, `task` and `job` for
commands without a time limit, `env_show`, `env_change`, `env_set` and
`env_undo`.
1. The project's `setup` runs, and build output of an earlier run is there.
2. The agent works, builds and tests as often as it likes.
3. When it stops, `sc` builds and tests its work itself. What fails, or what
   the repository's rules refuse, goes back to it with the reason, at most
   `agent.rounds` times.
4. What passes is on its branch. If it changed or chose how the project is
   built or tested, the run says so: `test true` passes everything.
5. With `agent.merge` on as it starts, that is merged, unless step 4 had
   something to say or no test judged it. When the branch went on meanwhile,
   the two together are built and tested first, in a copy.

`sc agent stop RUN` ends it at once and keeps its work. `--confined` gives
one run no commands, no settings and no secrets.

## The sandbox
The harness holds the commands it starts itself ([outside.md](outside.md#harnesses)).
Those that `sc` starts for an agent run what the agent wrote just as well: the
`run` and `task` tools, `setup`, and the build and tests that judge its work.
So `sc` holds them to the same limits, with bubblewrap (`crates/sc/src/boxed.rs`).
The landing queue runs its tests in it too ([queue.md](queue.md#the-sandbox)):

| | In the sandbox |
|---|---|
| **Files** | the system and your installed tools to read; the copy, the run's own caches and `$TMPDIR` to change. Your home folder, other people's, `~/.sc`, the project itself, `/mnt`, `/media`, `/srv` and [the computer's own secrets](#on-a-shared-computer) are closed |
| **Network** | https to package registries, GitHub's file hosts (unless `github off`) and hosts you listed, through one proxy that `HTTPS_PROXY` names; Java, Maven and Gradle are told of it too. Each host is on record (`sc reach log`). `web off`: nothing |
| **Programs** | its own only; no sockets of services such as Docker, no terminal, no devices |
| **Power** | every core and no time limit; as fast as outside ([measured](#measured)) |

**When a build needs more**, the agent is told what was missing and how you
can allow it, and so are you (`sc jobs show`, the app's Code screen):
| It needs | You allow it with |
|---|---|
| another host | `host NAME` in `~/.sc/access` |
| to read a folder of yours, such as a compiler in an unusual place, or `~/.gitconfig` | `--see FOLDER` |
| to change one, such as Flutter's `bin/cache` | `--write FOLDER`, [best in a copy](#a-tool-that-writes-in-its-own-folder). What it leaves there your programs may run later |
| Docker, a sandbox of its own (Chromium's), a device, plain http | `--whole-computer` |

**Where there is none**: Windows, macOS, and Linux without a working `bwrap`
(`apt install bubblewrap`; Ubuntu 24.04 also needs an AppArmor profile for
it). There `sc` starts no commands for an agent: no `run` or `task` tools, no
`setup`, no judging, no merging by itself. The run says so, and its harness's
own shell still works where that has a sandbox. `sc agent open` is refused.
With `--whole-computer` all of it is back, with all that your account can
reach. Only the landing queue has something between the two on Windows: a
sandbox that [stops writing and not reading](queue.md#on-windows).

### A tool that writes in its own folder
Some tools keep a cache next to their programs and do not start without it:
Flutter in `bin/cache`, for one. Open that folder, in a copy that only agents
use, since an agent could change what is in it. Once, for Flutter:
```sh
cp -a ~/flutter ~/agents-flutter        # with its cache, so nothing is fetched again
~/agents-flutter/bin/flutter --version  # it settles in, outside the sandbox
```
Then for every run, with the copy first on `PATH`:
```sh
PATH=~/agents-flutter/bin:$PATH sc agent run "Add a pause menu" \
  --see ~/agents-flutter --write ~/agents-flutter/bin/cache
```
For another tool the refused command names the folder. One that takes the
place of its cache from a variable needs no opening: put it in the copy or in
`$TMPDIR` with a `var` line, such as `var EM_CACHE={root}/.emcache`.

### On a shared computer
The system can be read in the sandbox, because compilers and libraries are in
it. Closed in it, for `sc`'s commands and the harness's own:
- password files (`/etc/shadow`, its copies, `gshadow`, `sudoers`), `/etc/ssh`,
  the private keys of certificates, VPNs and Wi-Fi, and `/boot`;
- what cloud setup left (`/etc/cloud`, `/var/lib/cloud`), logs, mail and
  backups, and the data of databases, containers and other services;
- home folders in the list of accounts, also those outside `/home`.

The whole list is `KEPT` in `crates/sc/src/agent/confine.rs`. The owner of
the computer adds to it in `/etc/sourcecontrol/closed`, for everyone who runs
agents there; a person in `~/.sc/closed`, for theirs. One whole path a line:
```text
# keys of the services on this computer
/opt/keys
/data/exports
```
`--see` and `--write` do not open what is on these lists, `sc reach` shows
them, and a list with a mistake in it stops every run. A line holds for runs
started after it, once its place exists. It is a guard for
agents, not for people: `--whole-computer` goes around it, so what an account
must not read needs the file's own rights too.

## A harness on another computer
With a host, no SSH is needed and no account on the computer that does the
work: [runs.md](runs.md). Without one:

A host that runs the projects ([design.md](design.md#where-it-runs-direction))
is not where the agent program runs. `sc agent open "TASK"` makes the same
copy and waits. The harness reaches it with `sc agent mcp --run ID`, joined
by anything that carries bytes, such as SSH:
```json
{"mcpServers": {"sourcecontrol": {"command": "ssh", "args": ["host", "sc", "agent", "mcp", "--run", "ID"]}}}
```
It adds tools for files (`file_list`, `file_read`, `file_write`, `file_edit`,
`file_delete`, `file_search`) and `finish`, which judges the work and answers
what is wrong, or ends the run. `sc agent tool --run ID NAME JSON` uses one
from a command line. Files, commands and secrets stay on the host. What was
asked and answered is in the run's transcript, but for what may be a secret
that was saved wrongly. A server that saw a file
does not write over what someone else made of it since; `sc agent tool` does
not remember what it saw.

## Safe without asking
None of this stops an agent or asks a person:
- **Secrets are hidden in what is kept and shown**: commands and their
  output, transcripts, closing words, what the harness writes as errors.
  Plain, in JSON, addresses, HTML and a shell's quotes, and in base64, in
  lines too. One set during a run is hidden in what was written before. What
  you hand over with `--env` counts as secret. A commit or a task that holds
  a kept secret is refused, a person's too.
- **Changes are on record and can be undone**: `sc env changes`,
  `sc env undo`. A secret that a person replaced is not kept, so that one
  cannot. `.sc-env` changes are in the agent's commit.
- **Branch rules hold.** An agent's work lands on its own branch. `agent.merge`
  goes no further than those rules.
- **The project does not reach into the harness**: its variables are for
  commands, not for the agent program, which holds your sign-in.
- **No command counts as a person.** What only a person does, such as an
  approval, `--allow-exposure` or turning `agent.merge` on, `sc` refuses when
  a build, a test or `sc exec` asks for it, whoever started that. It goes by
  `SOURCECONTROL_STARTED_FOR`, which names the agent or says `started by sc`.
  Type such a command yourself, not in a shell that `sc exec` opened. That
  goes for `sc agent run` in a `task` too.
- **Everything a command started ends with it**, whether it is done, is
  stopped, runs out of time, or `sc` is killed. So `sc exec -- 'server &'`
  leaves nothing running; `--detach` does. On macOS a program that left its
  group gets away, and so does one that hides on purpose, or that asks
  Windows for a place outside its job.
- **Two who save the same file**: the second is told, and nothing is lost.
- **File tools and what `sc` keeps in a project stay in it**, also when a
  folder is swapped for a link while they work.

## Limits, stated plainly
- **The sandbox is not another computer.** It shares the kernel, and what is
  neither closed above nor on a list can be read, such as a password in a
  world-readable file under `/etc` or `/opt`. It
  does not hide the kernel's keyring. For code you hold for hostile use a
  computer or container of its own; the host will be one.
- **`--whole-computer` means that**: read your files, use the network, change
  other projects and `~/.sc`. What it installs stays.
- What an agent sends to a host that is open to it is not looked at: it is
  encrypted. It could upload to a registry or GitHub with a key it was given.
- A run starts with empty package caches of its own, so its first build
  downloads what yours has already.
- What is missing is worked out from the refused hosts, which is certain, and
  from known words in the output, which is a guess.
- Your limits on the web and GitHub (`~/.sc/access`) are yours: no setting an
  agent can change loosens them.
- Claude Code refuses its fullest mode to the root user; there it gets every
  tool by name instead.
- A secret needs 6 characters: a shorter one would match ordinary text. One
  that a program changes before it prints it (cut, reversed, in capitals) is
  not recognised.
- On Windows plain `sc` is Service Control. Agents are told the full path.
- Not tried: a run by a live model of each maker with these permissions
  (their options are checked against stand-ins), and macOS.

## Measured
Driftlight (Rust, 187 packages in its lock file) on 4 cores, 2026-12-22:
| | |
|---|---|
| Build from nothing, `jobs` 1 | 75.9 s |
| Build from nothing, `jobs` all | 22.3 s |
| An agent's first build, no earlier output | 24.9 s |
| The same, starting from the last run's | 4.5 s |
| A real agent, a fresh checkout and one of the game's old bugs put back: set up, variables and settings changed, bug found and fixed, tests and playtest passed, committed | 162 s, nobody stepping in |

In the sandbox, on 4 cores, 2026-12-23, by the `run` and `task` tools:
| | In it | With `--whole-computer` |
|---|---|---|
| SourceControl after a change, median of 3 | 4.2 s | 4.0 s |
| SourceControl from nothing, with its downloads | 107 s | not measured |
| This app's 92 Flutter tests, with `--see` its SDK and `--write` its `bin/cache` | pass, 25 s | not measured |

The agent above worked through `sc agent open` and the tools above alone.
