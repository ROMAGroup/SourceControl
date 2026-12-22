# The coding environment

SourceControl is also where the code is written, built and tested, by people
and by agents, with the same commands (studio lead, 2026-12-22). An agent has
every permission it needs: it runs anything, changes this project's settings
and variables, builds and tests on every core, and asks nobody.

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

**An agent can still send secrets out.** Its commands get the project's
secrets and what `inherit` lets through, and it has the network. Hiding keeps
them out of logs and the history; it does not stop an agent that was talked
into it, by a web page for example. Give a project only secrets you could
replace, or use `confined`: such an agent gets none.

## What an agent does
`sc agent run` gives it a copy of the project ([outside.md](outside.md#agents)).
There it has the harness's own tools and these: `run`, `task` and `job` for
commands without a time limit, `env_show`, `env_change`, `env_set` and
`env_undo`. `sc` works in its shell too.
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

## A harness on another computer
The host the studio will run its projects on ([design.md](design.md#where-it-runs-direction))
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
asked and answered is in the run's transcript. A server that saw a file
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
- **Everything a command started ends with it**, whether it is done, is
  stopped, runs out of time, or `sc` is killed. So `sc exec -- 'server &'`
  leaves nothing running; `--detach` does. On macOS a program that left its
  group gets away, and so does one that hides on purpose, or that asks
  Windows for a place outside its job.
- **Two who save the same file**: the second is told, and nothing is lost.

## Limits, stated plainly
- **Full means full.** An agent with every permission can do what your
  account can: read your files, use the network, change other projects.
  An agent can still send secrets out, too (see the settings above). Use
  `confined`, or a computer or container of its own, where that matters. The
  host will be one.
- What it installs outside its copy stays, and is not on the list.
- Your limits on the web and GitHub (`~/.sc/access`) hold SourceControl's
  tools. They are yours: no setting an agent can change loosens them. Its
  shell is not held by them.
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

The last one worked through `sc agent open` and the tools above alone.
