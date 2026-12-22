# Red team: the coding environment

Date: 2026-12-22. By a fresh agent session that did not write the code, on
Linux, with the built `sc`, a stand-in harness and 27 lines broken on
purpose. "A full agent can do what the account can" is known and was not a
finding. Every finding is fixed; the tests are in
`crates/sc/tests/rt_env.rs` (`rte_<n>_*`) and `app/test/`, and fail on the
code from before.

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | high | `sc agent close` killed between its commit and the push: closed again it said "no changes" and deleted the work | A commit in the run's own data is brought home whoever made it |
| 2 | high | Commands went on after their end: only the shell was ended in the foreground, and nothing when `sc` was killed. The tests that judge a run too | Every command has the run's machinery (T177): group, mark, guard process |
| 3 | high | `finish` over MCP gave its own input to the project's tests, which could read the harness's next words, or hang | Only a command a person types gets this program's input |
| 4 | high | With `agent.merge`, a project without a test command merged what passed the agent's own `test true` | What the agent chose is noted, and a noted run is not merged |
| 5 | high | Secrets unmasked: harness errors, a job's command, tasks, commit messages, output from before `env_set`, base64 in lines, other ways to write addresses and JSON, values that begin like a path, variables given with `--env` | Masked or refused in each; the matcher knows each character's ways to be written |
| 6 | high | Two saves of the state both had seen: both "saved", one lost. An agent's `file_write` never looked | A lock around looking and writing; the tools' server remembers what the agent saw |
| 7 | medium | Someone who read slowly lost the end of the output, unsaid | It waits for silence, not for a time |
| 8 | medium | Build output of another run could be newer than a file here and pass for current | Files of the copy are newer than any output given to it |
| 9 | medium | Work was merged into a branch that had gone on, and the two together never tested | They are, in a copy, before the merge |
| 10 | medium | An open run could turn `agent.merge` on for itself | Read once, as it starts |
| 11 | medium | App: late answers undid what was done since (saves, refreshes, Undo all); output shown twice; typed text lost | Answers count only for the state they were asked about |
| 12 | medium | `.sc-env` changed by several at once kept one change | Under the same lock |
| 13 | low | `sc env put test` said "changed" where a `test@linux` line decides | Refused, with the reason |
| 14 | low | File tools followed a link into `.sc` | Refused |
| 15 | low | A new project in a deleted one's folder, or one inside an agent's copy, got its secrets | A mark in the project's own data that never travels |
| 16 | low | `sc env undo` stopped for ever at a secret that a person had replaced | It goes past what cannot come back |
| 17 | low | A job that was just starting showed as stopped | It shows as running |
| 18 | low | The app showed build folders `sc` had worked out as if they were written down | Marked as worked out |

Of the 27 broken lines, 11 were caught by no test; those have one now,
except that the four commands `stop_run` ends after each round also end by
the run's own mark, so breaking that call changes nothing.

Held: paths out of the project, pipes, links; `confined`; `kill -9` of a run
with its harness; four runs that merge at once; 60 jobs starting under
constant looking.

On Windows, where every test ran too, two more came up and are fixed. A
program whose parent had ended went on after its command; a job object holds
it now (`ends::t177_*`). A command in the background kept whoever read the
output of `sc` waiting to its end, because Windows passes on every handle
(`env::a_job_in_the_background_*`).

Not tested: macOS (paused), harnesses of real makers.
