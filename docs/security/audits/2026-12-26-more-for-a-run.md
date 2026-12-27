# A run's transcript, language servers and debugger

2026-12-26. Covers `runner/notes.rs`, `runner.rs`, `cli_runner.rs`,
`cli_runs.rs`, `mcp.rs`, `language/servers.rs`, `language/talk.rs`,
`cli_debug.rs`, `sync.rs` and the host's `runs.rs`, `server.rs` and
`migrations/0010_notes.sql`. Threats T610 to T616. Written by the session that
built it. The red team is another session's.

| Question | |
|---|---|
| Keys, encryption, new libraries | None used or changed |
| Who may read a transcript | Whoever may look at the run, asked each time by the same function. A run's own pass and a runner may not |
| Who may write one | The runner that has the run, until it is over: asked with the sign-in and the word that only that runner's program has, as for all it says. The database refuses the rest too |
| Every read of untrusted input has a cap before it takes room | Yes: a piece is 400 KB at most and a transcript 1 MB, at the host's door and in the table's own rules. The person's `sc` stops at 1 MB as well |
| No `unwrap` or `expect` on untrusted input | Yes: what is no JSON is left out or shown as text |
| Secrets | Hidden before the transcript is kept and again before it is cut. One that is made a secret later has all of it sent anew. Not covered: backups of the host from before that |
| What a run may start | Nothing more, until the runner's owner writes it in a file that only they write. It is read at each run anew. A host or a person cannot ask for it |
| Everything ends | Servers, debuggers and their programs end before the work is judged and committed, and with the run's control group |
| Old data stays readable | The migration adds a table and a column; a host of before refuses the new questions. A run goes on without a transcript there, but not with `language` or `debug`: the host comes first. The review tried both with the host of the commit before |
| Each threat marked mitigated has a test | Yes, named in its row |

## Not built: secrets for a run
A runner has only the host's word for who started a run, and a branch's `setup`
runs before anybody looked at it. So a secret for one person would be there for
whoever runs the host and for all who can push to that branch.
[docs/runs.md](../../runs.md) says what it would take.

## Found before the review
A fresh session tried to break this. Fixed, each with a test that fails without
it: `debug yes` written while a runner with `sees-sign-in yes` was running
counted; a piece that the host refused ended the transcript for good; a tool
with a name of 400 KB made such a piece; `language` with no name was accepted;
a hostile runner could store a million tiny pieces.

## Not covered
- `sc agent close` in another program than the one that has the run's tools
  doesn't end their language servers and debuggers. What they change after the
  tests is refused when it is seen before the commit.
- Whoever runs the host reads every transcript.
- A language server runs parts of the project (build scripts, macros), as the
  run's own commands do.
- macOS and Windows: no runner there.
