# Audit: the coding environment (T190 to T199)

Date: 2026-12-22. Scope: `env.rs`, `jobs.rs`, `hide.rs`, `files.rs`,
`cli_env.rs`, `cli_files.rs` in `crates/sc/src`, and the changes to
`agent.rs`, `mcp.rs`, `running.rs` and `cli_agent.rs` that give agents every
permission. Auditor: the agent that built it; the red team is the review of
this change by a separate session.

## Checklist
| Item | Answer |
|------|--------|
| Only libraries in crypto.md do cryptography | yes: `blake3` names folders and states of files; none added |
| No new crate | none |
| Keys never logged or in errors | secrets are masked before anything is written; `sc env` shows names only; `SC_VAULT_KEY` and the like never reach a command |
| Secrets at rest | plain text in `~/.sc/env`, for the owner only, as other tools' sign-ins are. The vault is for what is shared; asking for its key at each build would put that key into every session |
| Size cap before every untrusted read | yes: `.sc-env`, the state, files opened as text, what is typed in, tool messages, transcripts. A job's log has none |
| No `unwrap`/`expect` on untrusted input | yes |
| Nothing private reaches a public view | the state dump of the app holds paths and how things stand, never text of a file, output or a secret |
| Every T-id marked mitigated has a passing test | yes, see the threat model |

## What was given up on purpose
The studio lead asked for agents with all permissions. So by default a run
is no longer held to its copy: T170, T171 and T173 are mitigated for
`--confined` only. What is left for a full run: private files are not in its
copy, its tools keep the person's limits, its work lands on its own branch
and is judged there, and what it changed is on record.
**Changed on 2026-12-23**: its commands are held again, see
[2026-12-23-boxed-commands.md](2026-12-23-boxed-commands.md).

## Findings from the build
| Severity | Finding |
|----------|---------|
| high | A project's variables went into the harness's own environment: `ANTHROPIC_BASE_URL` in `.sc-env` could have sent its sign-in to a stranger. Fixed: they go to its commands only (T197). |
| high | `protect **` in `.sc-governance` protected nothing, so an agent's work could be merged into a branch meant to be closed. Fixed on its own (#100, T149). |
| medium | A secret an agent set during a run was in the transcript it had already written. Fixed: what was written is masked again (T192). |
| medium | Work refused by the rules after it was committed could be tried again, find nothing to commit, and be deleted. Fixed: only a refusal before the commit goes back. |
| low | `sc env undo` could take back an older change over a newer one. Fixed. |
