# SourceControl
Proprietary version control system, built for AI agents first.

Public repositories can still hold private work: files marked private are
encrypted before they leave your machine, so the server only ever stores
ciphertext. Keys and `.env` files are never stored at all.

## Status
Working offline version control with business controls; no server yet.
- **History.** Commit, branch, switch, three-way merge, log, diff and undo.
  Public and private files live in the same commit: private ones (names
  included) go only to the encrypted vault.
- **Agent-first.** Every commit records the person, agent and model
  responsible, and every command has `--json` and exact exit codes.
- **Safety nets.**
  - A public file with a secret cannot be committed.
  - A policy change that makes files public needs confirmation.
  - `sc undo` reverses any branch move.
  - `sc leaks` re-scans all of history with today's rules.
  - `sc why` explains any file's visibility.
  - `sc who` shows which agent changed a file.
- **Business control.** Protected branches and paths, owners, approvals
  signed by people (agents never approve), freeze windows, agent deny rules,
  legal hold, a tamper-evident journal (`sc audit`) and auditor-ready
  evidence (`sc evidence`). See [docs/governance.md](docs/governance.md).
- **Test integrity.** An agent cannot commit a change that deletes, skips
  or guts tests, makes code detect test runs, or weakens CI. `sc verify`
  re-runs the original tests against new code to catch tests bent to fit,
  supports hidden tests agents cannot read, and signs the result. See
  [docs/integrity.md](docs/integrity.md).
- **A different merge.** Follows moved files, merges word by word,
  keeps conflicts as data with who changed what and why, forecasts
  conflicts across branches (`sc overlap`), and checks the merged result
  before it lands. See [docs/merge.md](docs/merge.md).
- **Sync.** `sc clone`, `sc push`, `sc pull` between directories (a shared
  drive or a bare repository). The receiving side applies its own rules.
- **Many agents at once.** `sc land` pushes a branch and has the shared
  repository merge it into `main` in one step, so 100 agents can land at
  the same moment without racing (about 30 times faster than pull, merge,
  push). Anything that needs judgment is refused and merged locally.
- **A queue that keeps `main` working.** `sc queue add` puts a branch in
  line; the lander merges each with `main`, runs `main`'s checks on exactly
  that, in a sandbox (Linux), and lands it or sends it back with the reason.
  See [docs/queue.md](docs/queue.md).
- **Fast.** On 2,000 files: status in about 16 ms, a one-file commit in
  tens of milliseconds. Numbers and limits: [docs/design.md](docs/design.md).
- **Works with Git today.** `sc git import` brings a Git repository's whole
  history in (secrets anywhere in it are refused, private files go to the
  vault) and `sc git export` writes it back: commits that were all public
  come out as the very same Git commits. `sc hook install` makes every
  `git commit` run `sc guard`, which blocks secrets and key files.
  See [docs/git-bridge.md](docs/git-bridge.md).
- **File locks.** `sc lock art/hero.png` claims a file nobody can merge;
  until `sc unlock`, nobody else can commit or push a change to it. A
  person can break a stale lock, with the reason recorded.
  See [docs/locks.md](docs/locks.md).
- **Reads the web, with limits on agents.** `sc web fetch` gives a page as
  text. `sc reach` shows what your agents may open and what they did open.
  See [docs/outside.md](docs/outside.md).
- **Brings in GitHub repositories.** All of one or just a folder or file,
  with where it came from and its licence on record, updates that keep your
  edits, and a credits file (`sc github get`, `sc origins`); or with its
  history, kept up to date (`sc github clone`, `pull`).
- **Runs agents, in the harness you choose.** `sc agent run "..."` gives
  Claude Code, Codex, Gemini CLI or your own program a task in its own copy
  of the repository, with the web and GitHub within your limits. Its work
  waits on a branch for you, with a record of what it did and reached.
- **A coding environment.** One description of how a project is set up,
  built and tested, with variables, secrets and settings; agents have every
  permission and work until the tests pass, also from another computer. The
  desktop app edits, with [language help](docs/language.md), builds, tests,
  runs and [debugs](docs/debug.md). See
  [docs/environment.md](docs/environment.md).

Not built yet: sync over the network, and the rest of [BUILD.md](BUILD.md).

## Install
An installer for Windows and one for Linux put the app and `sc` on a computer,
without admin rights: [packaging/README.md](packaging/README.md). On Windows the
command is `sctl`, because plain `sc` is a program of Windows. Nothing is
published yet, so build them or have CI do it.

## Try it
```sh
cargo install --path crates/sc                   # puts `sc` on your PATH
sc check .                                       # what would this repo publish?
sc check . --html report.html                    # same, as a page

# History (offline). Private files need the vault (below).
sc init demo && cd demo
printf 'public **\nprivate design/**\n' > .sc-visibility
echo 'fn main() {}' > main.rs
sc commit -m "first" --agent claude --model opus   # who did it is recorded
sc switch -c feature && echo '// more' >> main.rs
sc diff --path main.rs                           # one file's lines; `--json --patch`: as data
sc commit -m "more"
sc switch main && sc merge feature && sc log
sc why design/plan.md                            # why is this private?
sc undo                                          # changed your mind? (again to redo)

# Governance: see docs/governance.md
sc approver keygen ~/me.key --as me              # a person's approval key
sc approve feature --as me --key ~/me.key
sc audit && sc evidence --out evidence.json

# Test integrity and a merge that proves itself: docs/integrity.md, docs/merge.md
sc integrity                                     # does my change weaken the tests?
sc verify feature --into main                    # run main's checks, replay the original tests
sc overlap                                       # which branches would conflict with mine?
sc merge feature --preview                       # what would this merge do?

# Share: a bare repository on a shared drive, or any folder
sc init --bare /shared/demo && sc remote /shared/demo
sc push && sc pull
sc land my-branch --onto main                    # push and merge there, in one step
sc clone /shared/demo ../demo-copy
sc queue run                                     # there: tests and lands what is in line
sc queue add my-branch --wait                    # here: exit 0 landed, 1 sent back

# Existing Git repositories
sc init game && cd game && printf 'public **\n' > .sc-visibility
sc git import ../game-git                        # whole history; again for new commits
sc git export ../game-out.git                    # back to Git (public files only)
sc hook install                                  # every git commit runs `sc guard`

# Read the web; see and limit what agents reach: docs/outside.md
sc web fetch https://docs.rs/serde
sc reach && sc reach log

# GitHub: docs/outside.md
sc github search "2d engine" && sc github view ROMAGroup/Driftlight
sc github get ROMAGroup/Driftlight/engine vendor/engine   # a part, as files
sc origins && sc origins update                           # licences; newer versions
sc github clone ROMAGroup/Driftlight ../driftlight        # all of it, with history

# Set up, build, test: docs/environment.md
sc env && sc build && sc test                             # worked out from the files
sc env put task lint cargo clippy && sc task lint
sc jobs                                                   # what ran, and what it printed
sc language on rust-analyzer && sc language errors src/main.rs   # docs/language.md
sc debug run --break src/main.rs:12 cargo run   # docs/debug.md

# Agents: docs/outside.md
sc agent run "Fix the failing test in src/arena.rs" --harness claude   # builds and tests by itself
sc agent list && sc merge agent/<run>
sc agent connect claude                                  # the tools, in your own harness

# The vault
export SC_VAULT_DIR=/tmp/sc-vault SC_VAULT_KEY_FILE=/tmp/sc-vault.key
sc key new "$SC_VAULT_KEY_FILE"
sc vault init --recovery-out /tmp/sc-recovery.key
echo "fake value" | sc vault put demo-token
sc vault list
```

## Keys
This is for a vault that you name yourself, as above. For your own in `~/.sc`, with
private files that others read too, see "Keys and backups" in
[docs/private-files.md](docs/private-files.md#keys-and-backups), or the app.

Keep the everyday key in a password manager (it is one line of text; set
`SC_VAULT_KEY` to it instead of using a file if you like). Keep the recovery
key somewhere else. Lost the everyday key: `sc vault recover`. Think a key
leaked: `sc vault rotate`. Lose both and nobody can open the vault, by design.

`sc` remembers each vault's highest write counter in `<key file>.seen` (or
`SC_VAULT_SEEN`), so a server that serves an older copy of the vault is
caught on your next command. Keep that file with the key; deleting it only
forgets.

## Docs
- [AGENTS.md](AGENTS.md): build, test and repo rules
- [docs/design.md](docs/design.md): how it works
- [docs/governance.md](docs/governance.md): approvals, owners, freezes, audit and evidence
- [docs/integrity.md](docs/integrity.md): how test cheating is detected and prevented
- [docs/merge.md](docs/merge.md): how merging works and why
- [docs/git-bridge.md](docs/git-bridge.md): importing from and exporting to Git
- [docs/private-files.md](docs/private-files.md): private files on a host that cannot read them, and who can
- [docs/locks.md](docs/locks.md): file locks for files that cannot be merged
- [docs/environment.md](docs/environment.md): the coding environment: build, test, settings, secrets, agents' permissions
- [docs/language.md](docs/language.md): errors, types, definitions and completions from language servers
- [docs/debug.md](docs/debug.md): stopping a program, stepping, and what its variables hold
- [docs/outside.md](docs/outside.md): the web, GitHub and agent harnesses
- [docs/security/](docs/security/): threat model, crypto, what lives where
- [docs/agents/workflow.md](docs/agents/workflow.md): research, test, audit and red-team workflow

## License

Copyright (c) 2026 ROMAGroup. All rights reserved.

The source code is public so people can read it, but it is not open source. You may not copy, modify, distribute, or reuse any part of it without written permission from ROMAGroup. See [LICENSE](LICENSE).
