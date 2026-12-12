# File locks

Art, audio and level files cannot be merged line by line, so two people
editing one at once means one of them loses their work. `sc lock` lets
whoever edits such a file claim it first (BUILD.md section 8). Code:
`crates/sc/src/repo/locks.rs`. Tests: `crates/sc/tests/locks.rs`.
Threats T116 to T121 in [security/threat-model.md](security/threat-model.md).

## Commands
- `sc lock <path>... [--note "why"]`: lock files for you. All or nothing:
  if anyone else holds one of them, nothing is locked and you are told who
  holds it and since when. Locking a file you already hold is fine.
- `sc unlock <path>...`: release your own locks.
- `sc unlock <path>... --break --reason "why"`: a person releases someone
  else's stale lock. The break is recorded with who held it and why.
- `sc locks`: who holds what. `sc locks --log`: every lock, unlock and
  break. `--json` on all three.
- `sc status` warns about changed files someone else has locked, before you
  spend time on them.

## Rules
- **Locks live in the shared repository**: the remote when one is set,
  otherwise this repository. Every clone reads and writes the same table,
  under that repository's own lock, so two people cannot take one file at
  the same moment. Locks survive restarts.
- **A commit that changes a file someone else has locked is refused**
  (exit 1), and so is **a push** carrying such a commit: the shared
  repository checks every new commit itself, so a client that skips its
  own check cannot get around a lock. A change counts when the file
  differs from every parent, so merging the holder's own work is fine.
- **Holder means the same person and the same agent.** A person's lock
  does not cover an agent working for them: the person may be editing the
  file by hand.
- **Agents never break a lock.** Only a person does, with a reason.
- **Public files only, for now.** A lock names its file in the shared
  repository in plaintext; a private file's name must never be there. Locks
  for private files wait for name keys shared between clones (vault
  follow-ups).
- **The log is append-only and hash-chained** (`.sc/locks.jsonl`): every
  line names the BLAKE3 hash of the line before it, so an edited or removed
  line is reported as corruption. The table (`.sc/locks.json`) is written
  after the log, so a crash never hides a change. A damaged table stops
  commits instead of being read as "no locks".

## Limits
- **Who you are is what you say**, as everywhere in `sc` until the network
  server identifies people and agents (BUILD.md): anyone who can write the
  shared repository can claim another person's name and commit through
  their lock, or edit `.sc/locks.json` directly. Locks prevent accidents
  between honest collaborators; they are not access control (T121).
- A commit made before a file was locked is refused at push time once the
  lock exists. Wait for the unlock, pull, and make the change again on top
  of the holder's version.
- Locks are not tied to a branch: a locked file is locked on every branch.
- Large binary storage and transfer (the other half of section 8) is not
  built yet.
