# File locks

Art, audio and level files cannot be merged line by line, so two people
editing one at once means one of them loses their work. `sc lock` lets
whoever edits such a file claim it first (BUILD.md section 8). Code:
`crates/sc/src/repo/locks.rs`. Tests: `crates/sc/tests/locks.rs`.
Threats T117 to T122 in [security/threat-model.md](security/threat-model.md).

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
- **Locks live in the shared repository**: the end of the chain of
  remotes (a clone of a clone uses the hub's), otherwise this repository. Every clone reads and writes the same table,
  under that repository's own lock, so two people cannot take one file at
  the same moment. Locks survive restarts.
- **On a host** (`sc://...`), `sc lock`, `unlock` and `locks` ask it over the
  network. Taking a lock needs the right to push, seeing them the right to
  read. A lock is the token holder's, whatever `sc` was told here. A clone,
  pull and push bring the host's locks along if they changed, and commits and
  `sc status` go by that copy (`.sc/local/host-locks.json`), so they work
  without a network. It can be old: the host judges every push by its own, and
  `sc locks` asks again.
- **A commit that changes a file someone else has locked is refused**
  (exit 1), and so is **a push, a landing (`sc land`) or a Git import**
  carrying such a commit: the shared repository checks every new commit
  itself, so a client that skips its own check cannot get around a lock.
  A pull, a merge, an undo or a new branch in the shared repository
  itself is checked against the locks the same way, since no push will
  check it later. (Only the locks: a pull there is not judged by the
  branch rules, protection or freezes, which a push is.)
  A plain commit changes a file when it differs from its parent; a merge
  changes it when it differs from what a clean three-way merge of its
  parents gives. So merging the holder's own work is fine, and a crafted
  merge cannot bring back an older version. Deleting or renaming a locked
  file, even only its case, is a change.
- **One file, one lock, however it is spelled.** Paths are compared the
  way Windows and macOS compare them (case and Unicode form), so
  `art/Hero.png` is the lock on `art/hero.png`. A directory cannot be
  locked; lock its files. Paths given to the CLI are relative to the
  current directory.
- **Holder means the same person and the same agent.** A person's lock
  does not cover an agent working for them: the person may be editing the
  file by hand.
- **Agents never break a lock.** Only a person does, with a reason.
- **Public files only, for now.** `sc` checks this before a name leaves the
  computer: by the rules, and by what the current commit holds, in case the
  rules were opened since. The shared repository asks the rules of its main
  line as well, for a client that did not, so a path they do not call public
  yet can be locked once they do. A lock names its file in the shared
  repository in plaintext; a private file's name, or a private
  directory's, must never be there. Locks
  for private files wait for name keys shared between clones (vault
  follow-ups).
- **Agents cannot lock the rules files** (`.sc-governance`,
  `.sc-visibility` and other `.sc-` files): people change those.
- **The log is the record** (`.sc/locks.jsonl`): append-only, every line
  names the BLAKE3 hash of the line before it. The table
  (`.sc/locks.json`) is a copy that names the last log line it includes.
  If the log has lines past it (a crash between the two writes) or the
  table is missing, the table is rebuilt from the log; if the table names
  a line the log does not have (the log was cut short, or the table
  edited), that is corruption. A torn last line from a crash is not part
  of the record and is cut off at the next write. A damaged table or log
  stops commits instead of being read as "no locks".
- **Limits:** 1,000 paths per command; a table over 8 MiB is refused.

## Limits
- **In a shared directory, who you are is what you say** (on a host it is what
  your token says): anyone who can write the
  shared repository can claim another person's name and commit through
  their lock, or edit `.sc/locks.json` directly. Locks prevent accidents
  between honest collaborators; they are not access control (T122).
- A commit made before a file was locked is refused at push time once the
  lock exists. Wait for the unlock, pull, and make the change again on top
  of the holder's version.
- Locks are not tied to a branch: a locked file is locked on every branch.
- The shared repository compares public files only: if the holder makes a
  locked file private, only clients check later changes to it (RL-17).
- While a file is locked, a push walks every new commit and builds its
  file lists; the cost on very large pushes is not measured yet (RL-19).
- If a shared directory cannot be reached, commits are refused rather
  than ignoring locks.
- Large binary storage and transfer (the other half of section 8) is not
  built yet.
