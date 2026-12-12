# Research: catching a rolled-back vault (T5)

Question (BUILD.md section 12): the server stores the vault, so it can serve
an older copy. Every object in that copy still authenticates, so nothing
fails; entries written since are just gone. How does a client notice?

## Short answer
Each index write already raises a counter. The client remembers the highest
counter it has seen for each vault, in a file it keeps itself, and refuses a
vault whose counter is lower. This is the usual answer: rollback cannot be
prevented by a server-side store, only detected by a client that remembers.

## How other systems do it
| System | What the client remembers | Limits they state |
|--------|---------------------------|-------------------|
| The Update Framework (TUF) | The version number of each signed metadata file it trusted; a lower one is refused as a rollback attack. [spec, "rollback attacks" and the client workflow](https://theupdateframework.github.io/specification/latest/) | A client's first contact trusts what it gets. |
| SUNDR (OSDI 2004) | Version vectors per user; a server can show two users different histories, but then can never merge them again without being caught ("fork consistency"). [paper](https://www.usenix.org/legacy/event/osdi04/tech/full_papers/li_j/li_j.pdf) | Detecting a fork needs clients to compare notes. |

Both links are from memory and were not re-read for this note: treat the
details as unverified. Neither claim is needed for the design to be right;
the tests are.

## What we build
- The vault id is a MAC of a fixed label under the vault's data key: stable
  for the vault and every copy of it, meaningless to the server, and new
  after a rotation (new data key).
- The client keeps `<id> <counter>` lines in a file outside the vault:
  `SC_VAULT_SEEN`, else next to the everyday key file (which never goes to
  the server), else `~/.sc/vault-seen`.
- Every index read and write checks and raises it; the write case matters,
  or the index from just before a client's own last write would pass.
- A low read is read once more against the highest seen before that read
  began, so a reader that raced a writer is not called a rollback.

## What this does not catch
- **First contact.** A client that never saw the vault trusts what it gets.
- **Forks (T19).** A server that shows each client its own copy, each
  moving forward, is not caught: that needs clients to compare counters.
- **A lost counter file.** Deleting it forgets every vault.
- **The last copy before a rotation.** Rotation makes a new vault with a
  new id. A server that serves the old vault, unchanged since the rotation,
  to a client holding a key that still opens it, is not caught by the
  counter (the old copy is kept on purpose for recovery).
