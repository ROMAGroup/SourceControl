# Who may queue, and the end of a run

2026-12-26. Covers small findings that earlier reviews had left: `gov.rs`
(`queuer`), `repo/queue.rs`, `repo/lander.rs` and `lander/batch.rs`,
`cli_queue.rs`, `remote/landing.rs`, the host's `landing.rs`, `runner.rs`,
`boxed/low.rs` and `jobs.rs`. Threats T213, T468 and T600. Written by the
session that built it. The red team is another session's.

| Question | |
|---|---|
| Only the libraries of crypto.md | Yes: Ed25519 by `ring`, as approvals and check results have it |
| What is signed | A list that begins with `sc-queue-v1`, then repository, commit, branch and target. An approval's or a runner's signature is over another beginning, so none stands in for another |
| Keys | A queuer's key begins with `sc-queuer-key-v1:`. It is read from a file or made by `sc queue keygen`, never printed or stored in the queue, and the scanner refuses it in a public file. An agent may have one: it says "test this", never "land this" |
| Every read of untrusted input has a cap before it takes room | Yes: a signature travels in the queue's record or in a request to a host, both of which had one |
| No `unwrap` or `expect` on untrusted input | Yes: a key or signature of another length, or not in hex, is dropped where the record is read |
| Asked before anything is done | The lander asks before it fetches, merges or tests, for one entry, for each in a batch and for each that a search takes; a host before it writes the entry |
| Nothing private in a public view | Yes: of an entry that may not be there only the reason is said, which has nothing of its files |
| New dependencies | None |
| Each threat marked mitigated has a test | Yes, named in its row |

## Decided on the way
- **Without a `queuer` line all is as before:** whoever can write to the shared
  repository may put a branch in line. Closing it by itself would have stopped
  every queue there is.
- **Two rules files:** where `main` and a branch both have such lines, both have
  to name the key.
- **More runs in a batch.** Each change that brings tests now has them run once
  without the helpers of those behind it: 9 runs for eight, where 5 were, and 16
  without a batch.
- **When memory runs out,** Linux ends a run's commands before the program that
  watches them. One that ended the watcher left the run without its reason.

- **Scripts that can be anywhere** (`cd $X && ./run.sh`): what was found in a
  folder is remembered by its content, so `sc evidence` over 51 commits of 4,000
  files takes 300 ms where it took 940 (debug builds, one machine).

- **Ubuntu's AppArmor:** the setting that let a runner make a sandbox in a
  sandbox was for every user of its computer. Now the service has `bubblewrap`
  under a name that is there for no one else, and the profile is for that name.
  Tried on Ubuntu 24.04 and 26.04: whole runs work, other users are refused as
  before (also at that name, and with a sandbox that makes it), and with the
  profile taken away the runner says that it is not ready. systemd's own
  `AppArmorProfile=` does it on 24.04 only.

## Not covered
- Who can change the shared folder's files past `sc` can change the rules too
  (T55).
- A signature holds until its key's line goes: whoever can write there can put
  back what was taken out of the line.
- A runner beside a host is tested only where the test runs as root and has a
  second disk to use. Elsewhere it says `NOT RUN`.
- macOS.
