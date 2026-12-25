# Audit: the landing queue's tests in the sandbox (T131, T136, T210, T214)

Date: 2026-12-24. Scope: how `repo/lander.rs`, `repo.rs` (`Scratch`,
`CheckLimits`) and `audit.rs` (`run_shell`) start what a branch
brings in the sandbox of [the audit before](2026-12-23-boxed-commands.md), and
the changes to `boxed.rs`, `agent/confine.rs`, `jobs.rs` and
`cli_queue.rs` for it. Auditor: the agent that built it. Its red team is a
separate session, before it merges.

## Checklist
| Item | Answer |
|------|--------|
| Only libraries in crypto.md do cryptography | yes; none added |
| No new crate | none, and no second sandbox: the one from #131 |
| All network requests go through `Outside` and `net::Client` | yes, by that sandbox's one socket; each is on record as the lander's |
| Keys never logged or in errors | nothing new is written down. What was closed to a check is named in the entry, which everybody reads: a host or a path that the check asked for itself |
| Size cap before every untrusted read | yes: 4 KiB for the line that says a command did not start, 32 KiB of the end of what it printed |
| No `unwrap`/`expect` on untrusted input | none new |
| Fails closed | yes: no sandbox, an access file or a list of closed places with a mistake in it: no lander starts. A copy whose sandbox cannot be made is not tested. The sandbox gone later: the lander stops |
| Every T-id marked mitigated has a passing test | yes; they need a working `bwrap`, which CI's `queue` job now insists on. All tests of the queue run in it too |

## Findings from the build
| Severity | Finding |
|----------|---------|
| high | A cache kept from one branch to the next would have let one put a package into the next one's build. Not built: each test has caches of its own, at the price of downloading again |
| medium | What an audit printed was written beside its findings, where the change's code could have put a link in its place, to have the lander read another file. It is written where the sandbox does not reach |
| medium | Putting the original tests back followed links that the change's tests left. Now nothing is put back: the original tests have [a copy of their own](2026-12-24-replay-copy.md) (T214) |
| medium | An agent could have opened folders, or the whole computer, by starting the lander itself. Refused: a person's to say |
| low | A copy with a folder that nobody may enter (a test's, or one of Go's cache) stayed on the disk, private files too. Fixed: it is opened and removed |
| low | A command that does not start in the sandbox looked like a failed check. The program in the box now says so over the socket it gets its order from, which the command does not have: a branch cannot claim it and so stop the lander for all |

## Findings from the review
| Severity | Finding |
|----------|---------|
| medium | A check could shut its copy, and the next one then did not start, which stopped the lander for everybody. Fixed on `main` first: [the copy the original tests run in](2026-12-24-replay-copy.md) |
| medium | The test of that claim could not fail: it wrote to the socket by a path that never opens one. It now takes the socket itself from the processes around it |
| low | With `--at`, the clone the lander is started in was not closed. Fixed |
| low | `--see` opened the shared repository, the bench or the key when it named them. Refused, as `--write` does |
| low | An audit that cannot be started, for a cause on this computer, counts against the branch, where a check in its place stops the lander and blames nobody. Fixed (#142) |
| low | A box that ended well counted as a passed check, also when the check never started in it. Fixed (#142): the program in the box says over its socket that it is there before it starts the check, and without that word the lander stops |
| low | With `--at`, a clone around the lander that could not be opened was left out of what is closed, without a word. Fixed (#142): it is closed also when it is damaged, as long as its `.sc` holds a configuration, branches or objects, and where there is no telling no lander starts |

## What is left
- Linux only. On Windows and macOS a lander needs `--whole-computer`.
- `sc verify`, `sc audits` and `sc merge` on a person's own computer run a
  branch's checks as before.
- What is left of the sandbox itself: the kernel is shared, its keyring is not
  hidden, an open host can be sent anything, also a private file that the
  branch was tested beside.
- The lists of closed places and the access file are read when the lander
  starts, not again.
- No test here takes `bwrap` away while a lander runs. The review did, by hand:
  the lander stops and nothing runs outside. The tests were not run with each guard taken out
  either: without the sandbox, the attacks would run on the computer itself.
