# The copy the original tests run in

2026-12-24. Asked for by the review of the queue's sandbox (#138), which read
the code around it. Covers `Repo::verify`, so `sc verify` and the queue.

| What | Now | Test |
|---|---|---|
| The original tests ran in the copy that the edited ones had run in, and could find what those had left there (T64, T202) | Each of the two runs has a new copy, made from the commit | `redteam_integrity::rv138_what_*` |
| A test's file that the change made a folder, or the other way round, could not be put back: an error instead of a result | The original takes the place of whatever is in its way | `redteam_integrity::rv138_a_test_*` |
| A check that shut its own copy kept the next one from starting, which counted as a fault of the computer and stopped the lander (T208) | The copy is opened again before each check | `redteam_queue::rv138_*`, not as root |

Each test fails without its change.

**The price**: the second run starts with nothing built, so for a change that
edits tests, `sc verify` takes about as long as two first runs. In the queue
the time limit is for each check by itself, so it needs no more room.

**Left open**: what tests write outside their copy (a build cache in the
person's home, the system's temporary folder) is there for both runs, as long
as checks run with the person's rights (T131, T210).
