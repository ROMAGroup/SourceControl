# The copy the original tests run in

2026-12-24. Asked for by the review of the queue's sandbox (#138), which read
the code around it. Covers `Repo::verify`, so `sc verify` and the queue.

| What | Now | Test |
|---|---|---|
| The original tests ran in the copy that the edited ones had run in, and could find what those had left there (T64, T202) | Each of the two runs has a new copy, made from the commit | `redteam_integrity::rv138_what_*` |
| An original, or a held-out test, could not go where the change has a folder for a file or a file for a folder: an error instead of a result | It takes the place of whatever is in its way (`put_over`) | `redteam_integrity::rv138_an_original_*`, `rv138_a_held_out_*` |
| A name in another case is the same file on Windows and macOS. Beside the original in the same copy, the one written last would stand (found by the review of this change) | Names are compared as those systems do (`fold_name`), and a copy in which two names are one file is an error | `redteam_integrity::rv138_a_name_*` |
| A check that shut its own copy kept the next one from starting, which counted as a fault of the computer and stopped the lander (T208) | The copy is opened again before each check | `redteam_queue::rv138_a_check_*`, not as root |

Each test fails without its change.

Looked at for the same: what is held out, protected, listed as a test or run
by a check ignores case already; new commits, merges and landings refuse two
names that are one file elsewhere (T91).

**The price**: the second run starts with nothing built, so for a change that
edits tests, `sc verify` takes about as long as two first runs. In the queue
the time limit is for each check by itself, so it needs no more room.

**Left open**
- What tests write outside their copy (a build cache in the person's home, the
  system's temporary folder) is there for both runs, as long as checks run
  with the person's rights (T131, T210).
- On Linux a file renamed only in case stays beside its new name after a
  switch or a merge. The queue then sends such a change back, saying that two
  names differ only in case. Nothing lands by it.
