# Merging: a verified claim, not a text operation

Most version control treats a merge as joining two texts line by line, and
calls it done when the lines do not collide. With many agents changing one
repository at once, that fails in both directions: it raises conflicts that
are not real, and it passes merges that are broken. SourceControl's merge
follows five ideas. Background and sources:
[security/research/test-integrity.md](security/research/test-integrity.md), part B.

## 1. Finer than lines
- **Moves are followed.** If one side moved a file and the other edited it
  at its old path, the edit lands in the moved file. A line merge would
  bring the old path back as a second copy. (Exact-content moves only: a
  file moved and edited by the same side is treated as delete plus add,
  and empty or tiny files are never treated as moved. A name that changes
  only in upper and lower case is a move whatever is in the file, because
  it is one file on Windows and macOS.) If one side moved a
  file and the other deleted it, that is a conflict for a person.
  Files new in a folder whose name the other side changed in that way stay
  where they are, under the name their rules were checked for. The merge
  says that the folder now has two spellings (`folder-case`); that is no
  change to see on Windows and macOS (T238). To give it one spelling, rename
  it on Linux: the others cannot.
- **Words, not only lines.** When both sides edit the same lines, the merge
  retries word by word. Two edits to different words of one line merge;
  two edits to the same word are still a conflict. This is only tried for
  edits in place (same number of lines on all three sides).
- Everything settled this way is **reported** (`auto` in the JSON, "settled
  automatically, worth a look" for people), never applied silently.

## 2. Conflicts are data
A conflict is not just markers in a file. `sc conflicts --json` gives, for
each conflicting file:
- every conflicting region with its **base, ours and theirs** text;
- the **commits on each side that changed the file**: who (agent, model,
  person) and their message, so a resolver knows what each side wanted;
- what the merge left in the working tree and how to settle it;
- how the file stands **now**: `marks` (the merge's lines are still in it, so
  `sc commit` refuses it) and `edited` (someone worked on it since, and
  `sc resolve` would replace that). When one side deleted the file,
  `deleted_by` says which: taking that side deletes it.

`sc resolve <path> --take ours|theirs|both` settles a file from that data
without editing markers. Editing the file by hand still works. `sc commit`
refuses while a conflicting file still holds this merge's `<<<<<<< ours`
or `>>>>>>> <branch>` line, so markers are never stored as the file.

## 3. Proven, not assumed
Text that merges cleanly can still be a broken program: one side renames a
function, the other adds a call to the old name. On a branch with `check`
lines, when both sides brought changes, the checks run on the **merged
result** before the merge commit exists. If they fail, nothing lands; the
merge waits, like a conflict, with the failing check named. The result is
stored with the merge commit, and a shared remote asks for it: an approval
or check result for one commit does not cover a merge that holds different
files.

## 4. Seen coming
- `sc merge <branch> --preview` says what a merge would do and changes
  nothing.
- `sc overlap` does that for **every other branch** at once: which would
  merge cleanly, which would conflict and in which files. An agent can run
  it before starting work on a file, or a person before a release. `--json`
  also has each branch's `base`, where it left this one: `sc diff <base>
  <tip>` is what it brings.
- Both say `needs-vault` where it cannot be told, because the merge would
  refuse and change nothing without private files that you cannot open here:
  the branch has some that this computer cannot tell from its own, the merge
  would have to read or judge them, or there are conflicts and both sides changed
  private files. `sc private setup` makes a vault, or set
  `SC_VAULT_DIR` and `SC_VAULT_KEY_FILE`; if you were not let in yet, someone
  who can read them runs `sc private share` for you
  ([private-files.md](private-files.md)). Conflicts that can be told are told
  first.
- Both say `same-name` where the merge would refuse two files, because their
  names differ only in case (`Notes.txt`, `notes.txt`): that is one file on
  Windows and macOS. Rename one of them on its branch first.
- A private file that you cannot read never counts as deleted. So a merge, a
  pull or a switch is refused, and changes nothing, where it would take private
  files out of your folder, you cannot see whether the other side still has
  them, and your vault could not bring them back.
- Where this side has private files that you cannot open and a merge makes a
  commit, it stops before that commit, with the files merged. It says how to go
  on: `sc commit --skip-private`, `sc commit` once you can open them, or back
  with `sc merge --abort`. If the other side changed private files, `sc commit`
  asks for a new merge, because this one was worked out without them.
  Conflicts in public files are yours to settle all the same, if at most one side
  changed private files. Once somebody with the key has looked, in that same
  folder, at the side that changed them, the merge does not begin without the
  key: it changes nothing, and nothing is lost.
  Where neither side changed any, they stay out of the merge, also after somebody
  with the key looked at some of them here.
- Where you can open the private files of both sides, but not those of the
  commit they both go on from, nothing tells a file that one side deleted from
  one that the other added. That is a conflict (`delete-vs-change`): the file is
  kept, and you delete it if it should go. One that came to its side in a later
  commit, after another that you can read, is new, and no conflict.
- Whatever makes a commit (commit, merge, landing, import, restore) goes through
  one last check. It refuses to record fewer private files than the newest lists
  that are known, unless somebody who can read them deleted those files: with
  their key by hand, or on the other side of the merge.
  A merge that it stops waits with the files merged: a person or an agent who
  can open them looks (`sc status`) and goes on with `sc commit`. That is so
  where one side moved a file and the other made it private.

## 5. Nothing lands that the rules refuse
A merge into a protected branch needs approvals for protected paths and
for weakened tests, a passing signed check result, and no freeze; a shared
remote checks the same things again when the merge is pushed
([governance.md](governance.md), [integrity.md](integrity.md)).

Rules that would let everyone read what this branch keeps closed wait for a
person (`--allow-exposure`), unless one agreed when they were committed and has
not taken it back since ([governance.md](governance.md#a-yes-to-making-files-public)). In a
merge the side that closed something since the two parted is heard, whichever
side's rules are kept. The same goes for a push, a pull and an import, and for
a new branch, which is compared with where it left the others.

## Commands
| Command | Does |
|---------|------|
| `sc merge <branch>` | Merges; commits at once if clean and checks pass |
| `sc merge <branch> --preview` | Says what would happen |
| `sc overlap [branch]` | Forecast for every other branch, or one |
| `sc conflicts [--json]` | The conflicts of the merge in progress, as data |
| `sc resolve <path> --take ours\|theirs\|both` | Settles one file |
| `sc merge --abort` | Restores the files |

Exit code 1 means conflicts, or that there would be (or `same-name`), 2 that something is wrong
or that a branch needs the vault, and 0 clean.

A merge in progress is yours, on this computer and in this folder: `sc commit`
and `sc resolve` refuse one that something else wrote or changed, because the
commit that ends it runs the project's checks (T221). After moving the folder
in the middle of a merge, abort it and merge again.

## Limits
- Word-level merging can produce a line neither side wrote and that does
  not compile. It is reported, and the checks in idea 3 are the safety net;
  without `check` lines, look at what `auto` lists.
- No understanding of syntax trees: two functions added at the same place
  still conflict.
- The correctness of the line merge itself is covered by 20,000 generated
  cases (`redteam_history::fuzz`).
