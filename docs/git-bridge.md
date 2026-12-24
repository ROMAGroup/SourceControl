# Git bridge

`sc git import` and `sc git export` move history between Git and
SourceControl, so the studio can move over one repository at a time
(BUILD.md section 11). Code: `crates/sc/src/repo/git.rs`. Tests:
`crates/sc/tests/git_bridge.rs`. Threats T110 to T114 in
[security/threat-model.md](security/threat-model.md).

## Import
`sc git import <git-repo> [--branch b]... [--skip-private] [--json]`, run
inside a SourceControl repository.
- **Every branch** by default, with its whole history. Each Git commit
  becomes one commit here with the same parents, message, author name and
  time, and remembers where it came from (`git` in the commit: Git id,
  author and committer lines, executable files).
- **Classified by the stricter rules.** Each file gets the stricter class
  of this repository's `.sc-visibility` and the one in its Git commit (if
  any): in Git anyone can edit that file in any commit, so it can make a
  file more private, never more public (RG-4). A commit without one gets
  this repository's `.sc-visibility` added to its tree, so the history
  records the rules that classified it.
- **Private files** go to the vault, encrypted, with their names in the
  vault too. Without a vault the import is refused, or with
  `--skip-private` they are left out and listed. `never` files are never
  stored and are listed.
- **Into a repository without rules** everything comes in as private. When
  you then write rules that make those files public, the next commit asks
  once for all of them (`--allow-exposure`).
- **Refused, with nothing moved:**
  - a public file that looks like a secret in any commit, even one deleted
    later. A first pass reads and checks every new commit and writes
    nothing; only then does a second pass store them. Fix the history in
    Git (or make the path private) and import again. Where none of it is a
    real secret, a person answers for all of it once ([below](#keys-that-are-made-up));
  - a file that comes in as public in any commit and is private here (T45):
    by its contents, whatever its name, on any branch here or in a private
    file not committed yet; or by its path, when the current commit has it as
    private or its rules do and the `.sc-visibility` that lies here opens
    them. The same as for a commit: mark it private, or a person agrees with
    `--allow-exposure`, on `sc github pull` too; an agent cannot. Nothing is
    asked about contents that a branch here has in the open already, that are
    private only in the history that comes in, or that many files hold by
    chance (under 16 bytes with fewer than 4 letters or digits);
  - a path that is unsafe on any OS (`.sc`, device names, trailing dots,
    names that clash by case or Unicode form);
  - a shallow clone (a parent is missing);
  - a branch here that has commits the Git branch does not;
  - a commit here that claims to come from a Git commit but differs from
    it (parents, message, author, or any file it holds). Every commit an
    import builds on is checked against Git first, whatever the policy
    is now, so a forged origin cannot steer a re-import (RG-7).
- **Not imported, and listed:** symbolic links and submodules. Signed
  commits are imported without their signature.
- **Again** imports only Git commits not imported before (found through
  the origin each commit remembers); branches only move forward. The branch
  move is journaled as `import`, by whoever ran it.
- **Branch rules apply as for a push:** a protected, held or frozen branch
  takes only imported commits that would pass there, and an agent that
  runs the import cannot bring in a change to `.sc-governance` or to a
  path `agent-deny` keeps from it (the commits name their Git authors, so
  the importer is held to its own rules). A branch new here is compared
  with where its history meets a branch already here, under that commit's
  rules; history that shares nothing with this repository counts every
  file as added, under the rules of every branch here.
- **Rules that Git commits open wait for a person.** Where they would let
  everyone read what a branch here kept closed, that branch stays where it
  is (`waits`) and the import exits 1. A branch new here waits too, and is
  not made, when it opens what was closed where it left the others. The
  commits and the other branches are in. A person runs it again with
  `--allow-exposure`.
- A repository with no commits takes Git's current branch and checks it
  out. An untracked file in the way is only fine if identical.
- The source must be the repository itself: Git never looks in the folders
  above it (RG-6).
- If the checkout is refused (an untracked file in the way), objects that
  passed every check stay on disk unreferenced; nothing moved.

## Keys that are made up
Tests and examples hold keys that open nothing. The scanner cannot tell, so an
import, a commit and a push refuse them, and a person can answer once:

1. With `--list-secrets FILE` the refusal looks through all of it, moves
   nothing, and writes where each is: `COMMIT:PATH:LINE:COLUMN`, what it looks
   like, the id of the file's contents and, from GitHub, its page. Never what
   stands there. Those that say the same in another version or file are listed
   apart, so only the different ones need reading. In a Git folder,
   `git show COMMIT:PATH` shows an old version.
2. The person looks at each. A real one is taken out of the history, and
   replaced wherever it is used.
3. The same command with `--allow-secrets-in FILE` names every place in the
   list, asks, and lets them in when you type `yes` at a terminal. A name with
   letters that show nothing, or spaces, is in quotes with those written out.
   `--allow-secret NAME` does it for one, and does not ask. A name holds the whole id of the
   commit: another that starts the same can be made in seconds.

It works for `sc github clone`, `sc github pull`, `sc git import`, `sc commit`
(a name then starts with the id of the contents, as there is no commit yet)
and `sc push`.
- **A yes is for one place in one version of one file.** What is not in the
  list still stops everything, and so does what a later pull brings. A change
  to such a file is a new version: it is asked about again, also for the lines
  that did not change.
- **What a line says is checked when it is used**: the kind, the contents, the
  page, and that it is the same as the one it names, which may be no copy
  itself. So a list that says what is not so, or whose files changed since, is
  refused. A line that starts with `#` is not checked.
- **A list that is true but not yours is not noticed by `sc`.** Who can write
  the file, such as an agent on your computer, can add the place of a real key
  or put a new list there. So make the list yourself, use it right away, and
  read what is named before you type `yes`.
- **Only a person can**, by name, and not what an agent or a check started.
- **The journal keeps who and what** (`sc journal`), and is where a yes is
  looked up again: the same version on another branch is not asked about.
  Taking the commit back does not take back the yes.
- **When a pull has to merge such a file**, the merge waits with a new version
  of it: `sc commit` takes the same options.
- **Each repository goes by its own journal.** What was let into a clone is
  asked again when it is pushed. The other way round, a clone merges what
  people let into its shared repository (the one `sc remote` names), but takes
  no new contents on that repository's word.
- A file with over 1,000 of them, or whose name holds a hidden character, cannot
  be let in. A history with over 100,000 is refused before all of it is read.
- Git does not check what it reads from a folder against its id; `sc` does, for
  every commit, folder and file it reads. So a file swapped in that folder
  after you looked refuses the import.

## Export
`sc git export <dir> [--branch b]... [--json]`. `<dir>` is created as a
bare Git repository if it does not exist or is empty. A folder that holds
other files and is not a Git repository is refused (RG-8), and so is a
folder inside another Git repository that is not one itself (RG-5).
- **Public files only.** The export reads public trees and never opens the
  vault, so private files and their names cannot reach Git. A `.sc-visibility`
  the import added is left out again.
- **Identical when possible.** A commit that came from Git, whose files were
  all public, comes out as the same Git commit (same id). The report says
  how many did. Signed commits and commits with private files cannot.
- Commits made here get an author line from who made them (no email).
- **Git's rules apply:** `fast-import` refuses to move a branch that is not
  a fast-forward, and then changes nothing.

## How and why
- Git's own plumbing does the Git side: `rev-list`, one long-running
  `cat-file --batch` for reading, `fast-import` for writing. No Git
  library crate; Git parses its own formats.
- Every git call assumes the repository's own config may try to run code,
  and closes the known ways (T114): hooks point at an empty directory (Git
  runs a `reference-transaction` hook on any ref update, RG-3); fetching is
  off (`protocol.allow=never`, `GIT_NO_LAZY_FETCH`), so a partial clone
  cannot fetch a missing object through its own `core.sshCommand` or
  `uploadpack` (RG-1, RG-2); `core.fsmonitor` is off; replace refs are
  ignored; every `GIT_*` variable of the caller is removed; system config
  is off; Git does not search above the given folder.
- Nothing written to the fast-import stream can be read as a command:
  messages and files are length-prefixed, paths quoted, branch names
  checked, author lines checked or rebuilt (T113).
- Git trees are flattened once per tree id, files scanned once per blob id,
  and path checks run once per path. The check pass reads every new public
  file once and the store pass again: the price of writing nothing until
  the whole history passed. Objects are flushed in batches of up to 64 MiB.

## Speed
`cargo xtask bench`, release build, Linux cloud container (4 cores),
2,000 files of 1.5 KB, 126 commits:

| Operation | Time |
|---|---|
| Export to a new Git repository | 297 ms |
| Import, with checkout of 2,000 files | 913 ms |
| Import again, nothing new | 145 ms (checks the tip against Git: reads its 2,000 files) |
| Export of the imported history | 394 ms (126 of 126 identical) |

## Limits
- Files over 2 GiB, Git LFS pointers (imported as the pointer file),
  symbolic links and submodules.
- Non-UTF-8 file names are refused; non-UTF-8 messages are converted, so
  those commits do not come out identical.
- Export writes every commit's whole file list; very large trees with long
  histories make a large stream. Measure before using it on a 1 TB repository.
