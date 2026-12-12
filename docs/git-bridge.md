# Git bridge

`sc git import` and `sc git export` move history between Git and
SourceControl, so the studio can move over one repository at a time
(BUILD.md section 11). Code: `crates/sc/src/repo/git.rs`. Tests:
`crates/sc/tests/git_bridge.rs`. Threats T100 to T104 in
[security/threat-model.md](security/threat-model.md).

## Import
`sc git import <git-repo> [--branch b]... [--skip-private] [--json]`, run
inside a SourceControl repository.
- **Every branch** by default, with its whole history. Each Git commit
  becomes one commit here with the same parents, message, author name and
  time, and remembers where it came from (`git` in the commit: Git id,
  author and committer lines, executable files).
- **Classified per commit.** A commit is classified by the `.sc-visibility`
  in its own Git tree. A commit without one is classified by this
  repository's `.sc-visibility`, and that file is added to the commit's
  tree, so the history records which rules made each file public (and a
  later policy change is judged against them, like any commit).
- **Private files** go to the vault, encrypted, with their names in the
  vault too. Without a vault the import is refused, or with
  `--skip-private` they are left out and listed. `never` files are never
  stored and are listed.
- **Refused, with nothing moved:**
  - a public file that looks like a secret in any commit, even one deleted
    later. It is caught before anything is written. Fix the history in
    Git (or make the path private) and import again;
  - a path that is unsafe on any OS (`.sc`, device names, trailing dots,
    names that clash by case or Unicode form);
  - a shallow clone (a parent is missing);
  - a branch here that has commits the Git branch does not.
- **Not imported, and listed:** symbolic links and submodules. Signed
  commits are imported without their signature.
- **Again** imports only Git commits not imported before (found through
  the origin each commit remembers); branches only move forward. The branch
  move is journaled as `import`, by whoever ran it.
- A repository with no commits takes Git's current branch and checks it
  out. An untracked file in the way is only fine if identical.

## Export
`sc git export <dir> [--branch b]... [--json]`. `<dir>` is created as a
bare Git repository if it is not a Git repository yet.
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
- Only plumbing that runs no hooks. Every `GIT_*` variable is removed, the
  system config is off, `core.fsmonitor` is off and replace refs are
  ignored, so neither the caller's environment nor a hostile repository's
  config runs code (T104).
- Nothing written to the fast-import stream can be read as a command:
  messages and files are length-prefixed, paths quoted, branch names
  checked, author lines checked or rebuilt (T103).
- Git trees are flattened once per tree id, files read once per blob id,
  and path checks run once per path, so an import costs about what the same
  commits cost made here. Objects are flushed in batches of up to 64 MiB.

## Speed
`cargo xtask bench`, release build, Linux cloud container (4 cores),
2,000 files of 1.5 KB, 126 commits:

| Operation | Time |
|---|---|
| Export to a new Git repository | 288 ms |
| Import, with checkout of 2,000 files | 930 ms |
| Import again, nothing new | 14 ms |
| Export of the imported history | 382 ms (126 of 126 identical) |

## Limits
- Files over 2 GiB, Git LFS pointers (imported as the pointer file),
  symbolic links and submodules.
- Non-UTF-8 file names are refused; non-UTF-8 messages are converted, so
  those commits do not come out identical.
- Export writes every commit's whole file list; very large trees with long
  histories make a large stream. Measure before using it on a 1 TB repository.
