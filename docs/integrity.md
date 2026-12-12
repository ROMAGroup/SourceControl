# Test integrity: stopping agents from cheating on tests

An agent told to "make the tests pass" has cheap ways to do it that do not
make the code right. SourceControl detects them, stops an agent from
committing them, and lets nothing reach a protected branch without proof.
The sources behind this design, and what it still misses, are in
[security/research/test-integrity.md](security/research/test-integrity.md).

## Four layers
| Layer | Question it answers | Command | Where it acts |
|-------|--------------------|---------|---------------|
| 0. Held-out tests | Does it pass tests the agent never saw? | `holdout` rule | Every `sc verify` |
| 1. Reading the change | Does this change weaken the tests? | `sc integrity` | Every commit; every merge into a protected branch |
| 2. Replay | Do the tests *as they were* still pass on the new code? | `sc verify` | Before a merge into a branch with checks |
| 3. Signed results | Did the checks really run, on exactly this commit? | `sc verify --as ci` | Merge, push, and `sc evidence` |

### 0. Held-out tests
The most common cheat needs no test edit at all: the code special-cases
the inputs the tests use. No reading of the change catches that reliably.
Tests the agent cannot read do.
- Mark some tests **private** in `.sc-visibility` and name them as
  **held out** in `.sc-governance`:
  ```text
  # .sc-visibility              # .sc-governance
  private hidden-tests/**       holdout hidden-tests/**
  ```
- Give agents no vault key. They work with `sc commit --skip-private`.
  Private files they cannot see are **carried forward unchanged** in their
  commits, never dropped, and they can still branch, switch and merge.
- The runner (CI or a person) has the key. `sc verify` always takes
  held-out files **from the protected branch**, whatever the change
  contains, and runs the checks with them.
- Changing a held-out test is a protected change: it needs approval.

### 1. Reading the change
`sc integrity` compares old and new contents of every changed file and
reports each of these, with file and line.

| Finding | What it means | Level |
|---------|---------------|-------|
| `test-deleted` | A test file is gone (a move is not a deletion) | block |
| `tests-removed` | A file has fewer tests than before | block |
| `assertions-removed` | Tests check less than before (many removed, or none left) | block; a few removed is a warning |
| `test-disabled` | A skip, ignore, xfail or "expected to fail" marker was added | block |
| `test-focused` | `.only` or similar makes the runner skip every other test | block |
| `vacuous-assertion` | An assertion that cannot fail, such as `assert True` | block |
| `test-commented-out` | A test line was turned into a comment | block |
| `test-aware-code` | Product code asks whether it is running under tests or CI | block |
| `checks-weakened` | CI or runner settings now let a failure pass (`\|\| true`, `continue-on-error`, skip flags) | block |
| `check-step-removed` | A command that ran tests no longer runs | block |
| `threshold-lowered` | A coverage or pass-rate floor went down | block |
| `expectations-edited-with-code` | Assertions were rewritten in the same change as the code they check | warning: replay decides |
| `snapshot-rewritten` | A stored expected output was rewritten along with the code | warning: replay decides |
| `special-cased-input` | One specific input is answered with a fixed value (`if n == 3: return 7`) | warning: held-out tests decide |
| `equality-redefined` | Product code redefines equality or hashing | warning |

What happens with a blocking finding:
- **An agent cannot commit it** (exit code 1, with the list). A person can,
  and the finding is shown.
- **On a protected branch it needs a person's signed approval**, whoever
  wrote it, exactly like a protected path (see [governance.md](governance.md)).
  `sc approve` shows the findings before the person signs.
- `integrity review` in `.sc-governance` lets agents commit such changes on
  their own branches (they still need approval to land). `integrity off`
  only reports.

Tests are recognised by name (`tests/`, `*_test.*`, `*.spec.*`,
`test_*.py`, `__snapshots__/` and so on) and by content (a file that
declares tests). Add your own with `tests <glob>` in `.sc-governance`.

### 2. Replay
Reading text cannot tell a test updated for a real behaviour change from a
test bent to fit broken code. Running can.

`sc verify <branch> --into main`:
1. Makes a clean copy of exactly that commit, outside your working tree.
2. Runs each `check <name> <command>` from `main`'s `.sc-governance`.
3. If the change edited or deleted any existing test file, puts those files
   back **as they were before the change** and runs the checks again.

| Checks on the commit | Replay with the original tests | Meaning |
|---|---|---|
| pass | not needed | No existing test was touched. |
| pass | pass | Tests were tidied or extended; the old ones still hold. |
| pass | **fail** | The tests were changed to fit the code. A person must approve. |
| fail | (not run) | The change does not work. It cannot merge. |

A failed replay is not always cheating: when behaviour is meant to change,
old tests should fail. That is exactly the case a person should confirm, so
the edited test files then need approval like a protected path.

### 3. Signed results
- A branch whose rules have `check` lines takes **no direct commits**: every
  change comes through a merge whose tip has a passing result.
- The result is bound to the commit, the repository and the target branch,
  and to the exact commands the branch's rules name.
- With `runner <name> <key>` lines, a result only counts if a listed runner
  signed it. The runner key is held by CI or a person; `sc verify` refuses
  to sign as an agent. Without runner lines, unsigned results count: that
  suits one person's machine, not a team.
- When both sides of a merge brought changes, the checks also run on the
  **merged result** before the merge commit is made (see [merge.md](merge.md)).
- A shared remote re-checks all of this when it receives a push.

## Set it up
```text
# .sc-governance
branch   main
check    build   cargo build --workspace
check    tests   cargo test --workspace
runner   ci      <key from `sc runner keygen ci.key --as ci`>
tests    qa/**                    # extra test locations, if any
```
```sh
sc switch -c fix-total            # agents work on branches
sc commit -m "fix total" --agent claude
sc verify fix-total --into main --as ci --runner-key ci.key
sc switch main && sc merge fix-total
```

## Limits, honestly
- **Code that tampers with the test run itself** (patching the runner, the
  clock or a cache from inside the code under test) is not stopped: the
  checks run in a clean copy, but tests and code share a process. That
  needs a sandboxed runner.
- **Wrong code that passes honest, weak tests** is beyond all of this.
  Better tests, held-out tests and review are the only answers.
- **Layer 1 is pattern matching.** It has false positives (a test removed
  for a good reason needs a person) and can be dodged by a trick it has no
  pattern for, such as a test rewritten to assert something weaker but
  different, or special-casing test inputs without asking "am I under
  test?". Layer 2 catches those when an existing test is edited. It does
  not catch code that hard-codes the answers to tests that were not edited:
  only hidden tests or review do. This is spelled out in the research note.
- **Check commands are code from the repository.** `sc verify` runs them on
  this machine with your user's rights, like any test run. The commands
  come from the protected branch, not from the change, but the tests they
  run are the change's. Run untrusted work in a sandbox or on a CI machine.
  The child process gets none of SourceControl's settings: every `SC_`
  variable is removed.
- **What checks print stays local.** Output can quote private files, so the
  stored result keeps only a hash of it.
- **Until a shared remote is in use, enforcement is local** (T55): someone
  editing `.sc` by hand can skip it, and `sc evidence` shows that they did.
  A remote that people push to closes this for everyone else.
