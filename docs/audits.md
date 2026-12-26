# Audits and red teams

A project names its own audits and red teams in `.sc-governance`, and
SourceControl runs them on whatever is being built in it. Checks answer
"does it work"; audits answer "what is wrong with it" (secrets, risky code,
the project's own rules), and red teams try to break it.

## Define them
```text
# .sc-governance
audit  secrets  builtin:secrets                              # built in
audit  risky    builtin:risky-code                           # built in
audit  debug    block=medium  sh docs/audits/debug-leftovers.sh   # your own
audit  style    block=never timeout=60  python tools/style_audit.py
```
- `audit <name> [block=<level>] [timeout=<seconds>] <command>`.
- Levels, lowest first: `info`, `low`, `medium`, `high`, `critical`.
  `block=<level>` blocks on findings at that level or worse; `block=never`
  only reports. **The default is `block=high`** (see "Decisions").
- `timeout` defaults to 600 seconds, at most a day.
- Rules are read from the branch the change goes into, never from the
  change, as for every other rule. A change that deletes its audits is
  still audited by them.
- What an audit runs comes from that branch too: its command runs in a
  copy of the target branch, so a change cannot rewrite the audit's
  script or anything it loads beside it. An audit's script is also a
  protected path, so landing a change to it needs a person. SourceControl
  reads the script's name from the command (`sh x.sh`, `/bin/sh x.sh`,
  `env python3.12 x.py`, `python -m pkg.mod`, `sh -c '...'`, `cd d && ...`).
  For `python -m pkg.mod` that includes `pkg/__init__`, and every form
  Python would load in the script's place: a compiled `.pyc`, an
  extension module (`.so`, `.pyd`), a package's `__init__` or `__main__`,
  and the copies in `__pycache__`, which Python can run without the source.
  `python -m` also puts the command's directory first before Python loads
  its own helpers, so a file there named like a standard-library module
  (`types.py`, `importlib/`) is protected too. The list is the union of
  `sys.stdlib_module_names` for Python 3.11 to 3.13; a newer Python needs
  it regenerated (`crates/sc/src/python_stdlib.rs`). A Python script, however
  it is run (`python tools/runner.py`, `./tools/runner.py`, `uv run
  tools/runner.py`, `pypy3 ...`, or `./tools/runner` with a Python
  shebang), gets its whole directory's Python files
  protected, since Python looks there first for every `import` the script
  makes. So does a script with another language's ending whose first line on
  that branch names Python (`./tools/run.sh`), unless the script is private.
  That is asked of each branch's own scripts, also where its rules are the same
  as `main`'s, and a line that does not say (`env -S ${X}`) counts as Python's.
  `python tools/audit` runs a folder's `__main__.py`, and that folder is
  protected in the same way. A launcher (`uv run`, `uvx`, `pipx run`, `poetry run`) is read
  through, and its config and lock files are protected. Under `python -m`, only standard-library
  names are protected beside the module, not the module's other imports.
  Of `python -c 'import tools.runner'` the modules that the code imports are
  protected, and the Python files beside the command. The code itself is only
  searched for names, so not what those modules import from folders below, a
  name that the code puts together while it runs, or a file that it opens and
  runs some other way. Run an audit script by path to cover its helpers too.
  As a second guard, every audit runs with `PYTHONSAFEPATH=1` and without
  `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP` or `PYTHONUSERBASE`, so
  Python 3.11 and later never looks in the script's own directory or the
  current directory before the standard library. A `python -m name` audit
  run from its own directory then no longer finds `name`, exits 1 with no
  finding and blocks as a broken audit: run audit scripts by path. A
  script that imports a helper of its own from beside it must add its
  directory itself (`sys.path.insert(0, os.path.dirname(__file__))`); the
  files there are protected as above. An older Python ignores the setting, and
  so does one that is started with `-E`: there that protection is all there is.
  Where the command changes directory, the script is protected in every
  directory it could run in; where that place cannot be worked out (`cd
  $DIR`, `cd ~/x`, a loop, a script run in the same shell such as
  `. env.sh`, `call setup.bat` or `./setup`, a script given to a program
  it does not know or to another script such as `find -execdir` or
  `bash each.sh ./a.sh`, `BASH_ENV=env.sh`, `PYTHONPATH=src`), it is protected wherever a
  file of that name sits. A script reached some way the command does not name is not
  protected, so name it plainly.

## Built-ins
| Name | Kind | Finds |
|------|------|-------|
| `builtin:secrets` | audit | The secret scanner over every public file the change adds or edits: tokens and keys (`high`), server addresses (`medium`), files it could not scan (`low`). Never quotes the value. |
| `builtin:risky-code` | audit | On lines the change adds, binary or not, however long: TLS checks switched off, piping a download into a shell, shell and `eval` of strings, unsafe deserialisation (`high`); SQL built from strings, `unsafe`, world-writable files (`medium`); listening on every interface, MD5 and SHA-1 (`low`). One level lower in test files. |
| `builtin:mutants` | red team | Breaks the code the change adds, one small edit at a time (`==` to `!=`, `<` to `>=`, `&&` to `||`, `+` to `-`, `true` to `false`), and runs the branch's `check` lines on each. An edit every check still passes is a `medium` finding: a bug the tests would let through. See below. |

### The mutation red team
```text
check   test     cargo test
audit   mutants  block=medium timeout=1800  builtin:mutants
```
- It needs `check` lines, and the checks must pass on the change first
  (otherwise one `high` finding, `mutants:checks-fail`, and nothing more).
- It edits only lines the change adds, in code files, never test code (under a
  `tests`-like directory or named like a test), check settings, check
  scripts or held-out tests. Each file is read with a real parser
  ([tree-sitter](https://tree-sitter.github.io/) grammars for Rust,
  Python, C, Java, JavaScript/JSX and TypeScript/TSX), and only an
  operator or `true`/`false` token that the parser reports is edited.
  So nothing inside a comment, string, template, JSX text or type
  (`type On = true`, `Map< K, V >`) is ever touched, and code is found
  wherever it sits on its line. Code
  files in any other language (Go, C++, Ruby, PHP, Kotlin, shell and
  about 90 more types) are not edited and are listed in one `low`
  `mutants:unsupported` finding, and any other changed file (prose,
  data, an unknown type, no type) is named in an `info`
  `mutants:not-code` finding, so nothing is passed over in silence; so is a `.h` header the C parser rejects, since it may be
  C++. Any other file the parser finds an error in is a `medium`
  `mutants:not-checked` finding, not skipped in silence. Python's
  `True`, `False`, `and` and `or` are not edited; only the spellings
  listed above are. A `true`/`false` under any type node is skipped,
  which also skips some real code (Rust `g::<true>()`, `true as u8`):
  fewer mutants there, never a wrong one. Operators inside Rust macro
  arguments and C `#define` bodies are not edited, and JS `===`/`!==`
  are not on the list.
  Changed code files it treats as tests are listed in an `info` finding;
  a code file too large or unreadable to edit is a finding, not skipped.
- At most 30 edits per run: one per added line before a second on any
  line, lines spread over each file, files taken in turn, so one file
  cannot take every pick. A file with lines left untried gets a `low`
  `mutants:not-sampled` finding.
- The change as it is, and then each edit, runs in a new copy of the
  change with held-out tests from the target branch, so nothing one run
  leaves behind decides the next. `HOME` and the temp directory point
  into a private directory. The checks are the change's own code, run as
  you, as in `sc verify`: not in a sandbox, but [in the
  queue](queue.md#the-sandbox) it is.
- An edit whose checks run three times longer than the change's, plus 5
  seconds, is stopped and counts as caught (an endless loop is a bug the
  tests found). An edit cut short by the audit's own `timeout`, before
  its own limit, is not run, never caught. Edits left when `timeout` runs out are a `medium`
  `mutants:not-run` finding; edits that could not run are `high`; when no
  edit ran at all the audit fails (`critical`). Raise `timeout` for big
  changes.
- The result ends with an `info` score: how many edits the checks caught.
- Survivors are `medium`, below the default block level: weak tests are
  worth knowing, not usually worth stopping a change for. Set
  `block=medium` to require tests that catch every edit.
- Limits: a test suite that fails whenever any source file changes (by
  comparing hashes, say) catches every edit and so scores perfectly. It
  measures the tests, it does not prove them. The change's own copy of a
  check script runs (RT MU-2), and on Unix a process the checks start in a
  new session can outlive the audit (RT MU-10).

## Write your own
Any command run through the system shell, from a clean copy of the target
branch outside the working tree, with every `SC_` setting (vault, keys)
removed. The change is a second clean copy. Both copies are new for each
audit and readable only by the user who runs it, so one audit cannot
change what the next reads. It is given:

| Variable | Holds |
|----------|-------|
| `SC_AUDIT_DIR` | The clean copy of the change. Read it as data. A red team that runs the change's code (its tests, say) runs it there, as hostile code |
| `SC_AUDIT_CHANGED` | A file: one `added`, `modified`, `deleted` or `reclassified`, a tab, then a path, per line |
| `SC_AUDIT_FINDINGS` | A file to append findings to, one JSON object per line |
| `SC_AUDIT_COMMIT`, `SC_AUDIT_INTO`, `SC_AUDIT_BASE` | The commit, the target branch, where the change started (empty if unrelated) |

A finding: `{"severity":"high","rule":"sql-injection","message":"...","path":"src/db.rs","line":12}`.
`severity` and `rule` are required. Exit 0 when clean, 1 when it found
something. An example: [audits/debug-leftovers.sh](audits/debug-leftovers.sh).

**It fails closed.** Any other exit, a crash, a timeout, exit 1 with no
finding written, an unreadable line, over 1,000 findings or over 1 MiB of
them, or the findings file replaced by anything but a plain file: each is
a `critical` finding, so it blocks at every level but `block=never`. An
audit that cannot say "clean" never counts as clean. On Unix everything
the audit started is stopped when it ends, before its findings are read.

## Run them
| When | How | Status |
|------|-----|--------|
| On demand | `sc audits [REV] --into main [--only NAME] [--json]`. Exit 1 when a finding reaches its audit's block level. | Built |
| In CI or on a schedule | The same command from CI or a scheduler. SourceControl has no server yet, so it schedules nothing itself. | Built |
| On landing | `sc verify` also runs the audits and keeps a summary in the (signed) check record; a merge into a protected branch with blocking findings needs a person's approval, like a protected path. | Built |

`sc audits` stores nothing. Its JSON lists each audit's findings, whether
it completed, how long it took, and how many findings block.

### On landing
Where the target branch's rules name audits, `sc verify` runs them on the
same clean copy and base as `sc audits`, prints every finding, exits 1
when one blocks, and stores a **format 2** check record. For each audit
the record keeps its name and command, whether it completed, how many
findings it had at each severity (no hash: one would let a reader confirm
a guess at a private finding). Then:
- A merge into a protected branch needs a record whose audits are
  exactly the ones the rules name (same names and commands, same order).
  A record without them, or for other audits, is not accepted, so a
  change cannot land on a record made before an audit was added.
- What blocks is decided at merge time from the counts and the rules'
  current `block=` level. Blocking findings put `audit <name>` on the
  list of things a person must approve (`sc approve`), with the same
  number of approvers and freeze rules as a protected path. Only
  approvals given at or after the record was made count for them, so an
  approval given before anyone saw the findings does not cover them.
- When a commit has several accepted records, the newest by its own
  signed time decides (the stricter on a tie), not its place in the file.
- A record with audits must be format 2, whose signature covers them, and
  counts far beyond what an audit reports are refused.
- Rules with audits and no `check` lines also need a record.
- A merge where both sides brought changes runs the checks on the
  merged result. On a protected branch with audits it also runs them on
  what the conflict resolution wrote: the paths that end up different
  from both sides, where only lines neither side had count as new. A
  blocking finding there refuses the commit instead of waiting for an
  approval. Resolve the conflict on the branch, verify it and get it
  approved there. `builtin:secrets` reads whole files, so a finding
  already in a side's half of a conflicted file is read again.
- A merge commit already on the target is its own merge base. `sc verify`
  of it (and `sc audits`) audits the same thing: the paths its
  resolution wrote, against both parents. So a resolution made on an
  unprotected branch and moved onto a protected one by hand, or pushed
  from a client that skips these checks, still gets its findings
  recorded. Those lines exist only in the merge commit, so `sc evidence`
  (which a remote uses to judge a push) wants a person's approval of the
  merge commit itself, given after them: an approval of the side branch
  does not cover them.
- Lines the side branch brought are audited only by the side branch's
  own record, so when the merged result differs from the side branch,
  `sc evidence` wants that record (passing or not: its tests may only
  pass once merged) and counts its blocking findings. With none it asks
  for `sc verify <side branch> --into <branch>`. Any other commit already
  on the target is audited against where it landed (its first parent, or
  its merge base with the branch before the merge that brought it in),
  not against itself, so verifying it late still sees its lines.
- A record keeps where its audits started (`base`). Where the rules name
  audits, a record counts only if that is where the change starts on the
  branch now, or earlier: audits see only lines after their base, so a
  record made while the branch pointed elsewhere (a hand edit, another
  clone) is not used, and `sc verify` must run again.
- The merge commit's own record is not accepted where the rules name
  audits, so `sc evidence` asks for an `sc verify` of the merge commit.
- Format 1 records (no audits) keep their old signed bytes, so records
  signed before this still hold where rules name no audits.

## Results: what is kept and what is not
- Findings keep severity, rule, path, line and message. Audit text is
  untrusted, so control characters are stripped and lengths capped.
- What an audit prints can quote private files, so it is shown to whoever
  ran it (its last 2,000 characters, on failure, each line marked `|` so
  it cannot pass for SourceControl's own) and never stored.
- The check record keeps counts by severity, never the findings or a
  hash of them: a finding's path or message can name a private
  file. The audit's command is the rules' own text and is kept.
- Without the vault, private files are left out of the copy and of the
  change list, and counted (`private_skipped`).

## Safety, honestly
- An audit is code from the protected branch's rules, so it is trusted as
  much as a check is: only a person can change it.
- It runs outside the working tree, with no `SC_` settings, no standard
  input, a time limit and capped output.
- **Sandboxed in the queue only** ([queue.md](queue.md#the-sandbox)), on
  Linux: there it writes in its copies and its findings file and nowhere else.
  Started by `sc audits`, `sc verify` or `sc merge`, an audit can reach the
  network and the files of the user who runs it. What it leaves running is
  stopped when it ends (on Windows with a job object, on Unix with its process
  group, which a process can leave). Put code you do not trust in the queue, or
  run its audits in a container or VM.
- The secret audit and the risky-code audit are patterns: they miss what
  has no recognisable shape. A clean result is not proof. The secret audit
  reads files of any size and names the first 1,000 findings of each
  severity in one (`secret:more` counts the rest). The risky-code audit does
  not read one over 8 MiB and says so in a finding.

## AgentEvals
`sc audits --json` is the plug-in point. AgentEvals can run it on agents'
work to count defects per agent, and can test this feature itself as part
of its SourceControl system evals. Neither is built here.

## Decisions
- **Findings at `high` or worse block by default** (`block=high` when a
  rule says nothing). Default chosen as the safer one; a project can set
  `block=never` per audit. On landing a blocking finding needs a
  person's signed approval rather than stopping the change for good.
  TODO(lead): keep blocking as the default, or report only?
- Older `sc` versions do not know `audit` lines and refuse a rules file
  that has them. Upgrade `sc` before adding audits.
