# Small findings about rules, private files and sign-ins

2026-12-26. Covers what earlier reviews had listed and left: `gov.rs`,
`pattern.rs`, `repo.rs`, `repo/unseen.rs`, `repo/git.rs`, `github/fetch.rs`,
`github.rs`, `hosts.rs`, `env.rs`, `config.rs`, `net.rs` and `running.rs`.
Threats T130, T177 and T195, and docs/private-files.md. Written by the session
that built it. The red team is another session's.

| Question | |
|---|---|
| Only the libraries of crypto.md, keys, nonces, sealed objects | n/a: none is used or changed |
| Every read of untrusted input has a cap before it takes room | Yes: the first line of a script is read from an object that is in memory already, and a rule is no longer than its file |
| No `unwrap` or `expect` on untrusted input | Yes |
| Secrets | New files with a sign-in or a project's secrets are made for one person on Windows too. An older one that others could read is closed when it is read, and the person is told to replace what is in it; one that cannot be closed is not used |
| Nothing private in a public view | Unchanged: a rule that means more now can only make more paths protected |
| New dependencies | None |
| Each threat marked mitigated has a test | Yes, named in its row |

## Decided on the way
- **A rule in a form no path has** (`protect ./build`, `protect a\b`) was refused
  when it was written, but one that was committed before that bound nothing. It
  binds what it plainly means now. `..` still means nothing.
- **A note that private files never came, deleted by somebody:** the list that
  is left counts only when files came with it. So the next commit of a person
  with the key brings the files back, where it deleted them.
- **Names in tests:** `SC_TEST_NAMES` is read only by builds with
  `debug_assertions`. A release build does not have the word in it.

- **After the red team:** two branches with the same rules file can have
  different scripts, so the same text is no longer taken for the same rules
  (landing and `sc evidence`). `env -Spython3`, `--split-string=python3` and
  quotes in a first line are read as `env` reads them. Loading the rules reads
  only the folders that lead to a script: `sc evidence` over 51 commits of 4,000
  files took 1,700 ms before that and takes 220 ms (240 ms on `main`; debug
  builds, same machine).

## Not covered
- A test that is weakened in a source file is a warning, as before
  ([integrity.md](../../integrity.md)): blocking it only when its name changes
  too would stop nobody.
- Code that Python reads from its input or from a variable is not looked into.
- Lists of private files that an older `sc` kept say that the files came.
- macOS.
