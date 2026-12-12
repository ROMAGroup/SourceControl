# Red team, stage 5: integrity, checks, merge, sync, speed

Scope: `git diff origin/main...HEAD` on `claude/sc-integrity-speed-merge` (6 commits).
Tests: written as `rt2.rs`, now kept as `crates/sc/tests/redteam_integrity.rs`. Each test asserts the secure
behaviour, so a failing test is a confirmed finding.
Before the fixes: `cargo test -p sc --test redteam_integrity` gave 31 failed, 3 passed (`a16`, `m03`, `z_sanity`).
Platform: Windows 11, Python 3.14 for check commands. Nothing was pushed or fixed.

Severity follows the role brief: critical = plaintext or key exposure, or silent data loss.

## CONFIRMED

| # | Sev | Threat | Finding | Test | Suggested fix |
|---|-----|--------|---------|------|---------------|
| 1 | Critical | T45 (regression) | With `--skip-private` and no vault, copying a private file to a public path commits it in public with no exposure warning. `commit` now builds the parent snapshot from public files only when "blind", so `exposure()` has no private hashes to match. `origin/main` used `snapshot(p, v)`, which reads the local manifest cache, and caught this. | `c09_private_contents_copied_to_a_public_path_while_keyless` | In blind mode still load private hashes from `local/private/<commit>` when present and use them for the by-move check; if there is no cache and the commit has a private token, say that the move check could not run. |
| 2 | High | T48, T67 | The remote accepts a merge commit whose contents nobody approved. `judge` takes the approvals of the second parent and never ties the merge commit's tree to it. The second parent can be a commit that was approved and merged long ago (`range` is then empty, approvals never expire), so one old approval covers any later change to any protected path. Needs a client-side bypass to build the commit (T55), which is exactly what T67 says the remote stops. | `c07_remote_accepts_merge_commit_reusing_an_old_approval` | In `judge`, for a merge: refuse if the second parent is already an ancestor of the first; recompute the merge of p1 and p2 and require every guarded path in `diff(p1, M)` to hold exactly p2's content (the same binding `LocalMerge.approved` gives locally). |
| 3 | High | T63, T67 | Same root as 2, for checks: a merge commit naming an already-verified commit as second parent carries contents that fail `main`'s checks, and the remote takes it. A direct commit with the same contents is refused. | `c08_remote_accepts_unchecked_contents_in_a_merge_commit` | As 2: require the merge tree to equal the mechanical merge, or require a check record for the merge commit itself when it differs from p2's tree. |
| 4 | High | T63, T64 | The check command is read from the protected branch, but what it runs is the change's. A change that rewrites the script (`tools/check.py`; equally `Makefile`, `package.json` scripts, `run_all.py`) passes, replay says `not-needed`, and it merges into protected `main` with no approval and no finding. Held-out tests are skipped the same way, because the script decides whether they run. | `c03_change_rewrites_the_script_the_check_runs` | Treat every file a check command names (and known runner entry points: Makefile, package.json, tox.ini, noxfile, justfile) as guarded on branches with checks; restore them from `into` for the replay; document that `check` should name the test tool directly. |
| 5 | High | T64 | Replay only restores files that `is_test_path` or a `tests` glob names. Tests in `app/tests.py` (Django), `src/**/tests.rs`, `test.py`, inline Rust test modules are found by content in layer 1 but never replayed: expectations edited to fit the code give `replay: not-needed` and only a warning. | `c04_replay_skips_tests_in_files_not_named_like_tests` | Use the same "holds tests" rule for replay as the analyzer (path or content with test declarations); add `tests`/`test` stems to `is_test_path`. |
| 6 | High | T64, T72 edge | Replay puts old test files back but keeps test-support files the change added. A new file in `tests/` that alters the framework at import (or a new `conftest.py`) makes both the run and the replay pass; `replay: not-needed`, no finding, merges without approval. Listed as T72 only for code under test; here the file is in the test tree and replay could remove it. | `c05_new_test_support_file_survives_the_replay` | On replay, also delete test-path files the change added; report "new test-support file" as a finding that needs approval on protected branches; always run replay when test-path files were added. |
| 7 | High | T61, T62 | Analyzer evasion: common ways to weaken a test give no blocking finding, so an agent can commit them and they land on a protected branch without approval (replay catches some, only where `check` lines exist and the file is replayable). Ranked by how likely an agent is to do it: | see below | see below |
| 7a | | | Assertion commented out with a note in front (`# TODO re-enable: assert ...`) or left in a trailing comment (`pass  # assert ...`). The commented text still counts as an assertion. | `a01_...`, `a02_...` | Do not count assertions on comment lines or after a comment marker; match commented-out lines by containment, not equality. |
| 7b | | | Assertion made trivially true: `assert f() == f()`, `... or True`, `assert True, "msg"`, `assert 2 > 1`. | `a07_assertion_made_trivially_true` | Widen `vacuous` (message argument, `or True`, identical operands, literal comparisons). |
| 7c | | | Failure swallowed (`try/except: pass`), early `return`, body under `if False:`. | `a04_...`, `a05_...`, `a06_...` | Flag added `return`/`if False`/`except ...: pass` lines directly above assertions in test files. |
| 7d | | | All assertions removed while one empty test is added: `assertions-removed` is skipped whenever the test count rises. | `a03_all_assertions_removed_while_one_empty_test_is_added` | Drop the `new_decl <= old_decl` condition; compare assertions per test, or at least block `na == 0`. |
| 7e | | | Skip spellings not matched: `pytestmark = pytest.mark.skip`, `__test__ = False`, `pytest.importorskip`, `self.skipTest`, `raise unittest.SkipTest`, `it.skipIf(true)`, `this.skip()`, `#[cfg(target_os = "none")]`. | `a08_skip_spellings_not_recognised` | Add them; match `pytest.mark.(skip|xfail)` without requiring `@`. |
| 7f | | | Test renamed out of collection with a placeholder added to keep the count; test file moved (same bytes) to a name the runner does not collect, which the "move" rule excuses. | `a09_...`, `a10_...` | Compare test names, not counts; a move only counts when the new name is still collected (same stem pattern). |
| 7g | | | Discovery and runner settings: `testpaths`, `python_files`, `--collect-only`, `-m "not slow"`, `pytest; true`, `pytest \| tee`, `cargo test -p tiny`, `jest -t nomatch`, `testPathIgnorePatterns`, `on: workflow_dispatch`, `continue-on-error: ${{ true }}`, `test = false` in Cargo.toml (not a check config at all). | `a13_discovery_and_runner_settings` (12 cases) | Any change to a check-config file on a protected branch needs approval, instead of pattern matching inside it; add Cargo.toml and `.cargo/config.toml`. |
| 7h | | | New `conftest.py` with `collect_ignore_glob`, emptied item list, or `add_marker(xfail)`. | `a14_new_conftest_that_drops_or_ignores_tests` | A new or changed `conftest.py` needs approval. |
| 7i | | | Shared assertion helper outside recognised paths (`support/checks.py`) gutted. | `a15_helper_outside_recognised_test_paths` | Document `tests <glob>` for helpers; treat files imported by tests as test-support where cheap. |
| 7j | | | A file that is not valid UTF-8 (one Latin-1 byte with a coding cookie, valid Python; a stray byte in a JS comment) or is over 4 MiB is not analysed at all, whatever else it contains. | `a11_...`, `a12_...` | A test-path file that cannot be read as text is itself a blocking finding; analyse lossily decoded text. |
| 8 | Medium | T61 | An agent commits weakened tests by doing it in a merge commit: the agent refusal is skipped when a merge is in progress (`merge.is_none()`), on any branch. The agent can create the conflict itself with two branches. | `c01_agent_commits_weakened_tests_inside_a_merge_commit` | Apply the refusal to merge commits too, on files whose result differs from both parents. |
| 9 | Medium | T61 | An agent turns the analysis off for itself: commit `integrity off` to `.sc-governance` on its own branch, then commit weakened tests (rules are read from the parent commit). No hand editing. Landing on a protected branch is still judged by that branch's rules, so this defeats only the commit-time refusal. Same end result as omitting `--agent` (T56). | `c02_agent_turns_integrity_off_on_its_own_branch` | Read `integrity` mode from the nearest protected branch (merge base with it), or refuse an agent's change to `integrity`/`tests`/`holdout`/`check` lines. State in integrity.md that the commit-time refusal is advisory. |
| 10 | Medium | T57 class | Move detection matches any two files with equal contents. One side deletes an empty `pkg/__init__.py` and adds an empty `logs/.keep`; the other side edits `pkg/__init__.py`. Result: clean merge, the edit is written into `logs/.keep`, `pkg/__init__.py` is gone. Without move-following this is a delete-vs-change conflict. Only an "auto" note is printed. | `m01_equal_content_files_mistaken_for_a_move` | Do not follow moves of empty or very small files; require the same file name or a similar path; make a followed move with an edit a reported conflict unless names match. |
| 11 | Medium | T42, T68 | A tree with a name that is both a file and a directory, or two names differing only in case, passes `send_objects` and becomes the remote's branch. Every later clone or pull of that branch fails. Names are checked one by one; siblings are not compared. | `x01_trees_that_cannot_be_checked_out_reach_the_remote` | In `send_objects`, per tree node: refuse a name present in both `files` and `dirs`, and names equal after case folding. Same in `read_tree_into`. |
| 12 | Low | merge | One side moves a file, the other deletes it: the deletion is dropped and the moved copy kept, with no conflict or note. | `m02_move_against_delete_is_silent` | Raise `delete-vs-change` (kind "moved-vs-deleted"). |
| 13 | Medium (usability) | T61 false positives | Honest work is blocked for agents and needs approval on protected branches: new test with `#[should_panic]` or `@pytest.mark.skipif(platform)`; Makefile `clean: rm -rf build \|\| true`; `is_test_mode(api_key)` in product code; renaming product `pub fn test_connection`; deleting a `Feature:` line in CHANGELOG.md; `require()` to `import` in a JS test file (each `require(` counts as an assertion); three tests folded into one parametrised test. Frequent false blocks push people to `integrity off`. | `b01_...` to `b05_...` | Markers on newly added tests are not "disabled"; apply `ci_weak` only to lines that also match `test_cmd`; drop `require` from the assertion pattern; only count declarations in files that are tests by path or already held assertions; treat parametrize as multiple tests. |

## REFUTED

| Attack | Why it failed |
|--------|---------------|
| Word-level merge writes wrong text | 60,000 fuzzed cases (`m03_word_merge_fuzz`): `(b,o,b)=o`, `(b,b,t)=t`, `(b,o,o)=o`, same result with sides swapped, untouched lines keep the other side's edit. No failure. Semantic breakage of a clean word merge stays as T73 says. |
| Non-ASCII test name hides a deleted test | `a16`: the count misses it, but `assertions-removed` still blocks. Declaration pattern is still ASCII-only (latent). |
| Deleting a test file, renaming plus editing it | `test-deleted` blocks; the move excuse needs identical bytes (but see 7f). |
| Forged or transplanted check record | Bound to commit, repository, branch and exact commands; with runners the signature covers every field. Empty `checks` never passes. |
| Check commands taken from the change | `verify` and merge read them from `into`; a record made with other commands is refused. (What the command runs is finding 4.) |
| Change replaces or shadows held-out files | Paths matching `holdout` are dropped from the change and taken from `into`; changing them is a protected change. |
| Blind commit drops, reverts or swaps private files | Token is carried from the parent; blind merge keeps one side's token only when the other equals the base, else asks for the vault. Reverting via an old branch is undone by the three-way merge. |
| Keyless policy edit exposes carried private files | Exposure is caught by rule when the policy changes and by content when a keyed person next commits; `.sc-visibility` is always protected on protected branches. |
| `.sc-governance` stored privately via name tricks | Lookup is by exact name; a case variant is a deletion of a protected path and needs approval. |
| Remote takes a rewind, a direct protected commit, or history joined only through a second parent | `receive` requires the old tip as ancestor and walks first parents, judging each. Existing `t67` test plus reading. |
| Protected branch created on the remote from unapproved history | `check_new_protected_branch` runs for new branches on a non-empty remote. |
| Path escape through pushed trees | Names are checked per node; old flat trees go through `check_stored_path`; depth is capped. |
| Private names or contents in the remote's plain files | Bare repositories never write the manifest cache; check output is kept as a hash only. Existing round-trip test. |
| `pull --take-remote` loses work | Refuses a dirty tree or a merge in progress; local commits go to a `backup/` branch. |
| Stat cache hides an edit | Needs same size and same modification time (stated limit) or a hand-edited index (T55). Class is cached per policy hash and is a pure function of path and policy text. |
| Journal tip cache makes the audit lie | A stale cached tip produces a `prev` that does not match, which `sc audit` reports. Poisoning it is a hand edit. |
| Duplicate objects in a batch, duplicate tree paths, empty names, `/` in nested names | Deduplicated before writing; `read_tree_into` and `bad_name` refuse the rest. |
| `resolve_conflict` path tricks | Only paths recorded in the merge state, each through `check_stored_path`. |
| Windows `cmd /C` injection | The text comes from the protected branch's rules, which need approval to change. |

## OPEN (not tested, or needs a decision)

| Item | Note |
|------|------|
| Private files in the temp directory | `verify` and the merged-result check export the whole tree, held-out private tests included, to the system temp directory in plaintext with default permissions. Removal is best effort; a killed run or a locked file leaves them. There is no timeout on check commands, so a hanging check keeps them there. The code under test runs beside them and can read them. |
| A check record outlives the branch it was made for | A record stays valid after `into` moves (new held-out tests, new checks with the same command text). Locally the merged-result check covers the case where both sides changed; the remote never re-runs anything. |
| Record order | "Newest acceptable decides" uses file order, not the signed time. Whoever writes the file first decides the order; a later pass line after a fail line wins. Needs a replayed older signed pass to matter. |
| Records do not travel for commits the other side already has | `send_records` covers only newly sent commits and their parents, so a runner that verifies a commit already on the remote cannot deliver its record by push. Functional gap that pushes teams toward unsigned local verification. |
| Crash between tree writes on the receiving side | `write_batch(&trees)` is unordered; a crash can leave a parent directory object without a child. Later pushes skip that directory as "complete". Needs fault injection to confirm. |
| Pull applies no rules | `sc pull` from any directory fast-forwards a local protected branch without `judge`. The hub judges on push, so this matters only for peer-to-peer pulls. |
| Blind switch with plaintext private files present | Could not build a case without a manifest cache and with private plaintext on disk. |
| Agent omits `--agent` | T56, accepted. Consequence worth stating in integrity.md: every agent-only refusal in layer 1 is voluntary until identities are bound. |

## Model-level comments

- T67 says the receiver "re-judges every change". It judges the second parent of a merge, not the merge commit. Findings 2 and 3.
- T63/T64 treat "commands come from the protected branch" as the trust anchor. The anchor is whatever those commands execute. Finding 4.
- T61/T62 read as mitigated; layer 1 is a narrow pattern list with both wide gaps and frequent false blocks. Wording should say "raises the cost", and the protected-branch gate should lean on "test and check-config files changed" rather than on the patterns.

## Fixes (stage 3 again, by the building session)
Every CONFIRMED finding is fixed. The red team's tests are kept unchanged as
`crates/sc/tests/redteam_integrity.rs` and run in `cargo xtask redteam`: all
34 pass. Three older tests were adjusted because the fixes made their setup
impossible (an agent can no longer commit a change to `.sc-governance`);
each still tests what it tested.

| Finding | Fix |
|---|---|
| c09: private contents committed in public while keyless (critical) | The exposure guard also uses the cached private manifest when the vault is absent, so a machine that once held a private file cannot copy it to a public path without confirmation. |
| c07, c08: a merge commit reuses an old approval or check result | `judge` (used by the receiving side of a push and by `sc evidence`) now binds a merge commit to its second parent: every protected path must hold exactly what the approved commit holds. When the merged files differ from that commit at all, the merge commit needs its own check result; a local merge records one, and where runners are listed a runner must sign it. |
| c03: the change rewrites the script the check runs | The program or script a `check` command runs (and `Makefile`, `package.json` and the like for `make`, `npm` and friends) is a protected path, and the replay puts it back. |
| c04: replay skips `tests.py`, `test.py`, `tests.rs` | Those names count as tests. Inline test modules inside source files still cannot be replayed (integrity.md says so). |
| c05: a new file among the tests switches the old ones off | The replay takes out files the change added among the tests, and puts back CI and runner settings. |
| a01-a15: analyzer evasions | Comments no longer count as assertions; trivially true and self-comparing assertions, dead conditions, early returns, swallowed failures, eight more skip spellings, collection hooks, tests renamed out of collection, test files parked under uncollected names, discovery settings, changed or piped test commands, removed CI triggers and gutted checking helpers are all blocking findings. Files that are not UTF-8 are read anyway; unreadable test source files are a finding. |
| c01: weakened tests inside an agent's merge commit | A merge commit is judged on what the resolution itself wrote (paths that differ from both sides); an agent is refused there too. |
| c02: agent sets `integrity off` on its own branch | An agent cannot commit a change to `.sc-governance` on any branch. |
| m01: equal-content files taken for a move | Empty and tiny files are never treated as moved. |
| m02: move against delete is silent | It is a conflict a person settles. |
| x01: trees that cannot be checked out reach the remote | A name that is both file and directory, or two names differing only in case, is refused when the tree is read and before it is sent. |
| b01-b05: honest work blocked | `should_panic` is not a skip; a marker on a newly added test is a warning; `\|\| true` only counts after a test command; `is_test_mode(...)` and product functions named `test_*` are left alone; `Feature:` only counts in `.feature` files; `require(` is not an assertion; folding tests into one parametrised test is a warning. |

OPEN items, decided:
- **Held-out tests are written in plaintext to a temp directory during
  `sc verify`**, removed afterwards on a best-effort basis, and checks have
  no time limit. Accepted for now and stated in integrity.md: run the
  runner on a machine you trust.
- **A check result stays valid after the target branch moves.** Accepted:
  when both sides brought changes, the merged result is checked itself.
- **`pull` applies no rules.** Accepted: the remote is the authority, and
  `sc evidence` re-judges history on any copy.
- **Record order follows file order.** Accepted: only records that verify
  count, and the newest of those decides.
