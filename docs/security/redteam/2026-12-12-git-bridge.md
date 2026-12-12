# Red team, stage 5: Git bridge

Scope: `sc git import` / `sc git export` on `claude/project-thread-cxf2jk`:
`crates/sc/src/repo/git.rs`, its CLI wiring (`GitCmd` in `cli_repo.rs`),
`docs/git-bridge.md`, `crates/sc/tests/git_bridge.rs`. Threats T100 to T104.
Tests: `crates/sc/tests/redteam_git.rs`. Each test asserts the secure
behaviour. Confirmed findings are `#[ignore = "RG-n: open"]` so the suite
stays green; `cargo test -p sc --test redteam_git -- --ignored` shows them
fail (9 failed). `cargo test -p sc --test redteam_git`: 7 passed, 9 ignored.
Platform: Linux cloud container, git 2.43.0. The red team fixed nothing; the
build stage fixed every finding afterwards ("Fixes" below).

Severity follows the role brief: critical = plaintext or key exposure, or
silent data loss. Code run on the host by a hostile repository counts as
critical when the input is one the bridge is meant to accept from strangers
(import), because that code can read keys.

## CONFIRMED

| # | Sev | Threat | Finding | Test | Suggested fix |
|---|-----|--------|---------|------|---------------|
| RG-1 | Critical | T104 | A Git repository configured as a partial clone (`extensions.partialClone`, `remote.origin.promisor`) with a tree naming a missing blob makes the import's `cat-file --batch` lazily fetch it, which runs the repository's own `core.sshCommand`. The config is local, so it arrives with any copied or archived `.git` directory. T104 says the repository's config runs no code; only `core.fsmonitor` is overridden. | `rg_1_partial_clone_lazy_fetch_runs_core_ssh_command` | On every `git` call set `GIT_NO_LAZY_FETCH=1` (git 2.45+) **and** `-c protocol.allow=never` (works on 2.43: verified it blocks both RG-1 and RG-2). Better still, refuse a source whose `extensions.partialClone` is set, read with `git config --get` before anything else. |
| RG-2 | Critical | T104 | Same lazy fetch over a `file://` remote runs the repository's `remote.origin.uploadpack` program. | `rg_2_partial_clone_lazy_fetch_runs_uploadpack` | As RG-1. |
| RG-3 | High | T104 | `git fast-import` runs the target repository's `reference-transaction` hook (and follows its `core.hooksPath`) when the export moves a branch. The module docs and git-bridge.md say "only plumbing that runs no hooks". Exporting back into the repository just imported (the round trip the tests use) runs whatever hooks it carries. | `rg_3_export_runs_reference_transaction_hook_of_target` | Pass `-c core.hooksPath=<empty scratch dir>` (or `/dev/null` on Unix, `NUL` on Windows) on every call; add a test per platform. Correct the docs and T104. |
| RG-4 | High | T100 | A `.sc-visibility` anywhere in the Git history replaces the importer's rules for that commit. Importer has `private secret/**`; a Git commit holding `public **` makes `secret/plot.txt` public: name and contents written to `.sc/objects`, with no warning in the result. Anyone who could commit to the Git repository (any branch, any time) decides what becomes public. Also: the objects are written **before** the checkout then refuses (".sc-visibility is not tracked here"), so even the refused import leaves the plaintext in public objects (see RG-9). | `rg_4_git_history_policy_overrides_the_importers_private_rule` | Classify every file by both policies and take the stricter class (never > private > public); or refuse when a commit's own policy makes public a path the importing repository's policy keeps private, naming the commit, and require a confirmation flag (like `exposed` for policy changes). List in the result every commit classified by its own policy. |
| RG-5 | Medium | T104 | Export to a directory that is not a Git repository but is inside one: `rev-parse --git-dir` walks up, so `is_git` is true and fast-import writes the branches into the enclosing repository (here, new `refs/heads/only-here` in the parent). Likely during migration, when the SourceControl tree sits in or next to a Git checkout. | `rg_5_export_into_subdir_of_a_git_checkout_writes_the_parent_repo` | Run git with `GIT_CEILING_DIRECTORIES` set to the parent of `dst` (it is removed with the other `GIT_*` today), or compare `rev-parse --absolute-git-dir` with `dst` / `dst/.git` and refuse otherwise. |
| RG-6 | Low | T100 | Same discovery on import: a path that is not a repository imports the enclosing one. Wrong history imported, not a leak by itself. | `rg_6_import_from_subdir_of_a_git_checkout_reads_the_parent_repo` | As RG-5 for `src`. |
| RG-7 | Medium | T100 class (history integrity) | Re-import trusts the Git id that any commit here claims in its `git` field. A forged commit (any client or remote that can add one, for example through `sc pull`) claiming to be Git commit X is taken as X: the import counts X as known, and the branch is moved to the forged contents while the report says Git's branch was imported. Children of X imported later are grafted onto the forgery. | `rg_7_crafted_origin_sha_hijacks_the_reimport` | Keep the Git-to-SourceControl map in local state written only by `import_git` (like the manifest cache), not from commit contents; or, for each "known" commit, re-derive the tree from Git (or its tree hash) and compare before trusting it. At minimum, ignore origins on commits not reachable from a branch the import itself moved. |
| RG-8 | Low | — | Export into an existing non-empty folder that is not a Git repository runs `git init --bare` in it: Git's files are mixed with the folder's, an existing `config` file becomes Git's config (its contents are then read as Git config, which with RG-3 includes `core.hooksPath`). | `rg_8_export_into_a_non_empty_plain_directory_is_not_refused` | Refuse a non-empty `dst` that is not a Git repository. |
| RG-9 | Low | T101 doc | git-bridge.md says a secret is "caught before anything is written". Objects are flushed every 4,096 objects, so a secret in a late commit leaves 4,096 earlier objects on disk (public, scanned, unreachable). RG-4 shows the stronger form: the checkout refusal comes after the final flush, so a refused import leaves every object it made. `refs.head` may also already be rewritten (`write_refs` runs before the checkout). | `rg_9_refused_import_leaves_flushed_objects_behind` | Either fix the wording ("nothing is moved; unreachable objects may stay, `sc fsck` lists them"), or write into a staging directory and move objects in only after every check, including the checkout check, has passed. Do the checkout pre-check before writing objects. |

## REFUTED

| Attack | Why it failed | Test |
|--------|---------------|------|
| Duplicate names in one Git tree (`hash-object -t tree --literally`) | `check_checkout_paths` folds names and refuses the second one. | `rg_10_duplicate_names_in_a_tree_are_refused` |
| Name with a newline; mode `100600`; tree entry (`40000`) pointing at a blob | Control characters refused by `check_stored_path`; unknown mode refused; `cat-file` kind check refuses the blob. | `rg_11_hostile_names_and_modes` |
| `"` in a path breaks the fast-import quoting | Escaped by `quote`; the file comes out under its own name. `:` is refused in stored paths, so a `:mark` cannot be spelled. | `rg_11_hostile_names_and_modes` |
| `.sc-visibility` as a symlink or a directory | Symlink is skipped and the importer's policy applies (private file still needs the vault); a directory clashes with the added policy file and is refused. | `rg_12_policy_as_symlink_or_directory` |
| Source repository config and hooks: `core.fsmonitor`, `core.sshCommand`, `core.pager`, `pager.cat-file`, `core.alternateRefsCommand`, `uploadpack.packObjectsHook`, smudge/process filters with `.gitattributes`, `reference-transaction`/`post-checkout`/`post-index-change` hooks | None run for the read-only plumbing on a complete repository (`cat-file --batch` applies no filters; no refs move in the source). Partial clones are RG-1/RG-2. | `rg_13_repo_config_and_hooks_do_not_run_on_import` |
| Forged origin fields: author line with `\nreset refs/heads/evil`, committer with `\r`, `exec` and `policy_added` naming a private path | `valid_ident` fails and the line is rebuilt; `exec` only sets modes on paths already in the public snapshot; `policy_added` can only remove `.sc-visibility`. No extra ref, no private name or content in Git. | `rg_14_crafted_origin_fields_cannot_inject_or_leak` |
| Re-import overwrites an untracked file | `checkout` refuses an untracked file in the way unless identical. | `rg_15_reimport_does_not_overwrite_untracked_files` |
| Deep tree nesting as a stack overflow | `MAX_DEPTH` (128) refuses it. | `rg_16_deep_nesting_is_refused` |
| Scanner evasion through the per-blob cache | Cache key ignores path and policy, but `check_file`'s verdict on a public file depends only on the bytes, so caching by blob is sound. (Reading only.) | — |
| Message injection | Messages go as `data <len>` with the byte length. (Existing `t103` test.) | — |

## OPEN

| Item | Note |
|------|------|
| Caller's `GIT_*` environment | Removal loop read and correct; not tested because changing the test process's environment races other tests. Note that removing `GIT_CEILING_DIRECTORIES` makes RG-5/RG-6 possible. |
| `safe.directory` / repository owned by another user | Git's own refusal applies; could not test as root in the container. |
| Windows: `git` resolution and `core.hooksPath` spelling | Not tested on Windows. |
| Identity lines Git rejects (19-digit time, odd zones) | `valid_ident` accepts some lines `fast-import` may reject; that aborts the export (denial, not injection). Not tested. |
| Conflicting Git headers (two `tree` lines) | The parser keeps the last; Git uses the first. Changes what is imported versus what Git shows, not a leak. Not tested. |

## Model-level comments

- T104 lists the mitigations as "plumbing that runs no hooks" and
  "`core.fsmonitor` is off". Two classes are missing: lazy fetch in partial
  clones (RG-1/2) and the `reference-transaction` hook, which every ref update
  fires, including fast-import's (RG-3). A safer rule: assume any `git` call
  can run repository config; pass `-c core.hooksPath=<empty>`,
  `-c protocol.allow=never`, `GIT_NO_LAZY_FETCH=1` on every call and test them.
- T100 assumes "classified by the `.sc-visibility` in its own tree" is safe.
  In SourceControl a policy change is a reviewed, protected act; in Git it is
  any commit by anyone. The importer's own rules should be a floor (RG-4).
- The bridge treats a commit's `git` origin as a trusted fact. Commit contents
  are attacker-writable wherever commits travel (RG-7).

## Fixes (build stage, same PR)

Every CONFIRMED finding is fixed; its test now asserts the secure behaviour
and runs in `cargo xtask check` (`#[ignore]` removed). 16 of 16 pass.

| # | Fix |
|---|-----|
| RG-1, RG-2 | Every git call: `-c protocol.allow=never`, `GIT_NO_LAZY_FETCH=1`, `GIT_PROTOCOL_FROM_USER=0`. A missing object in a partial clone is now an error, not a fetch. |
| RG-3 | Every git call: `core.hooksPath` is an empty directory made once per process with a random name. |
| RG-4 | Each file gets the stricter class of the importer's policy and the commit's own. The import is also two passes now, so a refusal writes nothing. |
| RG-5, RG-6 | `GIT_CEILING_DIRECTORIES` is the parent of the given folder, so Git never searches above it. |
| RG-7 | Before a re-import builds on a commit found through its origin, that commit is checked against Git: parents, message, author, committer, executable list and the contents of every file it holds (public, and private when the vault is open). Independent of the current policy, so a policy change does not break re-imports (`git_bridge::import_again_after_a_policy_change_*`). New threat T105. |
| RG-8 | Export refuses a non-empty folder that is not a Git repository. |
| RG-9 | Two passes: the check pass writes nothing. A checkout refusal after the store pass can still leave checked objects unreferenced; the docs say so. |
| OPEN: two `tree` headers | The parser now keeps the first, as Git does. |
| OPEN: identity lines Git rejects | `valid_ident` caps the time at 12 digits; a line Git still rejects aborts the export with nothing changed (denial only). |

Still OPEN: Windows (`core.hooksPath` spelling, `git` resolution) is not
tested; CI runs on Linux only. `safe.directory` is Git's own refusal.
