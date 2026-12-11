# Red team, stage 5: history, governance, Windows vault retry (branch `claude/sourcecontrol-upgrade`, commit 37f6e91)

Scope: `repo.rs`, `gov.rs`, `merge.rs`, `cli_repo.rs`, `vault.rs` (retry_io, put_many, lock), `policy.rs`; threat rows T40–T56.
Platform: Windows 11 (build 26300), NTFS with 8.3 names on.

All tests are in a throwaway file in my copy, not pushed:
`rt-sc\crates\sc\tests\rt_history.rs`
Run it with: `cargo test -p sc --test rt_history`. Each test checks for the secure behaviour, so a test that fails today is a CONFIRMED finding.
Result today: 19 fail (CONFIRMED) and 3 pass (REFUTED). The existing `history` suite still passes (20/20).

## Model attacks (assumptions that do not hold)
- **"Governance is read from the protected branch."** This only holds when the rules can be read. `.sc-governance` is **private by default**, because no `public` rule matches it. Every test in history.rs uses `public **`, so they never cover this case. Code that reads governance without the vault falls back to "no rules" (RT-H1).
- **"Every stored path is checked before any write" (T42).** The check uses POSIX meaning. Windows changes names: it drops trailing dots and resolves 8.3 short names. A Linux or macOS client can make `.git.` with a normal `sc commit`, because the walk only skips the exact name `.git` (RT-H3, H3b, H3c, H4).
- **"Approval is bound to one exact commit" (T48).** True, but the content that lands is the merge result, and after a conflict the merge result is whatever the resolver types (RT-H2).
- **"Evidence re-checks everything."** A commit with no parent is classed "initial" and never checked. So a protected branch that was deleted with `undo` and then re-created shows `ok: true` (RT-H1).
- **Missing attacker: a cross-platform collaborator.** A path that is harmless on Linux becomes a different file on Windows.

## CONFIRMED (ranked)

| # | Severity | Attack | Test |
|---|----------|--------|------|
| RT-H13 | **Critical** (silent data loss) | A clean three-way merge corrupts ours' edit with 0 conflicts | `rt_h13_clean_merge_silently_corrupts_a_file`, `fuzz::identities` |
| RT-H3 | **Critical** (code execution on Windows) | Tree paths `.git./…` and `.sc./…` write into `.git/` and `.sc/` | `rt_h3_trailing_dot_writes_into_dot_git_and_dot_sc` |
| RT-H3b | **Critical** (same) | 8.3 short name `GIT~1/…` writes into `.git/` | `rt_h3b_short_name_writes_into_dot_git` |
| RT-H1 | **High** | `undo` fails open when governance is private (the default): a protected, held `main` is rewound or deleted, an unapproved protected commit then lands, and evidence says `ok: true` | `rt_h1_…`, `rt_h1b_…` + CLI below |
| RT-H2 | **High** | An approval of content A lets content B land, through conflict resolution | `rt_h2_conflict_resolution_replaces_approved_content` |
| RT-H5 | Medium-High | Creating a protected branch that does not exist yet is ungoverned | `rt_h5_new_protected_branch_from_unapproved_work` |
| RT-H3c | Medium | `Cargo.toml.` dodges `protect Cargo.toml` yet replaces it on disk on Windows | `rt_h3c_trailing_dot_file_dodges_protect_rule_and_wins_on_disk` |
| RT-H4 | Medium | A nested `x/.git/` (hostile config or hooks) is planted, and `walk` hides it from status | `rt_h4_nested_dot_git_is_planted_and_hidden` |
| RT-H14 | Medium | An agent passes `--allow-exposure` itself (T24 says a person confirms) | `rt_h14_agent_can_confirm_its_own_exposure` |
| RT-H11 | Medium (model gap) | Moving a private file to a public path publishes it with no confirmation | `rt_h11_move_private_file_to_public_path_needs_no_confirmation` |
| RT-H12c | Medium (data loss in the working tree) | Windows: a case-only rename on another platform deletes the file on switch | `rt_h12c_case_only_rename_deletes_the_file_on_switch` |
| RT-H6 | Medium-Low | A fast-forward skips agent-deny (and every commit rule) on unprotected branches | `rt_h6_fast_forward_skips_agent_deny` |
| RT-H9 | Medium-Low | A branch named like a commit-id prefix redirects `approve` (and `merge`/`show`) | `rt_h9_branch_named_like_commit_prefix_redirects_approval` |
| RT-H7 | Low-Medium (private name leak) | `exposed` records deleted private file names in a public commit object | `rt_h7_exposed_list_leaks_deleted_private_names` |
| RT-H12b | Low | Windows: case-colliding tree paths silently collapse into one file | `rt_h12b_case_collision_silently_loses_a_file` |
| RT-H10 | Low (design) | An approval is not bound to the target branch (or repository) | `rt_h10_approval_not_bound_to_target_branch` |
| RT-H8 | Low | A `freeze` on an unprotected branch is parsed and then silently ignored | `rt_h8_freeze_on_unprotected_branch_is_ignored` |

### RT-H13: merge3 silently corrupts a file (Critical)
- **Repro** (in a `public **` repo): the merge reports `merged` and has no conflict, but ours' lines come out reordered.
  ```rust
  put(&e, "list.txt", "b\na\nk1\nk2\nk3\n"); commit(&e, "1", person("p")).unwrap();
  e.repo.switch("feat", None, true, &person("p")).unwrap();
  put(&e, "list.txt", "b\na\nk1\nk2\nK3\n"); commit(&e, "theirs", person("p")).unwrap();
  e.repo.switch("main", None, false, &person("p")).unwrap();
  put(&e, "list.txt", "a\na\nb\nk1\nk2\nk3\n"); commit(&e, "ours", person("p")).unwrap();
  e.repo.merge("feat", &person("p"), None).unwrap();      // outcome "merged"
  // list.txt == "a\nb\na\nk1\nk2\nK3\n"; expected "a\na\nb\nk1\nk2\nK3\n"
  ```
  Even with theirs unchanged, `merge3("b\na\n", "a\na\nb\n", "b\na\n")` returns `"a\nb\na\n"`. The file-level shortcut hides that one case.
- **Root cause:** `similar` 2.7.0 Myers returns ops in a valid order but with wrong indices for this input: `(Delete,0..1,1..1) (Equal,1..2,0..1) (Insert,1..1,1..3)`. The Insert is reported at old index 1, but it should be at 2. `merge::hunks` trusts `old.start`. `Algorithm::Lcs` gives correct indices; Patience gives a different valid diff.
- **When it happens:** it needs repeated lines. A 20k-case fuzz with only unique lines (`fuzz::clean_merge_loses_nothing`) passes. Real code is full of repeated `}` and blank lines.
- **Fix:**
  - Rebuild positions from op lengths instead of trusting the reported indices (or switch algorithm).
  - Add a self-check: if applying each side's hunks to the base does not rebuild that side, report a conflict.
  - Keep `fuzz::identities` as a regression test.

### RT-H3 / H3b: hostile tree writes into `.git` and `.sc` on Windows (Critical)
- **What escaped:**
  - `.git./config` → `.git/config`
  - `.git./hooks/post-checkout` → `.git/hooks/post-checkout`
  - `GIT~1/config` → `.git/config` (8.3 names are on for C: here)
  - `.sc./evil` → `.sc/evil`
- **How:** each is a one-file forged tree reached with `switch`. A fast-forward `merge` uses the same `checkout`.
  ```rust
  forge_branch(&e, "evil", &[(".git./hooks/post-checkout", b"...")]);   // objects + ref, as a synced client would deliver
  e.repo.switch("evil", None, false, &person("p")).unwrap();            // Ok(()); file is now .git/hooks/post-checkout
  ```
- **Impact:** a Git hook runs on the next `git checkout` (Git for Windows needs no exec bit), which is code execution.
- **Limits:**
  - Only new files are created. The "untracked file in the way" guard stops overwriting existing ones, so an existing `.git/config` or `journal.jsonl` is refused.
  - Trailing *space* in a directory component was not normalised here (REFUTED).
- **Reachability:** a Linux or macOS client can commit `.git./hooks/x` with plain `sc commit`, because `walk` only skips the exact name `.git`.
- **Fix:** follow Git's NTFS rules (`verify_path` / `core.protectNTFS`) in `check_stored_path`, on every platform:
  - refuse any component ending in `.` or ` `;
  - refuse 8.3 aliases (`GIT~<digit>`, and the `.sc` short name, which is hash-based (`SC0038~1` here), so refuse any `~<digit>` component);
  - refuse `.git` and `.sc` in **any** component, with a case-insensitive comparison after stripping trailing dots and spaces (this also covers RT-H4);
  - consider refusing NTFS reserved names.

### RT-H1: undo fails open on private governance; protected, held main deleted and re-created (High)
- **Cause:** `undo` calls `governance_at(current, None).unwrap_or_default()`.
  - With `.sc-governance` private (the default), `snapshot` comes from the local cache, the governance entry is private, and there is no vault. That gives `NeedVault`, which becomes empty rules.
  - So `branch main` and `hold` are both ignored.
  - Undoing the first commit deletes `main`.
  - The next commit has `parent == None`, so `enforce_commit_rules` returns early and no rule applies.
  - `evidence` classes it "initial" and reports `ok: true`.
- **CLI repro** (fake keys; vault configured):
  ```sh
  sc key new vault.key; export SC_VAULT_DIR=$PWD/vault SC_VAULT_KEY_FILE=$PWD/vault.key; sc vault init --no-recovery
  mkdir w && cd w && sc init .
  printf 'public src/**\n' > .sc-visibility
  printf 'branch main\nprotect src/**\nhold\n%s\n' "$(sc approver keygen ../bob.akey --as bob | tail -1)" > .sc-governance
  mkdir src && echo v1 > src/a.rs && SC_PERSON=alice sc commit -m init
  echo v2 > src/b.rs && sc commit -m direct          # refused: main is protected (rules work with the vault)
  rm src/b.rs; unset SC_VAULT_DIR; sc undo           # exit 0: "now at no commits" (protected + hold ignored)
  export SC_VAULT_DIR=$PWD/../vault; echo BACKDOOR > src/b.rs
  SC_PERSON=mallory sc commit -m "after undo"        # exit 0: protected src/b.rs on main, no approval
  sc evidence --branch main                          # "ok": true, "violations": 0
  ```
  Rust tests: `rt_h1_undo_rewinds_protected_branch_when_governance_is_private`, `rt_h1b_undo_to_unborn_main_then_unapproved_protected_commit`.
- **Fix:**
  - `undo` takes the vault and fails closed on any governance error (no `unwrap_or_default`).
  - Never let `undo` delete a branch (`old == None`) that any rule names as protected.
  - Treat a parentless commit on a branch that already existed in the journal as needing approval.
  - `evidence` should flag journal `undo` entries on protected branches.
  - Consider making `.sc-governance` public, or always readable without the vault.

### RT-H2: conflict resolution swaps in unreviewed content under a valid approval (High)
- **Cause:** `merge.json` stores approved *paths*. `commit` lets any content at those paths through. An agent can force a conflict with a routine (unprotected) commit on `main`.
  ```rust
  // feat: net/a.rs = "benign fix", src/s.rs = "feat side"; bob approves tip
  // main: routine src/s.rs = "main side" (no approval needed) -> merge conflicts on src/s.rs
  put(&g.e, "net/a.rs", "MALICIOUS: never reviewed\n"); put(&g.e, "src/s.rs", "resolved\n");
  commit(&g.e, "resolve", agent("claude", "carol"))   // Ok: lands on protected main
  ```
- **Fix:**
  - Bind approvals in `merge.json` to `(path, theirs-entry)`.
  - On commit, each protected path must equal theirs' (or ours') entry, otherwise it needs a new approval of a commit holding that exact tree.
  - Also exclude the resolver from approvers.

### RT-H5: creating a protected branch is ungoverned (Medium-High)
- **Repro:** with `branch main release` and `release` not yet created, run `create_branch("release", Some("feat"))`, where feat holds an unapproved `net/a.rs` change. It succeeds.
- The rules for `release` are then read from feat's own (attacker-controlled) tip.
- Evidence does flag it (`violations=1`), so this is detected but not prevented.
- **Fix:** refuse to create a branch whose name a governance file (from the current branch or from any existing protected branch) lists as protected, unless it is created at a commit already on a protected branch.

### RT-H3c: trailing-dot file dodges a protect rule and wins on disk (Medium, Windows)
- **Repro:** the tree has `Cargo.toml` (the reviewed version) and `Cargo.toml.` (a backdoor).
  - `protection("Cargo.toml.")` is `None`, so it needs no approval.
  - On a switch from a branch without `Cargo.toml`, both pass the pre-check. `Cargo.toml.` sorts later, so it is written last and replaces `Cargo.toml` on disk.
- (`net./a.rs`-style directory variants sort first and are caught by the untracked guard: REFUTED.)
- **Fix:** the same as RT-H3.

### RT-H4: nested `.git` planted and hidden (Medium)
- **Repro:** a tree with `vendor/lib/.git/{HEAD,config}` is written. `walk` skips `.git` anywhere, so status never shows it.
- **Impact:** a later `git` command run inside `vendor/lib` uses the hostile config (`core.fsmonitor`).
- **Fix:** refuse `.git` in any component (see RT-H3).

### RT-H14: an agent confirms its own exposure (Medium)
- **Repro:** `commit(CommitOpts{ by: agent(..), allow_exposure: true, .. })` publishes `design/a.md`.
- **Fix:** refuse `allow_exposure` when `by.agent` is set, as `approve` does. The threat model and docs should say the flag is self-reported until T56 is fixed.

### RT-H11: moving a private file publishes it with no confirmation (Medium, model gap)
- **Repro:** `mv design/plan.md plan.md` (under `public **` + `private design/**`), then commit. It succeeds and plaintext lands in `.sc/objects`.
- **Fix:** in `commit`, if a new public file's content hash equals a private entry in the parent, treat it as an exposure that needs confirmation.

### RT-H12c / H12b: case-only names on Windows (Medium / Low)
- **H12c:** the parent tree has `Notes.txt` and the target has `notes.txt` with the same content.
  - The pre-check finds the "untracked" file identical and skips the write.
  - The deletion phase then removes `Notes.txt`, which is the same file on disk.
  - Result: the file is gone from disk, and the next commit deletes it from history.
- **H12b:** the tree has `README.md` and `readme.md`. One silently wins.
- **Fix:**
  - Detect case-insensitive collisions in `checkout`: refuse, or handle the case-only rename as a rename.
  - Never delete a path that matches a `next` entry case-insensitively.

### RT-H6: a fast-forward skips agent-deny (Medium-Low)
- **Repro:**
  - On `dev` (unprotected), an agent is refused when it commits `.github/ci.yml`.
  - On `feat`, the agent drops the rule from `.sc-governance`, then commits `.github/ci.yml`.
  - `sc merge feat` on `dev` fast-forwards with no checks.
- **Fix:** run `check_merge`'s agent-deny re-check (with `dev`'s rules) on every merge, not only into protected branches.

### RT-H9: branch name shadows a commit prefix (Medium-Low)
- **Repro:** `create_branch(&good[..8], Some("evil"))`, then bob runs `approve(&good[..8])`. He signs `evil`'s tip.
- `resolve` prefers branch names over id prefixes. The CLI prints the commit only after signing.
- **Fix:**
  - Refuse branch names that are 6–64 lowercase hex characters.
  - `approve` should require a full id, or refuse a rev that is ambiguous between a branch and a commit.

### RT-H7: `exposed` leaks deleted private names into a public commit (Low-Medium)
- **Repro:**
  - Commit the private file `design/acquire-acme-q3.md`.
  - Delete it and drop `private design/**`.
  - Commit with `--allow-exposure`.
  - The public commit object then contains `"exposed":["design/acquire-acme-q3.md"]`.
- **Fix:** limit `exposed` to paths present in the new commit.

### RT-H10: an approval is not bound to the target branch or repository (Low, design)
- **Repro:** one approval "for release" also lands the same tip on `main` (second `merge` → `merged`).
- Signed bytes (`sc-approval-v1, format, commit, name, key, time, override_freeze, note`) hold no repository id and no target branch.
- **Fix:** sign over the repository id and the target branch.

### RT-H8: freeze ignored on unprotected branches (Low)
- **Repro:** `freeze dev 2000-01-01 2999-12-31`, then committing on `dev` succeeds. `enforce_commit_rules` returns before the freeze check when the branch is not protected.
- **Fix:** apply freezes on any branch, or reject the line at parse time.

## REFUTED
- **Commit with private governance, no vault, `--skip-private`, local cache deleted** (`rt_h1c_…`, passes): the parent snapshot needs the vault, so it fails closed.
- **Trailing space in a directory component** (`.git /config`, `.sc /evil`): not normalised on this build.
- **Overwriting existing `.sc`/`.git` files through H3** (`.sc./journal.jsonl`, an existing `.git/config`): the untracked-file guard refuses it. `refs.json` is rewritten after the switch in any case.
- **Reserved names** (`z/CON`; `rt_h12_…`, passes): Windows 11 build 26300 created a real file named `CON`, and the switch completed. There was no half-switch.
- **NTFS alternate data streams:** `:` is refused by `check_stored_path`.
- **Deleting, renaming or reclassifying a protected file:** each shows as deleted, added or reclassified, and is protected.
- **Case variants of protected paths:** globs are case-insensitive, and the always-protected list uses `eq_ignore_ascii_case`.
- **Branch weakening its own rules for a merge into a protected branch:** the rules come from ours (T49 holds), and agent-deny is re-checked (T51 holds, protected branches only; see RT-H6).
- **Signature canonicalisation:** the signed data is a JSON tuple with a domain label, which is unambiguous. Edited fields fail (existing tests).
- **Name/key confusion:** `verify` checks that governance lists that exact name with that key. (OPEN, low: one key under two names counts as two approvals, but that needs an approved governance change.)
- **Unique-line merge fuzz** (`fuzz::clean_merge_loses_nothing`, 20k cases): no loss. RT-H13 needs repeated lines.
- **retry_io hang:** bounded at 200 tries with a sleep of at most 10 ms each (about 2–3 s with Windows timer granularity), and the original error is returned.
  - Low note: a lock-file open that fails with os error 5 for any other reason (for example `.sc/lock` being a directory, which RT-H3 can create with `.sc./lock/x`) is reported forever as "locked by another command … delete that file".
- **Agent approves, or author approves own work:** both refused or excluded. Names are self-reported (T56, accepted).

## OPEN
- **Cross-repository replay of approvals:** the signed bytes hold no repository id. A commit without private files is reproducible byte for byte, so an approval from repo A verifies in repo B for the same id. Getting it into `.sc/approvals` today needs a hand edit (T55); it becomes real once approvals sync. Recommend binding to the repository id and target branch (see RT-H10).
- **Unicode normalisation (macOS NFD/NFC aliases for `.sc`/`.git` and protected paths):** not testable on this Windows machine.
- **`sc evidence` JSON lists private file paths** (`protected_changes`) **and commit messages:** this is a leak if evidence goes to outside auditors. It is a policy question, so it was not tested.
- **`.sc/local/private/*` holds plaintext private names and unkeyed BLAKE3 content hashes:** these allow confirm-a-guess attacks if `.sc` is copied, synced by OneDrive or Dropbox, or `git add`-ed. `sc guard` only warns on staged `.sc/…` files and does not block them.
- **A full rewrite of the journal is undetectable without an external tip:** this is documented under T50 and was not re-tested.

## Fixes (stage 3 again, by the building session)
Every CONFIRMED finding is fixed. The red team's tests are kept as
`crates/sc/tests/redteam_history.rs` and run in `cargo xtask redteam`; all 22
pass, including the 20,000-case merge fuzz.

| Id | Fix |
|----|-----|
| RT-H13 | `similar` removed. `merge.rs` now uses its own longest-common-subsequence line diff, with exact positions, and falls back to one hunk (so more conflicts, never a wrong clean merge) past 16M table cells. Unified diffs use the same code. |
| RT-H3, H3b, H3c, H4 | Path parts are refused everywhere when they are any of: `.git`/`.sc` in any case and at any depth, ending in a dot or space, containing an 8.3 short name (`~` followed by a digit), or a Windows device name. Commit refuses such names too, so a tree that works on one OS works on all of them. The walker skips `.sc` at any depth. |
| RT-H1, H1b | Governance is read fail-closed: if the rules cannot be read (a private `.sc-governance` without the vault), `undo`, commit and merge stop. A plain commit cannot restart an unborn protected branch once the repository has other branches. |
| RT-H2 | Merge state records each approved path *with its approved content key*. Conflict resolution that changes a protected path's content is refused. |
| RT-H5 | A protected branch can only be created at a commit already on a protected branch. |
| RT-H14 | Agents cannot pass `--allow-exposure`. |
| RT-H11 | The exposure guard also catches private contents that now appear under a public path (move or copy), whether or not the policy changed. |
| RT-H12b, H12c | Trees, and commits, whose paths collide by case are refused. A case-only rename no longer deletes the file. |
| RT-H6, H8 | Agent-deny rules and freezes are checked on every merge and every branch, including fast-forwards. |
| RT-H9 | Branch names of 6+ hex characters are refused. |
| RT-H7 | `exposed` lists only files present in the commit. |
| RT-H10 | Approvals sign the repository id and the target branch (`sc approve --into`). |
| OPEN: evidence lists private paths | Private paths in `sc evidence` show as `(private file)`. |
| OPEN: `.sc/local` plaintext | Accepted: client-only, holds names and hashes of files already in plaintext on that machine. |

One fuzz property was adjusted. When ours *moves* lines, "theirs' order is
kept" and "which base lines survive" have no single right answer: a move is
a delete plus an insert. Those two checks now skip the move case, and the
other checks still run on it.
