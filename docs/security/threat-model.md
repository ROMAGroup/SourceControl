# Threat model

What SourceControl protects, from whom, and how. Each threat has an id. A
threat marked mitigated names the test that proves it; one that is not is
listed honestly. Update this page in the same PR as any security change.

## Assets
1. Contents of private files and vault secrets.
2. Vault key files and TLS private keys.
3. Integrity of stored data: what you read back is what was written.
4. The public view: it must hold only what was meant to be public.

## Attackers
| Attacker | Can | Cannot (assumed) |
|----------|-----|------------------|
| **Public reader** | Read everything public, forever. | Reach the server's private storage. |
| **Network attacker** | Read, drop, change and replay traffic. | Break TLS 1.3 or forge a certificate from our CA. |
| **Hostile or breached server** | Read, change, delete, reorder, roll back anything it stores; serve different data to different clients. | Get key files (they never leave clients). |
| **Malicious or confused agent** with valid credentials | Commit anything it is allowed to; craft hostile file names, policy files and content. | Read other vaults without their key. |
| **Local attacker** on a client machine | Read files its user can read. | (Out of scope: a compromised client can read that client's keys.) |

## Threats
| Id | Threat | Status | Mitigation | Test |
|----|--------|--------|-----------|------|
| T1 | Server flips bits in stored ciphertext | Mitigated | AEAD on every object; keyed-hash id re-checked after decrypt | `redteam::t1_every_tampered_byte_is_detected` |
| T2 | Server swaps, truncates or reorders objects | Mitigated | Object id in AAD; manifest lists chunks in order with total length | `redteam::t2_swapped_or_truncated_objects_are_detected` |
| T3 | Server sends huge objects to exhaust memory | Mitigated | Size caps before reading (chunk 1 MiB + overhead, metadata 64 MiB) | `redteam::t3_oversized_object_is_refused_without_reading_it_all` |
| T4 | Wrong key, or forged `vault.json`, opens a vault | Mitigated | Key check; objects sealed under subkeys of the real master | `redteam::t4_wrong_key_and_forged_header` |
| T5 | Server rolls the index back to an older version | **Partly**: detectable, not prevented | Index carries a write counter; a client that remembers the highest counter can detect rollback. Nothing remembers it yet. | `redteam::t5_index_rollback_is_visible_through_the_counter` |
| T6 | Entry names escape the vault directory | Mitigated | Names live only inside the encrypted index; files are named by hash | `redteam::t6_path_like_names_stay_inside_the_vault` |
| T7 | Policy file publishes keys, `.env` or credential files; a private rule silently matches nothing | Mitigated for the listed cases | Built-in never-list (case-insensitive, cannot be overridden); gitignore-like globs; private/never rules case-insensitive; NFC | `redteam::t7_...`, `rt_hard_never_misses_common_credential_files`, `rt_user_glob_*`, `rt_gitignore_style_*`, `rt_star_in_user_glob_*` |
| T8 | Secret committed into a public file | **Partly** | Pattern scanner blocks known shapes, `*_PASSWORD=`-style assignments, AWS secrets and vault keys (prefixed format), in text and binary files. Misses secrets with no recognisable shape, split across lines, or encoded (base64, hex, compressed). | `redteam::t8_...`, `rt_scanner_*`, `rt_vault_key_contents_*`, `rt_nul_byte_*`, `scan::tests` |
| T9 | Malformed policy fails open | Mitigated | Parse errors stop the check | `redteam::t9_bad_policy_is_an_error` |
| T10 | Network attacker reads or changes traffic | Mitigated | TLS 1.3 only, our own CA roots only, server name checked | `transport::server_from_another_ca_is_refused`, `transport::wrong_server_name_is_refused` |
| T11 | Downgrade to TLS 1.2 or older | Mitigated | Only TLS 1.3 is configured on both sides | `transport::tls12_client_is_refused` |
| T12 | Unknown client connects | Mitigated when mTLS is on | Server requires a client certificate from our CA | `transport::client_without_certificate_is_refused` |
| T13 | Hostile frame lengths exhaust memory or desync the stream | Mitigated | Header validated before payload allocation; 1 MiB cap; truncated frame is an error | `transport::oversized_frame_header_rejected_before_allocation`, `transport::truncated_frame_is_an_error_not_a_clean_close`, `packet::tests` (proptest) |
| T14 | Key file readable by other users | Mitigated on Unix | Refuse key files with group/other permissions | `config::tests::world_readable_key_refused` |
| T15 | Report page runs injected script from a file name | Mitigated | Every value HTML-escaped; CSP pins the one inline script by hash | `report::tests::escapes_hostile_paths` |
| T16 | Secrets leak through error messages or logs | Mitigated for keys | `Key` has redacted `Debug`; findings never include the secret | `crypto::tests::debug_never_prints_key`, `report::tests::never_shows_secret_values` |
| T17 | Two writers corrupt the index | Mitigated | Exclusive lock file; second writer is refused, not merged | `vault::tests::concurrent_writer_is_refused_not_lost` |
| T18 | Crash mid-write leaves a half-written file | Mitigated by design | Write to temp, fsync, rename, fsync dir | Not tested by fault injection yet |
| T19 | Server serves different data to different clients (fork attack) | **Not mitigated** | Needs signed, chained history shared between clients. See BUILD.md. | none |
| T20 | Everyday key lost or leaked | Mitigated (lost); partly (leaked) | Key slots: recovery key issues a new everyday key and revokes the old one; `rotate` re-encrypts under a new data key. Data an attacker copied before rotation stays readable to them. | `t30_*`, `t32_*` |
| T21 | Stored sizes reveal private file lengths | **Partly** | Padmé padding (min 256 bytes) leaks only O(log log n) bits per object. Timing and network-level sizes are not hidden. | `rt_object_size_reveals_exact_plaintext_length`, `vault::tests::padme_*` |
| T22 | Stale lock file after a crash blocks writers | Known limitation | Error says how to clear it | none |
| T23 | Key material copied by OS (swap, core dumps) | **Not mitigated** | `zeroize` only clears our copies (key file text is wiped after parsing) | none |
| T24 | Hostile or confused agent edits `.sc-visibility` to publish private files | **Mitigated locally** | A commit that makes files public is refused without `--allow-exposure`, and the commit records what it exposed. On a protected branch, `.sc-visibility` is always protected, so the change also needs a person's signed approval. A local attacker editing `.sc` by hand can still get past it until the server enforces it (T55). | `history::t45_*`, `history::t49_*` |
| T25 | Server certificate forged from the shared CA by an agent certificate with no EKU | **Not mitigated in code** | Issue agent certificates with the clientAuth EKU only (tested: such a cert cannot act as server), or use separate client and server CAs. | `rt_client_auth_cert_cannot_act_as_server` (RT-26, RT-27) |
| T26 | Many connections each sending maximum-size frame headers exhaust memory | **Not mitigated** | Each connection may allocate up to 1 MiB per frame; a server needs a connection limit. | none (RT-29) |
| T27 | Vault store rearranged with symlinks, deleted objects, or damaged copies reused | Mitigated | Symlinks under `objects/` refused; `verify` walks the index and every object; dedup re-checks existing copies | `rt_verify_*`, `rt_put_dedup_*` |
| T28 | `sc vault get --out` follows a symlink or keeps loose permissions | Mitigated on Unix | Write a new 0600 file and rename over the target | `rt_cli_get_out_*` |
| T30 | Old everyday key still opens the vault after recovery, including with an older copy of `vault.json` | Mitigated for data written after recovery | `recover` re-encrypts under a new data key and keeps the recovery key; old vault kept aside until deleted. Copies made before recovery stay readable with the old key. | `redteam::t30_recover_revokes_old_primary`, `rt2_recover_revocation_undone_by_old_vault_json` |
| T31 | Server swaps, edits, removes, adds or renames key slots | Mitigated | Slot name in the wrap's AAD; per-slot MAC and a MAC over the slot names, both under a data-key subkey, checked on open | `redteam::t31_slot_records_cannot_be_swapped_or_edited`, `rt2_server_can_strip_recovery_slot_silently`, `rt2_status_reports_broken_recovery_slot_as_set` |
| T32 | Leaked data key keeps working after rotation | Mitigated for new data | Rotation copies into a new vault with a new data key; counter keeps rising; old vault kept until a person deletes it | `redteam::t32_rotate_re_encrypts_and_keeps_old_vault` |
| T33 | Recovery key equal to everyday key | Mitigated | Refused at init and on key change | `redteam::t33_recovery_key_must_differ` |
| T34 | Recovery key pasted into a public file | Mitigated | `sc-recovery-key-v1:` prefix blocked by the scanner | `redteam::t34_cli_recover_flow` |
| T35 | Key passed in the environment leaks into errors, or two key sources confuse which is used | Mitigated | Errors never echo key text; both sources set is refused | `redteam::t35_key_from_env_text_and_ambiguity_refused` |
| T36 | Both everyday and recovery keys lost | **Accepted** | Nobody, including the server, can open the vault. Pranav's call. | none |
| T37 | Vault from an older build cannot be opened after a format change | Mitigated | `FORMAT` bumped to 2; format 1 still read | `rt2_vault_created_before_key_slots_still_opens` |
| T38 | A handle opened before a rotation writes under the old data key into the new vault | Mitigated | Every write re-checks the header still unwraps to the handle's data key | `rt2_set_key_after_concurrent_rotate_breaks_new_vault`, `rt2_stale_handle_cannot_write_after_rotate` |
| T39 | Rotation leaves debris, collides, follows symlinks, or moves new key files away | Mitigated, except a crash between the two renames | Canonical path; `.rotating` removed on failure and never followed; random retired name; roll back if the second rename fails; CLI refuses key paths inside the vault | `rt2_rotate_*`, `rt2_failed_rotate_*`, `rt2_planted_rotating_*`, `rt2_cli_rotate_*` |
| T40 | Crash mid-commit leaves history unreadable | Mitigated | Objects first, refs last, each written atomically; temp files ignored; torn journal line kept on its own line | `history::t40_crash_mid_commit_keeps_history_readable` |
| T41 | Stored history object damaged or swapped | Mitigated | Id is the hash of kind and contents, re-checked on every read; `sc fsck` checks everything | `history::t41_corrupt_objects_are_detected` |
| T42 | Hostile tree writes outside the working tree, or into `.git`/`.sc`, on switch or merge | Mitigated | Every stored path is checked before any write. Refused everywhere: `..`, absolute paths, drive letters, `\`, `.git`/`.sc` in any case and at any depth, a trailing dot or space, 8.3 short names (`GIT~1`), Windows device names, and paths that collide by case. Symlinked parent directories are refused | `history::t42_*`, `redteam_history::rt_h3_*`, `rt_h3b_*`, `rt_h3c_*`, `rt_h4_*`, `rt_h12b_*` |
| T43 | Public history reveals private file names or contents | Mitigated | Private contents and their path manifest live in the vault; a commit holds only a random token. Never files are not stored | `history::t43_private_contents_and_names_stay_out_of_public_storage` |
| T44 | Secret committed into public history | Mitigated for known shapes (see T8) | Commit refuses any public file the scanner blocks; `sc leaks` re-scans history with today's rules | `history::t44_secret_in_public_file_is_refused` |
| T45 | Private contents made public: by a policy change, or by moving or copying a private file to a public path | Mitigated locally | See T24. Moves are caught by matching contents against the parent's private files, with or without the vault (`redteam_integrity::c09_*`). Agents cannot confirm. Only files present are named | `history::t45_*`, `redteam_history::rt_h11_*`, `rt_h14_*`, `rt_h7_*` |
| T46 | Agent approves its own work, or author approves their own change | Mitigated | Approvals need a person's Ed25519 key listed in `.sc-governance`; `sc approve` refuses agents; approvals from anyone behind a commit in the change do not count; owners required per path | `history::t46_*` |
| T47 | Forged or edited approval | Mitigated | Signature over every field, checked against the listed key | `history::t47_*`, `gov::tests::approvals_verify_only_for_the_listed_key_and_commit` |
| T48 | Change rides on an approval of something else | Mitigated | An approval is bound to one exact commit, one repository and one target branch. During a merge, each approved path is bound to its approved contents, so conflict resolution cannot swap them | `history::t48_*`, `redteam_history::rt_h2_*`, `rt_h10_*`, `rt_h9_*` |
| T49 | Branch weakens `.sc-governance` to approve itself | Mitigated | Rules are read from the protected branch; the governance file is always protected | `history::t49_*` |
| T50 | Audit trail edited, entries removed or reordered | Mitigated (detected) | Hash-chained journal; `sc audit`. A full rewrite of the file is only detected against a tip recorded elsewhere | `history::t50_*` |
| T51 | Agent dodges an agent-deny rule by changing rules on its own branch | Mitigated | Merge re-checks every incoming commit against the protected branch's rules | `history::t51_*` |
| T52 | Protected or held history rewound, deleted or restarted | Mitigated locally | `undo` is refused on protected branches and under `hold`. Rules are read fail-closed: unreadable rules stop the action. An unborn protected branch cannot be restarted by a plain commit, and a protected branch can only be created from protected history. Protected merges always create a merge commit | `history::t52_*`, `redteam_history::rt_h1_*`, `rt_h1b_*`, `rt_h1c_*`, `rt_h5_*` |
| T53 | Change lands during a freeze, or an agent dodges a deny rule | Mitigated locally | Freezes and agent-deny rules are checked on every branch and every merge, fast-forwards included. A freeze needs a signed override | `history::t53_*`, `history::t51_*`, `redteam_history::rt_h6_*`, `rt_h8_*` |
| T54 | Parallel writers fail at random on Windows ("access denied" while a lock or index file is being replaced) | Mitigated | Brief retry on Windows sharing errors; a lock file mid-deletion counts as held | `redteam::rt_parallel_writers_never_lose_acknowledged_writes` (0 failures in 40 Windows runs, was about half) |
| T57 | A "clean" merge silently rewrites lines | Mitigated | Own exact longest-common-subsequence diff (the `similar` crate misreported positions); merge fuzzed with 20,000 cases | `merge::tests::*`, `redteam_history::fuzz::*`, `rt_h13_*` |
| T58 | Case-only rename made on Linux deletes the file on Windows or macOS | Mitigated | A path whose lower-case form is still present is not deleted | `redteam_history::rt_h12c_*` |
| T60 | Stat cache hides an edit, so a commit silently misses it | Mitigated, with one stated limit | A file is trusted only when two seconds older than the cache; changed files are re-read and keyed from those bytes. An edit that keeps size and modification time is not seen (as in Git) | `integrity::t60_*` |
| T61 | Agent makes tests pass by deleting, skipping or gutting them, by making code detect test runs, or by weakening CI | Mitigated for the patterns listed in integrity.md | Change analysis at commit; an agent's commit with a blocking finding is refused | `integrity::t61_*`, `integrity::tests::*` (unit), `redteam_integrity::a01` to `a15`, `c01_*`, `c02_*`; honest work not blocked: `b01` to `b05` |
| T62 | Weakened tests land on a protected branch | Mitigated locally, and at a shared remote | Any file with a blocking finding needs a person's approval there, whoever wrote it | `integrity::t62_*` |
| T63 | Change lands without its checks running, or with them failing | Mitigated | A branch with `check` lines takes no direct commits; a merge needs a passing result for the exact commit, branch and commands | `integrity::t63_*`, `redteam_integrity::c03_*` (the script a check runs is protected), `c08_*` (a merge with different files needs its own result) |
| T64 | Tests edited to fit broken code | Mitigated when an existing test file is edited | Replay: the checks run again with the original test files. Failure means the edited tests need approval | `integrity::t64_*`, `redteam_integrity::c04_*`, `c05_*` |
| T65 | Author forges or declares a passing check result | Mitigated when runners are listed | Results signed by a listed runner's key over every field; `sc verify` refuses to sign as an agent | `integrity::t65_*` |
| T66 | Two changes that pass alone and merge cleanly as text break the program together | Mitigated on branches with checks | The merged result is checked before the merge commit exists | `integrity::t66_*` |
| T67 | Client bypasses rules locally and pushes the result | Mitigated at a shared remote | The receiver re-judges every change on a protected branch and refuses non-forward moves | `integrity::t67_*`, `redteam_integrity::c07_*` (a merge commit is bound to the commit that was approved) |
| T68 | Hostile tree names reach another machine through sync | Mitigated | Names are checked as each new directory is sent; the commit is not accepted | `integrity::t68_*`, `redteam_integrity::x01_*` |
| T69 | Code special-cases the inputs of tests the agent can read | **Partly** | Held-out tests: private files a keyless agent cannot read, always run from the protected branch. Only as good as the hidden tests | `integrity::t69_*` |
| T70 | Private names or contents reach a shared remote in plaintext | Mitigated | Private files travel vault to vault; a bare repository never caches private manifests; check output is not stored, only its hash | `integrity::push_clone_pull_round_trip_with_private_files` |
| T71 | Check commands run hostile code from a change on the runner's machine | **Not mitigated** | Commands come from the protected branch, but the tests they run are the change's. `SC_` settings are removed from the child. Use a sandbox or a CI machine for untrusted work | none |
| T72 | Code under test tampers with the test run itself (patches the runner, clock or caches) | **Not mitigated** | Needs a sandboxed runner that keeps tests and code apart | none |
| T73 | Word-level merge writes a line neither side wrote | Mitigated by reporting and checks | Numbers and dotted names are one word; every such merge is reported; checks run on the result where configured | `merge::tests::edits_to_different_words_of_one_line_merge`, `integrity::edits_to_different_words_*` |
| T80 | Two writers race and one's accepted branch move is lost | Mitigated | Every branch move happens under one OS lock on `.sc/lock`; a push re-checks "only forward" under it | `agents::t80_*` |
| T81 | A crashed command leaves the repository locked for every agent | Mitigated | The lock is the OS's and goes with the process; a lock file left by an older build is ignored (format 3) | `agents::t81_*` |
| T82 | Many agents waiting on one lock fail at once or wait forever | **Partly** | Waiters retry with jittered backoff up to `SC_LOCK_WAIT` (default 60 s), then fail with a clear message. No fairness: a waiter can lose repeatedly | `agents::t82_*`, `agents::hundred_agents_*` |
| T83 | The remote lands two edits of one file by guessing a merge | Mitigated | `sc land` refuses when a file changed on both sides; the agent merges locally | `agents::t83_*` |
| T84 | A landing slips a change to what is public, or to the rules, past review | Mitigated | `sc land` refuses any change to a `.sc-` file on either side | `agents::t84_*` |
| T85 | A landing skips the approvals of a protected or held branch | Mitigated | `sc land` refuses protected and held branches, fast-forwards included | `agents::t85_*` |
| T86 | A landing builds a tree some machine cannot check out | Mitigated | The landed tree passes the checkout-path check (case, file-versus-directory) before it exists | `agents::t86_*`, `redteam_integrity::x01_*` (file-and-dir-sibling) |
| T87 | A landing skips agent rules or a freeze | Mitigated | The remote runs the same merge checks as a local merge, fast-forwards included | `agents::t87_*`, `agents::t89_*` |
| T88 | A remote without the key lands private files it cannot see colliding | Mitigated | `sc land` refuses when private files changed on either side | `agents::t88_*` |
| T90 | A command acts on state it read before taking the lock and drops another command's work | Mitigated for merge (RA-7) | `merge` re-reads the branch under the lock and refuses if it moved; land, receive, pull and commit read refs under the lock | `redteam_agents::ra_7_*` |
| T91 | Names that differ only in Unicode form or in case (including folds that change length) become one file on macOS or Windows | Mitigated for new commits and landings | One fold (NFC, then lower case) for every new-path check; reading history keeps the case-only check so old trees stay readable | `redteam_agents::ra_3_*` to `ra_5b_*` |
| T92 | Landing time grows with history while the remote's lock is held, so long histories slow every agent | **Not mitigated** (RA-8) | Needs a commit-graph index with generation numbers; measured 31 ms per fast-forward landing at 1,500 commits | `agents::t90_*` (ignored until fixed) |
| T93 | A huge or malformed `SC_LOCK_WAIT` crashes every command | Mitigated | Overflow-safe deadline | `redteam_agents::ra_6_*` |
| T94 | Anyone who can open the remote's `.sc/lock` holds it and stalls every writer | **Not mitigated** | Same people can already edit the remote by hand (T55); the lock file is opened read-only so file modes do not lock people out. Fix with the server, which owns its files | `agents::t91_*` (modes only) |
| T98 | A commit reaches a frozen branch that is not protected through a shared remote | Mitigated | The remote refuses new commits on a frozen branch unless the tip, or each merged commit, has a person's `--override-freeze` approval | `history::t53_a_remote_holds_a_freeze_on_an_unprotected_branch` |
| T99 | An approval given after a commit was pushed never reaches the remote, so approved work is refused | Mitigated | Push sends the records of the tip even when the remote has its objects | `history::t53_a_remote_holds_a_freeze_on_an_unprotected_branch` |
| T55 | Local user bypasses governance by editing `.sc` directly | **Mitigated at a shared remote (T67); detected locally** | Locally, `sc evidence` re-checks history and reports changes that skipped approval. A remote that people cannot write to by hand refuses them | `history::evidence_flags_changes_that_skipped_approval` |
| T56 | Agent claims another agent's or a person's name | **Not mitigated** | Names are self-reported until the server ties them to TLS client certificates (T12) | none |
| T29 | Lookalike names (bidi overrides, zero-width characters) | Mitigated | Vault names refuse format characters; report replaces them | `rt_vault_names_*`, `rt_report_neutralises_*` |

## Assumptions
- Our dependencies in [crypto.md](crypto.md) are correct.
- Client machines are not compromised.
- The CA private key is kept offline and is not in any repository.

Red-team results: [redteam/](redteam/) (many agents and landing: [2026-12-12-agents-landing.md](redteam/2026-12-12-agents-landing.md); history and governance: [2026-12-11-history-governance.md](redteam/2026-12-11-history-governance.md); integrity, merge and sync: [2026-12-11-integrity-merge-sync.md](redteam/2026-12-11-integrity-merge-sync.md)). Audits: [audits/](audits/) (many agents at once: [2026-12-12-agents-landing.md](audits/2026-12-12-agents-landing.md)).
