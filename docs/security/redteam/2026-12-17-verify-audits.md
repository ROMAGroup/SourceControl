# Red team: audits on landing (`sc verify` audits, T138-T140)

Date: 2026-12-17. Scope: commit "Audits on landing" on `local/verify`:
`AuditSummary`, `CheckRecord::signed_bytes`, `CheckRecord::verify`,
`CheckRecord::blocking_audits` and `passed` in `crates/sc/src/gov.rs`;
`Repo::verify`, `check_status`, `audit_item`, `approval_problem`, the
merge-commit record (`needs_checks`, `merged_checks`), `judge` (used by
`sc evidence` and by a remote taking a push) in `crates/sc/src/repo.rs`;
`docs/audits.md` ("On landing"); threat rows T138-T140.
Tests: `crates/sc/tests/redteam_verify_audits.rs`
(`cargo test -p sc --test redteam_verify_audits -- --include-ignored`;
VA-2, VA-11 and VA-14 are Unix only). When this report was
written, 5 of 17 tests (marked `#[ignore = "RT VA-<n>: open"]`) asserted
the safe behaviour and failed; all five are fixed (see Fixes) and every
test now runs and passes.

Model attack: an agent that wrote the change, can edit any file under
`.sc/` in its own clone and push, holds no approver or runner key, and
wants its change on a protected branch without a person seeing a blocking
finding. Where the rules list no runners, records are unsigned and anyone
can write one (T65, by design); the findings below that matter most hold
with runners listed.

| Id | Severity | What | Test | Status |
|----|----------|------|------|--------|
| RT VA-1 | High | A runner-signed format 1 record (signed before the audit line existed) takes any `audits` an agent adds, with zero counts: format 1 signed bytes leave `audits` out and `verify` does not refuse audits on format 1. The change lands with blocking findings and no person, locally and at a remote. Fix: refuse a record with audits unless `format >= 2`; require format 2 where the rules name audits | `rt_va1_a_signed_format_one_record_takes_forged_audits` | fixed |
| RT VA-2 | Medium | Two signed records for one commit (the audit's answer changed between runs, e.g. a new advisory). The last acceptable line in the file decides and file order is not signed, so the older clean record is moved last and the change lands. Fix: decide by signed `time`, the stricter on a tie, or let any accepted record with blocking audits block | `rt_va2_an_older_clean_record_moved_last_decides` | fixed |
| RT VA-3 | Low | `findings_hash` is unkeyed BLAKE3 of the findings JSON, so anyone reading the public record can confirm a guess at a finding (a private path or codename from a short list). Fix: keyed hash with a salt kept beside the full findings, never in the record; or drop the hash | `rt_va3_the_record_confirms_no_guess` | fixed |
| RT VA-4 | Low | Counts that overflow when summed (`[0,0,0,usize::MAX,1]`): debug builds panic in `AuditSummary::blocking` during a merge, `sc evidence` or a remote judging a push; release builds wrap to 0 and call it clean. Needs a writable record (no runners). Fix: `saturating_add`, and refuse counts above `MAX_FINDINGS` plus the audit's own failure | `rt_va4_overflowing_counts_neither_panic_nor_wrap` | fixed |
| RT VA-5 | Info | Counts of 4 or 6 items, negative, text or null; truncated, junk and 100 KB lines | `rt_va5_malformed_records_are_ignored_without_panic` | holds |
| RT VA-6 | Info | Record for another commit, branch or repository, also copied to another branch's tip | `rt_va6_record_for_another_commit_branch_or_repository` | holds |
| RT VA-7 | Info | Audits reordered, renamed, given another command, duplicated, dropped or added | `rt_va7_audits_must_be_exactly_the_rules_audits` | holds |
| RT VA-8 | Info | Signed format 2 record: format set to 0, 1 or 3; counts, `completed` or hash edited | `rt_va8_format_or_audit_edits_break_a_signed_record` | holds |
| RT VA-9 | Info | Audit that does not complete (exit 3) at `block=critical`: counted as one critical finding, blocks. `blocking_audits` ignores `completed`; this holds because every incomplete run carries a critical finding | `rt_va9_an_audit_that_fails_blocks` | holds |
| RT VA-10 | Info | `block=` levels that are not severities (`5`, `-1`, empty, `extreme`) | `rt_va10_out_of_range_block_levels_are_refused` | holds |
| RT VA-11 | Info | Both sides changed: the merge commit's record has no audits, so evidence flags it until `sc verify` of the merge commit; the change's own blocking findings stay owed. Observed: that verify, once the merge is on `main`, audits an empty change list (its base is itself), so it adds no audit of the merged result | `rt_va11_the_merge_commit_path_keeps_the_audit_items` | holds |
| RT VA-12 | Info | Push to a shared remote of a merge whose approval was not sent: refused, `audit leak` named | `rt_va12_a_remote_refuses_blocking_findings_without_approval` | holds |
| RT VA-13 | Info | Audit named like a protected directory (`audit src`, `protect src/**`): both items listed | `rt_va13_an_audit_named_like_a_protected_path` | holds |
| RT VA-14 | Info | Finding text taken from the change's own file, not from the rules: absent from the checks file, the journal and `check_records` | `rt_va14_findings_reach_neither_record_nor_journal` | holds |
| RT VA-15 | Info | `sc audits --only` stores no record; audit-only rules refuse direct commits and merges without a record | `rt_va15_on_demand_runs_store_nothing` | holds |
| RT VA-16 | Info | Unsigned record from before the audit (checks only, format 1) | `rt_va16_a_record_from_before_the_audit_is_refused` | holds |
| RT VA-17 | Medium | An approval is for the commit, not the findings: one given before `sc verify` ran (for a protected path, or on the diff) also covers blocking findings nobody had seen. Fix: an approval covers audit items only when newer than the accepted record (or signs its findings hash); `sc approve` shows the counts it approves | `rt_va17_an_approval_given_before_the_audits_ran_covers_them` | fixed |

Read, not tested:
- The record keeps the audit command, the rules' own text. A command that
  embeds private words (as the test helpers' `emit` does) puts them in the
  record; the rules file is public in the same way, so this is no new leak.
- The merge-commit path (VA-11) runs the checks on the merged result but
  no audit does. Three-way merges of clean hunks add no new lines, so only
  whole-tree interactions are missed; documented in `docs/audits.md`.
- An audit's verdict comes from the verifier's machine and vault. Without
  the vault `run_audits` skips private files and the record does not keep
  `private_skipped`, so a merge cannot tell a blind run from a full one.
  `verify` exports the commit for its checks first, which may fail without
  the vault; not tested here. Worth keeping `private_skipped` in the record.

## Summary
The audit list check (names, commands, order) and the format 2 signature
hold, and nothing the audits found reaches the stored record or journal.
VA-1 is the hole to fix first: a signed record from before an audit was
added becomes a clean format 1 record with forged audits, which T140 says
is refused. VA-2 and VA-17 let old signed material (a stale clean record,
an early approval) stand in for a person seeing current findings. VA-3 and
VA-4 are small and cheap to fix in the same PR.

## Fixes
Made by the author after this report, in the same PR; the red team's
tests now run without `#[ignore]`.
- **VA-1:** `CheckRecord::verify` refuses a record with audits unless it
  is format 2, whose signed bytes cover them. Where the rules name audits
  an accepted record must carry exactly those audits, so format 2 is
  required there.
- **VA-2:** `check_status` no longer takes the last line of the file. Of
  the accepted records, the one with the newest signed `time` decides; on
  a tie the stricter one (failing checks, then more blocking audits).
- **VA-3:** the record keeps no hash of the findings, only counts. The
  test was rewritten to check that nothing in the stored record matches a
  hash of any guessed findings (the field it read no longer exists).
- **VA-4:** `AuditSummary::blocking` sums with `saturating_add`, and
  `verify` refuses any count above `MAX_AUDIT_COUNT` (1,000,000).
- **VA-17:** when audits block, only approvals with a `time` at or after
  the deciding record's `time` count, in a merge and in `sc evidence`;
  the refusal says why. Approvals made in the same second as the record
  count (times are in whole seconds). `sc approve` does not yet show the
  audit counts it is approving; left open.
- VA-8's test edited the removed hash; it now edits an audit's name.
