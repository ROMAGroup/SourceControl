# Audit: audits on landing (`sc verify` runs the rules' audits, T138-T140)

Date: 2026-12-17. Scope: `AuditSummary`, `CheckRecord` (format 2,
`signed_bytes`, `verify`, `passed`, `blocking_audits`) and
`Governance::needs_record` in `crates/sc/src/gov.rs`; `Repo::verify`,
`check_status`, `audit_item`, `approval_problem`, the merge and evidence
paths in `crates/sc/src/repo.rs`; `sc verify` output in `cli_repo.rs`.
Auditor: Claude, the same agent that built it; the red team was a separate
session (see redteam/2026-12-17-verify-audits.md).

## `cargo xtask audit`
```
NOT RUN  advisories (cargo-audit not installed (cargo install --locked cargo-audit))
NOT RUN  licences and bans (cargo-deny not installed (cargo install --locked cargo-deny))
PASS     secret scan of this repo (11s)
PASS     unsafe code forbidden (0s)
TIME     11s
```
No dependency was added (`Cargo.toml` and `Cargo.lock` unchanged). CI
runs the two NOT RUN steps.

## Checklist
| Item | Answer |
|------|--------|
| Only libraries in crypto.md do cryptography | yes: Ed25519 signing through `ring`, as before; no new primitive, and the findings hash was removed (RT VA-3) |
| Keys are `crypto::Key`, never logged or in errors | yes: the runner key is only passed to `CheckRecord::sign` |
| Size cap before every untrusted read | yes: check records are read with `read_capped` (`MAX_META`); counts are bounded by `MAX_AUDIT_COUNT` |
| No `unwrap`/`expect` on untrusted input | yes: malformed records are skipped (`rt_va5_*`); count sums saturate (`rt_va4_*`) |
| Nothing private reaches a public view | yes: the record keeps names, the rules' commands, `completed` and counts; findings are printed to whoever ran `sc verify` and never stored (`t139_*`, `rt_va3_*`, `rt_va14_*`) |
| Every T-id marked mitigated has a passing test | yes: T138 (`t138_*`, `rt_va2_*`, `rt_va17_*`), T139 (`t139_*`, `rt_va3_*`), T140 (`t140_*`, `rt_va1_*`, `rt_va4_*`, `rt_va8_*`) |

## Findings
| Severity | Finding |
|----------|---------|
| low | The merge-commit record of a two-sided merge runs the checks, not the audits; once on `main`, `sc verify` of it audits an empty change list (RT VA-11). Documented in docs/audits.md. |
| low | The record does not keep `private_skipped`, so a merge cannot tell a run without the vault from a full one. Left for a later PR. |
| low | `sc approve` does not show the audit counts it approves (part of the RT VA-17 fix suggestion). Approvals older than the record no longer count, which closes the hole; showing counts is left open. |
| info | After the red team: five open holes (VA-1, 2, 3, 4, 17), all fixed in this PR. |
