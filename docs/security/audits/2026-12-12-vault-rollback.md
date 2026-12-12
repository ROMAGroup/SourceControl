# Audit: vault rollback detection (T5)

Date: 2026-12-12. Scope: branch `claude/vault-rollback` (BUILD.md section
12): `vault/seen.rs`, `Vault::remember_in` / `note_counter` / `read_index` /
`write_index`, `config::vault_seen_file` and `config::remember`, and the CLI
call sites that open a vault. Auditor: Claude, the same agent that built
it; the red team is a separate session (see
redteam/2026-12-12-vault-rollback.md).

## `cargo xtask audit`
```
PASS     advisories (2s)
PASS     licences and bans (1s)
PASS     secret scan of this repo (4s)
PASS     unsafe code forbidden (0s)
TIME     7s
```

## Checklist
| Item | Answer |
|------|--------|
| Only libraries in crypto.md do cryptography | yes: the vault id is the existing keyed-BLAKE3 `mac` under a label derived from the data key. Nothing new |
| Keys are `crypto::Key`, never logged or in errors | yes: the error shows the vault id (a MAC, says nothing about the key) and the counter file's path |
| Nonces random 192-bit or TLS-managed | n/a: nothing new is sealed |
| Sealed objects bind id or role in AAD | n/a |
| Size cap before every untrusted read | yes: the counter file is read up to 1 MiB and at most 4,096 vaults are kept. It is the client's own file, not the server's |
| No `unwrap`/`expect` on untrusted input | yes: lines that do not parse are dropped; a bad header forgets, never fails |
| Config and secrets from environment only | yes: the new setting is `SC_VAULT_SEEN` |
| Nothing private reaches a public view | yes: the counter file holds only MACs and counters |
| New dependencies named with why, pass cargo-deny | n/a: none |
| Every T-id marked mitigated has a passing test | yes: six `t5_*` tests in `tests/redteam.rs`. Each was checked by breaking the code: no note on write (4 fail), no check in `remember_in` (2 fail), never refuse (5 fail), an id that is not stable (3 fail) |

## Findings
| Severity | Finding |
|----------|---------|
| low | Each vault write now does one more synced small-file write (put 0.48 to 0.81 ms on the cloud test machine). Kept synced: the counter is security state. |
| low | The first fix for readers racing writers re-checked against a fresh highest and still raised false alarms on a busy vault (seen in the concurrency test, about 1 run in 2). The re-read is now held to the highest seen before it began. |
| low | After the red team: six confirmed findings, four fixed, two accepted with named reasons (RB-5, RB-6); see the red-team file's Fixes section. |
