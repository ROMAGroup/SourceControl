# Audit: many agents at once (lock, `sc land`, checkout paths)

Date: 2026-12-12. Scope: branch `claude/agents-land` (BUILD.md section 1):
the OS repository lock and format 3, `Repo::land` / `land_here` and
`sc land`, `is_ancestor` / `receive_locked`, `check_checkout_paths`.
Auditor: Claude (claude-opus-5-5), the same agent that built it; the red
team is a separate session (see redteam/2026-12-12-agents-landing.md).

## `cargo xtask audit`
```
PASS     advisories (2s)
PASS     licences and bans (0s)
PASS     secret scan of this repo (5s)
PASS     unsafe code forbidden (0s)
TIME     7s
```
cargo-deny also warns that the `BSD-2-Clause` allowance in deny.toml
matches no dependency. Harmless; not changed here.

## Checklist
| Item | Answer |
|------|--------|
| Only libraries in crypto.md do cryptography | yes: no cryptography added. Object ids still come from `crypto::public_id` |
| Keys are `crypto::Key`, never logged or in errors | n/a: no key handling changed |
| Nonces random 192-bit or TLS-managed | n/a |
| Sealed objects bind id or role in AAD | n/a: nothing new is sealed |
| Size cap before every untrusted read | yes: `land_here` reads refs, commits and trees only through the existing capped readers |
| No `unwrap`/`expect` on untrusted input | yes: the one new `expect` (`land`, "push reports its tip") is on this side's own result, never remote data |
| Config and secrets from environment only | yes: the new setting is `SC_LOCK_WAIT` |
| Nothing private reaches a public view | yes: `sc land` refuses whenever private files changed on either side (`t88`); `sc check .` on this repo: 0 private, 0 blocked |
| New dependencies named with why, pass cargo-deny | n/a: none. `File::try_lock` is in the standard library (Rust 1.89+) |
| Every T-id marked mitigated has a passing test | yes: T80, T81, T83 to T88 (and T89 for freezes) in `tests/agents.rs`; T82 is marked Partly |

## Findings
| Severity | Finding |
|----------|---------|
| medium | Before this change, a tree with `x`, `x.txt` and `x/y` reached a shared remote and broke every fresh clone: the file-and-directory check compared each path with its sorted neighbour only. Fixed here (`check_checkout_paths`), test `redteam_integrity::x01_*` case `file-and-dir-sibling`. |
| medium | Outside this change: a plain `sc push` to a frozen branch that is not protected is accepted by the remote, which judges only protected or held branches. governance.md rule 6 says freezes apply to every branch. `sc land` enforces it; `sc push` does not. Left for its own PR. |
| low | The vault's index lock still uses the file's existence: a crashed writer leaves the vault locked, and a second writer fails at once instead of waiting. Same fix as the repository lock; left for its own PR (BUILD.md section 1 "Left"). |
| low | Lock waiters poll with no queue (T82 Partly). 100 agents showed no starvation; not proven under heavier load. |

## Other
- Reading history keeps the case-sensitive file-and-directory check only,
  so a tree an older build accepted (`X` next to `x/y`, committed on
  Linux) stays readable. New commits and landings refuse it.
- Format 3 is written the first time this build opens a repository; an
  older `sc` then refuses it with "update sc" rather than racing with the
  new lock.
