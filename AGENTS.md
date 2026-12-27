# SourceControl

ROMA's own version control system, built for AI agents first and still usable
by people. Public repositories can hold private work: private files reach the
server only encrypted. Source-available, all rights reserved (see LICENSE).

How ROMA works: read
https://github.com/ROMAGroup/DevelopmentHandbook/blob/main/AGENTS.md first. It is
enough to start, and says when to open more. This file adds to it.
Only this file holds agent instructions here; `CLAUDE.md` and `GEMINI.md`
import it.

## Status
Offline version control with business controls: history and merging,
governance (protected branches and paths, signed human approvals, freezes),
test integrity, a landing queue, sync between directories, and under them
encryption, the vault, TLS transport and the public/private policy. It also
reads the web and GitHub, runs agents in any harness, and is the environment
they build and test in. `sc` only reads from GitHub: no feature that pushes
there (studio lead, 2026-12-23). The network
server is [the host](docs/host.md), which runs nowhere yet. There is no review UI.
[docs/design.md](docs/design.md) says how it works, [BUILD.md](BUILD.md) what
comes next.

The desktop UI is in `app/`: Dart (AOT) with Flutter, usable by agents as fully
as by people (studio lead, 2026-12-18), inside
[Flutter's budgets](docs/ui/engine.md#flutters-budgets), about 280 MB idle
memory among them (studio lead, 2026-12-19). Its screens and how to run them:
[app/README.md](app/README.md). `ui/` is scui, an earlier Rust engine kept for
reference: no new work there.

## Build and test
```sh
cargo xtask check     # fmt --check, clippy -D warnings, all tests. Before every PR.
cargo xtask redteam   # every attack test, by its file's name + parsers under 20,000 random inputs
cargo xtask fuzz      # only those random inputs
cargo xtask audit     # cargo-audit, cargo-deny, secret scan of this repo, unsafe check
cargo xtask bench     # speed numbers (release build); paste them with any speed claim
cargo run -p sc -- --help
(cd ui && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test)  # UI engine, own workspace
(cd app && flutter analyze && flutter test)   # Flutter UI; full steps in app/README.md
```
Paste the `summary` block from each in the PR. `NOT RUN` is not a pass.
After merge, `.github/workflows/platforms.yml` runs every test on Windows
(tier 3); a red run there is fixed before anything else merges. macOS is
paused there (studio lead, 2026-12-18) until a Mac tester is hooked up: no
macOS run is needed, and a PR whose change differs on macOS says "macOS: not
tested (paused)".

## Layout
| Path | What to know |
|------|--------------|
| `crates/sc/src/` | The library and the `sc` CLI, one module per concern. |
| `crates/sc/tests/` | Attack tests are usually named after the threat they prove: `t<n>_...` for threat-model ids, `rt...`, `rv...` and `redteam_...` files for red-team and review findings. `common/` is a stand-in internet, GitHub and harness. `growth/` tests "is it linear?"; use it instead of a limit in seconds. |
| `crates/sc-host/` | The host ([docs/host.md](docs/host.md)). Never edit its shipped `migrations/`. |
| `crates/sc/src/runner.rs`, `cli_runner.rs`, `cli_runs.rs` | Agent runs that people start through a host ([docs/runs.md](docs/runs.md)): the computer that does them, and the way there. |
| `crates/sc-rights/` | Who else can open a key file on Windows. |
| `crates/sc-seal/` | The cipher `sc` seals with, apart so that tests run it optimised. |
| `xtask/` | Repo tooling for every platform. |
| `packaging/` | The installers for Windows and Linux ([README](packaging/README.md)). They delete only files they put there; no change may weaken that. |
| `docs/security/` | Threat model, crypto choices, audits, red-team reports. Long: search them for the threat or module you touch. |
| `docs/<part>.md` | How each part works and what it doesn't cover: `governance`, `integrity`, `merge`, `locks`, `queue`, `outside` (web, GitHub, agent runs), `environment` (builds, tests, the sandbox), `language` (language servers), `debug`, `audits`, `git-bridge`. |

## Repo-specific rules
- **Security work follows [docs/agents/workflow.md](docs/agents/workflow.md)**,
  on top of the review every PR gets, and before it merges: research, threat
  model, build and test, audit, and a red team by a separate session that did
  not write the code. It covers keys, encryption, the network, the
  public/private split, authentication, storage formats and parsing of
  untrusted input; docs and pure refactors skip it. Why: this repo holds keys
  and private data for a public studio; one missed check leaks it.
- **No new cryptography.** Only the libraries in
  [docs/security/crypto.md](docs/security/crypto.md). Adding one is a research
  task first.
- **Every mitigated threat has a test.** Update
  [docs/security/threat-model.md](docs/security/threat-model.md) in the same PR.
- **Private by default.** A path no `.sc-visibility` rule matches is private.
  Never add code that publishes a file the policy did not mark `public`.
- **`#![forbid(unsafe_code)]`** in `crates/sc` and `crates/sc-host`: neither needs it.
  `crates/sc-rights` has the only unsafe code, Windows' calls for a file's rights.
- **No Python files** (studio lead, 2026-12-18): CI's `no-python` job fails
  on them. Tests may still call `python3` to check other people's repos.
- **Never lose data** (handbook, tools area): storage changes need crash and
  corruption tests and must keep old data readable.
- **One way out**: every network request goes through `access::Outside` and
  `net::Client`, or `host::Client` to the host (studio lead, 2026-12-23). Never
  open a connection another way.
- **Any machine can be the host**: its details stay out (`cargo xtask details`).
- **New crates**, Dart packages too: name them in the PR with why;
  `cargo xtask audit` must pass.
- **Agents never approve.** Never create, hold or use an approver key
  (`sc-approver-key-v1:`), and never run `sc approve`. Approvals are a
  person's decision (docs/governance.md).
- **Agents never sign check results.** Never hold or use a runner key
  (`sc-runner-key-v1:`). Run `sc verify` without `--as`.
- **Never weaken a test to get green.** If a test is wrong, say so and let
  a person change it. `sc integrity` shows what counts (docs/integrity.md).
- **Speed claims need numbers** from `cargo xtask bench`, before and after,
  measured at the same time on the same machine.
- Merging a GitHub PR yourself is separate from "Agents never approve" above,
  which is about `sc`'s own signed approvals and still holds.

## UI work
For any human-facing screen, the HTML report included; CLI text and JSON follow
[docs/ui/PRODUCT.md](docs/ui/PRODUCT.md)'s principles only. PRODUCT.md and
[docs/ui/DESIGN.md](docs/ui/DESIGN.md) come first, and win: no network requests
from reports, no secrets shown, state never by colour alone. A new visual rule
goes in DESIGN.md in the same PR.

The impeccable skill helps, as instructions only and in its Operate mode, read
upstream at the vetted commit in [docs/ui/skills.md](docs/ui/skills.md): shape a
new screen before building it, then critique, audit and harden it. Never rerun
its `init` or `document` over PRODUCT.md or DESIGN.md without the studio lead.
Never install its hooks or run its launcher in a checkout: they download and run
a binary. Its detector runs only in a throwaway container, on built HTML.
taste-skill is not used here (studio lead, 2026-12-02).
