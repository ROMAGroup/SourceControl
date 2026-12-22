# SourceControl

ROMA's own version control system, built for AI agents first and still usable
by people. Public repositories can hold private work: private files reach the
server only encrypted. Source-available, all rights reserved (see LICENSE).

Org context: read https://github.com/ROMAGroup/About/blob/main/AGENTS.md first.
How to work: https://github.com/ROMAGroup/DevelopmentHandbook/blob/main/AGENTS.md
Cross-repo rules: https://github.com/ROMAGroup/About/blob/main/working-across-repos.md
Every PR: run Rivet's change passport first ([rivet.md](https://github.com/ROMAGroup/DevelopmentHandbook/blob/main/standards/rivet.md)), then
review it with a fresh subagent, record the verdict and merge with the handbook's
`tools/merge_pr.py` ([review-before-merge.md](https://github.com/ROMAGroup/DevelopmentHandbook/blob/main/standards/review-before-merge.md)).

This file is the single source of truth for agent instructions in this repo.
`CLAUDE.md` and `GEMINI.md` only import it. Edit this file, never those two.

## Status
Offline version control with business controls, on top of the security
foundation.
- **History** (`repo`, `merge`): commits, branches, three-way merge, undo,
  and a hash-chained journal.
- **Governance** (`gov`): protected branches and paths, owners, signed human
  approvals, freezes, agent deny rules, legal hold and evidence export.
- **Test integrity** (`integrity`): detects weakened tests, replays the
  original tests, signed check results, held-out tests.
- **Sync**: clone, push and pull between directories; the receiving side
  applies its own rules.
- **Foundation:** sealing and keys, the encrypted vault, wire framing, TLS
  1.3 transport, the public/private/never policy, the secret scanner, the
  `sc` CLI and the HTML report.

There is no network server or review UI yet. The desktop UI has started in
`app/` (one screen, no desktop build yet): Dart (AOT) + Flutter, usable by agents as fully as by people (studio lead, 2026-12-18;
handbook standards/agent-operable-ui.md). scui, the earlier Rust UI engine
prototype in `ui/`, gets no new work; its code stays for reference.
Flutter's budgets, including about 280 MB idle memory (studio lead,
2026-12-19), are in [docs/ui/engine.md](docs/ui/engine.md). What to build next: [BUILD.md](BUILD.md).

## Build and test
```sh
cargo xtask check     # fmt --check, clippy -D warnings, all tests. Before every PR.
cargo xtask redteam   # attack suite + parsers under 20,000 random inputs
cargo xtask fuzz      # only those random inputs; CI runs check + fuzz so the suites run once
cargo xtask audit     # cargo-audit, cargo-deny, secret scan of this repo, unsafe check
cargo xtask bench     # speed numbers (release build); paste them with any speed claim
cargo run -p sc -- --help
(cd ui && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test)  # UI engine, own workspace
(cd app && flutter analyze && flutter test)   # Flutter UI; full steps in app/README.md
```
Paste the `summary` block from each in the PR. `NOT RUN` is not a pass.
The summary times each step; CI fails a job that breaks the handbook's
[speed budgets](https://github.com/ROMAGroup/DevelopmentHandbook/blob/main/standards/speed.md)).
After merge, `.github/workflows/platforms.yml` runs every test on Windows
(tier 3); a red run there is fixed before anything else merges. macOS is
paused there (studio lead, 2026-12-18) until a Mac tester is hooked up: no
macOS run is needed, and a PR whose change differs on macOS says "macOS: not
tested (paused)".

## Layout
| Path | What goes there |
|------|-----------------|
| `crates/sc/src/` | Library and `sc` CLI. One module per concern (`crypto`, `vault`, `packet`, `transport`, `policy`, `scan`, `config`, `report`, `repo`, `merge`, `gov`, `integrity`, `audit`); history commands in `cli_repo.rs`. |
| `crates/sc/tests/redteam.rs` | One test per attack: `t<n>_...` for threat-model ids, `rt_...` for red-team findings. |
| `crates/sc/tests/transport.rs` | TLS tests over loopback with a throwaway CA. |
| `crates/sc/tests/history.rs` | History and governance tests; attacks named `t4x_...`/`t5x_...` after threat ids. |
| `crates/sc/src/{net,access,web}.rs` | Everything that goes outside: the one HTTPS client, agent limits, reading pages ([docs/outside.md](docs/outside.md)). |
| `crates/sc/src/github*`, `origin.rs`, `cli_github.rs` | GitHub: signing in, looking around, importing files or history; where imports came from and their licences. |
| `crates/sc/src/{agent,cli_agent,mcp,running}.rs` | Running an agent in a harness, in its own copy; the tools it gets, over MCP; ending all of it together. |
| `crates/sc/tests/{outside,github,agent,rt94,rt94b,rt_github,rt_agent}.rs`, `tests/common/` | The real `sc` against a stand-in internet, GitHub and harness; `rt*` from red teams. |
| `crates/sc/tests/integrity.rs` | Test integrity, checks, the new merge and sync; attacks named `t6x_...`. |
| `crates/sc/examples/bench.rs` | The benchmark behind `cargo xtask bench`. |
| `docs/governance.md` | How business control works and its limits. |
| `docs/integrity.md` | How test cheating is detected and prevented, and what it misses. |
| `docs/merge.md` | How merging works and why. |
| `docs/audits.md` | Audits and red teams a project defines, and the example in `docs/audits/`. |
| `xtask/` | Cross-platform repo tooling (`cargo xtask ...`). |
| `scripts/no-python.sh` | CI's Python ban; `no-python-test.sh` tests it. |
| `docs/agents/` | Security workflow and role briefs for agents. |
| `docs/security/` | Threat model, crypto choices, data placement, research, audits, red-team reports. |
| `ui/` | scui, the frozen UI engine prototype: `scui/` core, `shell/` window and `listbench`, `bench/` (`measure`, the benchmark runner, and its results), `baseline/` GPUI comparison app. Own Cargo workspace. |
| `app/` | The Flutter desktop UI: shows what `sc` reports, agent-operable ([app/README.md](app/README.md)). |
| `docs/ui/` | Product and design context for any human-facing UI; `engine.md` for scui. |
| `BUILD.md` | Brief for the next build stage. No decisions in it. |

## Repo-specific rules
- **Security work follows [docs/agents/workflow.md](docs/agents/workflow.md)**:
  research, threat model, build and test, audit, red team. The red team is a
  fresh agent session that did not write the code. Why: this repo holds
  keys and private data for a public studio; one missed check leaks it.
- **No new cryptography.** Only the libraries in
  [docs/security/crypto.md](docs/security/crypto.md). Adding one is a research
  task first.
- **Every mitigated threat has a test.** Update
  [docs/security/threat-model.md](docs/security/threat-model.md) in the same PR.
- **Private by default.** A path no `.sc-visibility` rule matches is private.
  Never add code that publishes a file the policy did not mark `public`.
- **`#![forbid(unsafe_code)]`** in `crates/sc`. Why: nothing here needs it.
- **No Python files** (studio lead, 2026-12-18): CI's `no-python` job fails
  on them. Tests may still call `python3` to check other people's repos.
- **Never lose data** (handbook, tools area): storage changes need crash and
  corruption tests and must keep old data readable.
- **One way out**: every network request goes through `access::Outside` and
  `net::Client`. Never open a connection another way.
- **New crates**: name them in the PR with why; `cargo xtask audit` must pass.
- **Agents never approve.** Never create, hold or use an approver key
  (`sc-approver-key-v1:`), and never run `sc approve`. Approvals are a
  person's decision (docs/governance.md).
- **Agents never sign check results.** Never hold or use a runner key
  (`sc-runner-key-v1:`). Run `sc verify` without `--as`.
- **Never weaken a test to get green.** If a test is wrong, say so and let
  a person change it. `sc integrity` shows what counts (docs/integrity.md).
- **Speed claims need numbers** from `cargo xtask bench`, before and after,
  measured at the same time on the same machine.
- **Security work also needs a red team by a separate session** before it
  merges, on top of the review every PR gets (see the top of this page).
  Merging a GitHub PR yourself is separate from "Agents never approve" above,
  which is about `sc`'s own signed approvals and still holds.

## UI work: impeccable
Applies to any human-facing screen: the HTML report today, and any desktop,
web or development-environment UI from [BUILD.md](BUILD.md). It does not
apply to CLI text output or JSON; those follow [docs/ui/PRODUCT.md](docs/ui/PRODUCT.md)
principles only.

Use [impeccable](https://github.com/pbakaus/impeccable) (vetted at
`e2da060`, see [docs/ui/skills.md](docs/ui/skills.md)) **as instructions,
in this order**:
1. Read [docs/ui/PRODUCT.md](docs/ui/PRODUCT.md) and [docs/ui/DESIGN.md](docs/ui/DESIGN.md).
   They are in impeccable's own format; it reads them as its context files.
   Do not rerun impeccable `init` or `document` over them without the studio lead.
   impeccable's files are not in this repo: read them upstream at the
   vetted commit (`https://github.com/pbakaus/impeccable/tree/e2da060`).
2. Mode is always **Operate**. Read impeccable's `SKILL.md`, then its
   `reference/operate.md`. A new screen also uses its `reference/shape.md`
   to plan before any code.
3. Immediately before editing UI code, read its `reference/craft-floor.md`.
4. After building, run `critique` then `audit` (its `reference/critique.md`
   and `reference/audit.md`) and fix what they find; finish with `harden`
   for errors, empty states and long paths.
5. Record any new visual rule in `docs/ui/DESIGN.md` in the same PR.

Where impeccable and this repo disagree, this repo wins: no network requests
from reports, no secrets shown, state never by colour alone, and the
handbook's "stay inside the task" overrides impeccable's push to "finish the
job" beyond scope.

Do not install impeccable's hooks or run its launcher in a checkout of this
repo: the launcher downloads and runs a native binary, and the hooks run it
on every edit. If you want its detector, run it in a throwaway container on
built HTML only.

**taste-skill is not used** here: it targets marketing websites, not tools
(studio lead's call, 2026-12-02). Reasons in [docs/ui/skills.md](docs/ui/skills.md).
