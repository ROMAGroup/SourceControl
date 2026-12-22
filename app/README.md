# SourceControl app

SourceControl's desktop UI in Dart (compiled ahead of time) and Flutter.
It shows what `sc` reports and asks `sc` to do every action; no version
control logic lives here. Agents can read, parse, drive and watch every
screen (handbook standards/agent-operable-ui.md).

So far: one screen, **Changes**, with the branch, changed files with their
visibility, and recent history, from `sc status --json` and `sc log --json`.

## Build and test
```sh
cargo build -p sc                  # from the repo root
cd app
flutter pub get --enforce-lockfile
dart format --output=none --set-exit-if-changed lib test
flutter analyze
SC_BIN="$PWD/../target/debug/sc" flutter test   # headless, no GPU
```
Without `SC_BIN` the test against a real `sc` is skipped; CI sets it.

Not there yet:
- The platform folders, so there is no desktop program to start: the
  options in `lib/main.dart` (`--repo`, `--sc`, `--agent`, `--dump-state`)
  are tested as code only.
- The rows are built all at once. Long lists need lazy rows before the
  scrolling budget in [docs/ui/engine.md](../docs/ui/engine.md) is measured.

## For agents
| Need | How |
|---|---|
| Read a control | `Semantics.identifier`: `refresh`, `branch`, `error`, `change:<path>`, `commit:<first 12 of id>`. |
| Parse the screen | `ChangesModel.dumpState()`, schema `roma.ui-state/1`; in a running app the `ext.roma.state` service extension (with `--agent`), or `--dump-state` to print it once and exit. |
| Act | Tap by identifier (`find.bySemanticsIdentifier`), or Tab and Enter. The same reads work without the app: `sc status --json`, `sc log --json`. |
| Watch | `--agent` writes one JSON line per action, state change and error to stderr. |
| Simulate | `FakeScSource` and an injected clock (see `test/`). |

Rules: every tappable widget has an identifier that is also in the state
dump (a test fails otherwise); the dump holds paths and messages, never file
contents; only SDK packages, so a new package is named in the PR with why.
