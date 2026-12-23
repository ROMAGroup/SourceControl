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
- An installer, and a macOS folder (macOS is paused).
- The scrolling budget in [docs/ui/engine.md](../docs/ui/engine.md) is not
  measured yet.

## The program
```sh
flutter build windows --release    # or linux; needs that system's C++ tools
                                   # (Linux: ninja, GTK 3's development files)
```
The program is in `build/windows/x64/runner/Release/` (`sourcecontrol.exe`)
or `build/linux/x64/release/bundle/` (`sourcecontrol`). Put `sc` in the same
folder, or say where it is with `--sc` or `SC_BIN`. Start it in a repository,
or with `--repo DIR`.
`linux/` and `windows/` are what `flutter create` makes; only names changed.
`platforms.yml` builds and starts both.

## For agents
| Need | How |
|---|---|
| Read a control | `Semantics.identifier`: `refresh`, `branch`, `error`, `change:<path>`, `commit:<first 12 of id>`. |
| Parse the screen | `ChangesModel.dumpState()`, schema `roma.ui-state/1`; in a running app the `ext.roma.state` service extension (with `--agent`), or `--dump-state` to print it once and exit. |
| Find a row far down | Only rows near the screen exist as controls; the state dump lists all of them. Scroll to one before acting: `tester.scrollUntilVisible(row, 400, scrollable: find.byType(Scrollable).first, maxScrolls: 10000)`; for a row above, make 400 negative. |
| Act | Tap by identifier (`find.bySemanticsIdentifier`), or Tab and Enter. The same reads work without the app: `sc status --json`, `sc log --json`. |
| Watch | `--agent` writes one JSON line per action, state change and error to stderr, `shown` once the first frame is on the screen, and `broken` when the app itself fails. |
| Simulate | `FakeScSource` and an injected clock (see `test/`). |

Rules: every tappable widget has an identifier that is also in the state
dump (a test fails otherwise); the dump holds paths and messages, never file
contents; only SDK packages, so a new package is named in the PR with why.
