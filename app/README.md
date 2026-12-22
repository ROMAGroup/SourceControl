# SourceControl app

SourceControl's desktop UI in Dart (compiled ahead of time) and Flutter.
It shows what `sc` reports and asks `sc` to do every action; no version
control logic lives here. Agents can read, parse, drive and watch every
screen (handbook standards/agent-operable-ui.md).

Three screens, with tabs between them:
- **Changes**: the branch, changed files with their visibility, and recent
  history (`sc status`, `sc log`).
- **Agents**: give an agent a task in an installed harness; every run, what
  it changed, left out and reached, and how to take its work (`sc agent`).
  A run started here has the defaults: no commands, no private files.
- **Imports**: what came from elsewhere, its licence, your edits, and what a
  person should look at before it ships (`sc origins list`).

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
- The rows are built all at once. Long lists need lazy rows before the
  scrolling budget in [docs/ui/engine.md](../docs/ui/engine.md) is measured.

## The program
```sh
flutter build windows --release    # or linux; needs that system's C++ tools
```
The program is in `build/windows/x64/runner/Release/` (`sourcecontrol.exe`)
or `build/linux/x64/release/bundle/` (`sourcecontrol`). Put `sc` in the same
folder, or say where it is with `--sc` or `SC_BIN`. Start it in a repository,
or with `--repo DIR`. `--screen agents` opens on another screen.
`linux/` and `windows/` are what `flutter create` makes; only names changed.
`platforms.yml` builds and starts both.

## For agents
| Need | How |
|---|---|
| Read a control | `Semantics.identifier`: `screen:<name>`, `refresh`, `where`, `error`; Changes: `branch`, `change:<path>`, `commit:<first 12 of id>`; Agents: `task`, `harness:<name>`, `start`, `run:<id>`; Imports: `import:<record>`. |
| Parse the screen | `AppModel.dumpState()` (the screen showing; `--screen changes`, `agents` or `imports`), schema `roma.ui-state/1`; in a running app the `ext.roma.state` service extension (with `--agent`), or `--dump-state` to print it once and exit. |
| Act | Tap by identifier (`find.bySemanticsIdentifier`), or Tab and Enter. The same reads work without the app: `sc status --json`, `sc log --json`, `sc agent list --json`, `sc origins list --json`. |
| Watch | `--agent` writes one JSON line per action, state change and error to stderr. |
| Simulate | `FakeScSource`, `FakeAgentsSource` and an injected clock (see `test/`). |

Rules: every tappable widget has an identifier that is also in the state
dump (a test fails otherwise); the dump holds paths, messages and tasks, never file
contents; only SDK packages, so a new package is named in the PR with why.
