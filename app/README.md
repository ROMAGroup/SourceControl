# SourceControl app

SourceControl's desktop UI in Dart (compiled ahead of time) and Flutter.
It shows what `sc` reports and asks `sc` to do every action; no version
control logic lives here. Agents can read, parse, drive and watch every
screen (handbook standards/agent-operable-ui.md).

Five screens, with tabs between them:
- **Code**: the files, an editor, and the project's build, tests and other
  commands with what they print; places in files that the output names open
  with a press (`sc files`, `sc build`, `sc test`, `sc exec`, `sc jobs`). Running
  a command saves what is open first. A file that someone else changed is
  never run over without asking.
- **Changes**: the branch, changed files with their visibility, committing
  them, and recent history (`sc status`, `sc commit`, `sc log`).
- **Agents**: give an agent a task in an installed harness; every run, how
  its build and tests went, the lines it changed, what it left out and
  reached; merge its work, or stop it (`sc agent`). A run started here has
  the settings of the Environment screen: every permission, no private files.
- **Environment**: how the project is set up, built and tested, variables,
  secrets (which are set, never what they are), settings, and what was
  changed, by whom, with undo (`sc env`, `sc settings`).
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
- In the editor: finding in one file, several cursors, language servers, a
  debugger. Files over 60,000 letters have no colours; over 4 MB they do not
  open.
- The rows of Changes, Agents and Imports are built all at once. Long lists need lazy rows before the
  scrolling budget in [docs/ui/engine.md](../docs/ui/engine.md) is measured.

## The program
```sh
flutter build windows --release    # or linux; needs that system's C++ tools
```
The program is in `build/windows/x64/runner/Release/` (`sourcecontrol.exe`)
or `build/linux/x64/release/bundle/` (`sourcecontrol`). Put `sc` in the same
folder, or say where it is with `--sc` or `SC_BIN`. Start it in a repository,
or with `--repo DIR`. `--screen agents` opens on another screen (it starts on Code).
`linux/` and `windows/` are what `flutter create` makes; only names changed.
`platforms.yml` builds and starts both.

## For agents
| Need | How |
|---|---|
| Read a control | `Semantics.identifier`: `screen:<name>`, `refresh`, `where`, `error`; Code: `find`, `search`, `create`, `folder:<path>`, `file:<path>`, `hit:<path>:<line>`, `open:<path>`, `editor`, `save`, `revert`, `overwrite`, `close`, `delete`, `task:<name>`, `command`, `run`, `stop`, `job:<id>`, `place:<path>:<line>`; Changes: `branch`, `message`, `commit`, `change:<path>`, `commit:<first 12 of id>`; Agents: `task`, `harness:<name>`, `start`, `run:<id>`, `stop-run`, `show-diff`, `merge-run`; Environment: `line:<line>`, `line`, `put-line`, `drop-line`, `var-name`, `var-value`, `set-var`, `remove-var:<name>`, `secret:<name>`, `secret-name`, `secret-value`, `set-secret`, `remove-secret:<name>`, `setting:<name>[:<value>]`, `save-setting:<name>`, `reset-setting:<name>`, `undo:<id>`; Imports: `import:<record>`. |
| Parse the screen | `AppModel.dumpState()` (the screen showing; `--screen NAME` for another), schema `roma.ui-state/1`; in a running app the `ext.roma.state` service extension (with `--agent`), or `--dump-state` to print it once and exit. |
| Act | Tap by identifier (`find.bySemanticsIdentifier`), or Tab and Enter. The same reads work without the app: `sc status --json`, `sc log --json`, `sc agent list --json`, `sc origins list --json`, `sc files list --json`, `sc env show --json`, `sc jobs list --json`. |
| Watch | `--agent` writes one JSON line per action, state change and error to stderr. |
| Simulate | `FakeScSource`, `FakeAgentsSource`, `FakeCodeSource` and an injected clock (see `test/`). |

Rules: every tappable widget has an identifier that is also in the state
dump (a test fails otherwise); the dump holds paths, messages, tasks and settings, never file
contents, output or secrets; only SDK packages, so a new package is named in the PR with why.
