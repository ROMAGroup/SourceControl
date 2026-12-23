# SourceControl app

SourceControl's desktop UI in Dart (compiled ahead of time) and Flutter.
It shows what `sc` reports and asks `sc` to do every action; no version
control logic lives here. Agents can read, parse, drive and watch every
screen (handbook standards/agent-operable-ui.md).

Two screens, with tabs between them (Ctrl+1 and Ctrl+2):
- **Changes**: what changed here and who may see it, the lines of each file,
  commit, history, undo and redo, and settling a merge that clashes
  (`sc status`, `diff`, `commit`, `log`, `show`, `undo`, `conflicts`,
  `resolve`, `journal`, `merge --abort`). A merge that clashes in
  `.sc-visibility` itself is settled with `sc`: until then nothing can be
  listed, and the screen says which commands do it.
- **Branches**: what each branch brings and whether it would merge or clash;
  merge it, go to it, or make one (`sc overlap`, `merge`, `switch`).

The repository's name in the rail (Ctrl+O) leads to the ones opened before
and to the folders of this computer, to open another or to start one. The
last eight are kept in `app-recent.json` in the person's own SourceControl
folder (`$SC_HOME`, else `~/.sc`). What was typed about the changes waits in
its repository until the app closes. A repository is not started inside
another one, nor in the home folder, where `sc` keeps its settings.

What is chosen in a list opens beside it; in a window under 900 px it covers
the list, and Back or Escape returns. F5 or Ctrl+R reads again; so does
coming back to the window. Ctrl+Enter commits from the message box.

Before it changes anything, a screen looks again. A commit stops when the
branch, its last commit or the merge is another one, when a file is new or
changed in another way, or when the lines that are open are others now. New
lines in a file that is listed but not open go along. Undo and leaving a merge
stop when the branch, its last commit or the merge is another one; taking a
side also when the file was edited since. A merge stops when either branch
has another last commit; making a branch when you are on another one. It then
does nothing and says so.
A second press within 0.7 seconds of a change to what is under it is ignored
(event `ignored`). Opening or closing something is such a change, and so is
anything done or refused on Branches: wait, or look for the event.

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
folder, or say where it is with `--sc` or `SC_BIN`. Start it in a repository
or with `--repo DIR`; started anywhere else, as from a menu, it opens the last
one. `--screen branches` opens on another screen.
`linux/` and `windows/` are what `flutter create` makes; only names changed.
`platforms.yml` builds and starts both.

## For agents
| Need | How |
|---|---|
| Read a control | `Semantics.identifier`. Everywhere: `open-folder`, `branch`, `screen:<name>`, `refresh`, `error`, `notice`, `dismiss`, `back`, `file:<path>`, `diff`. Changes: `change:<path>`, `message`, `commit`, `commit-public`, `filter`, `undo`, `commit:<first 12 of id>`, `older`, `take-ours`, `take-theirs`, `take-both`, `take-asks`, `take-yes`, `take-no`, `merge`, `abort-merge`, `abort-merge-yes`, `keep-merging`. Branches: `on:<branch>`, `new-branch`, `create-branch`, `switch`, `merge`. Folders: `recent:<path>`, `typed`, `go`, `up`, `folder:<path>`, `open-here`, `make-here`, `keep-folder`. |
| Parse the screen | `AppModel.dumpState()` (the screen showing; `--screen changes` or `branches`), schema `roma.ui-state/1`; in a running app the `ext.roma.state` service extension (with `--agent`), or `--dump-state` to print it once and exit. Each open file has `read`: the `sc` command that prints its lines. |
| Find a row far down | Only rows near the screen exist as controls; the state dump lists all of them. Scroll to one before acting: `tester.scrollUntilVisible(row, 400, scrollable: find.descendant(of: find.byType(CustomScrollView).first, matching: find.byType(Scrollable)).first, maxScrolls: 10000)`; for a row above, make 400 negative. |
| Act | Tap by identifier (`find.bySemanticsIdentifier`), or Tab and Enter. The same reads work without the app: `sc status --json`, `sc diff --json --patch --path=FILE`, `sc log --json`, `sc overlap --json`. |
| Watch | `--agent` writes one JSON line per action, state change and error to stderr, `shown` once the first frame is on the screen, and `broken` when the app itself fails. |
| Simulate | `FakeScSource`, a `Disk` of made-up folders and an injected clock (see `test/`). |

Rules: every tappable widget has an identifier that is also in the state
dump (a test fails otherwise); the dump holds paths and messages, never file
contents; only SDK packages, so a new package is named in the PR with why.
