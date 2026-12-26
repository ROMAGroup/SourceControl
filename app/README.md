# SourceControl app

SourceControl's desktop UI in Dart (compiled ahead of time) and Flutter.
It shows what `sc` reports and asks `sc` to do every action; no version
control logic lives here. Agents can read, parse, drive and watch every
screen (handbook standards/agent-operable-ui.md).

Eight screens, with tabs between them (Ctrl+1 to Ctrl+8):
- **Code**: the files, an editor, and the project's build, tests and other
  commands with what they print; places in files that the output names open
  with a press (`sc files`, `sc build`, `sc test`, `sc exec`, `sc jobs`).
  Running a command saves what is open first, and Ctrl+S saves. A file that
  someone else changed is never run over without asking. Finding, replacing
  and several cursors: [The editor](#the-editor). Files over 4 MB do not open.
- **Changes**: what changed here and who may see it, the lines of each file,
  commit, history, undo and redo, and settling a merge that clashes
  (`sc status`, `diff`, `commit`, `log`, `show`, `undo`, `conflicts`,
  `resolve`, `journal`, `merge --abort`). A merge that clashes in
  `.sc-visibility` itself is settled with `sc`: until then nothing can be
  listed, and the screen says which commands do it.
- **Branches**: what each branch brings and whether it would merge or clash;
  merge it, go to it, or make one (`sc overlap`, `merge`, `switch`).
- **Agents**: give an agent a task in one of the agent programs installed
  here, and see every run: how it ended and why, what to look at first, how
  the build and tests went, what the agent says, the files it changed and
  their lines, what is not on its branch, and what it reached outside. Merge
  its work from here too, or stop it (`sc agent harnesses`, `agent run`,
  `agent stop`, `agent list`, `agent show`, `overlap`, `merge`).
- **Landing**: the line for `main` ([docs/queue.md](../docs/queue.md)): what
  came back and why, what is being tested, who is next, and whether `main`
  works. Put the branch you are on in line, open one that came back here with
  the newest `main` in it, put one first or take one out, stop and go on
  (`sc queue`, `switch`, `pull`, `merge`). It follows the queue by itself while
  it shows: every 3 seconds while something moves, else every 12. Its tests are
  run by a lander, which a person starts with `sc queue run`; one without a
  sandbox is said to be one, and so is one whose sandbox stops only writes.
- **Environment**: how the project is set up, built and tested, variables,
  secrets (which are set, never what they are), settings, and what was
  changed, by whom, with undo (`sc env`, `sc settings`). A setting is said in
  words (`lib/env_words.dart`), with the name that `sc` has for it below.
- **Imports**: what was brought in from elsewhere, its licence, what you
  edited since, and what a person should look at before it ships. Look for
  newer files, and update one import at a time (`sc origins list`,
  `origins update`).
- **Private files**: your key and vault, their backups, and who can read this
  repository's private files: let somebody in, take somebody out, accept who let
  you in (`sc private status`, `setup`, `recovery`, `backup`, `recover`, `share`,
  `remove`, `accept`; [what they do](../docs/private-files.md#keys-and-backups)).
  Each change first says what will happen, by name, and asks. The app never has a
  secret key: `sc` puts it into a file. A box into which one is pasted is emptied.
  Every change here is a person's: for an agent the buttons are off.

A run started here has the settings of the Environment screen: every
permission, in the sandbox, in its own copy of your last commit without
private files. What a command lacked there is said with it. For anything
else, such as a model or fewer sites, start it with `sc`; it shows here all
the same. While a run works, or one started here is not listed yet, and
Agents is showing, the app looks every 5 seconds whether one came or ended. A task that
could not start comes back into the box of its repository, with the reason
above it; when another is being written there, it comes after that one is
started (`waiting` in the dump). When another repository was opened meanwhile,
it waits there. What agents may reach is
[docs/outside.md](../docs/outside.md#what-agents-may-reach).

Looking for newer files changes nothing here, and works only for imports from
GitHub. Beside Update stands what to know first: files where your edits and the
newer ones meet, and a licence that changed. When only the licence changed,
Update brings the record up to date. What was found goes away when the import
is gone or came to another commit. An update keeps your edits and
commits nothing: where they meet the newer ones the app says how many files
need you, and Changes shows all that came.

The repository's name in the rail (Ctrl+O) leads to the ones opened before and
to the folders of this computer, to open another or to start one. The last
eight are kept in `app-recent.json` in the person's own SourceControl folder
(`$SC_HOME`, else `~/.sc`). A repository is not started
inside another one, nor in the home folder, where `sc` keeps its settings, nor
where that cannot be told: the folder cannot be read, or its disk does not
answer in 3 seconds. Then the app says so, and asks again with Refresh. A part
of a way that is typed counts from the folder that is shown.

What was typed about the changes, a task for an agent and files that are not
saved wait in their repository when another one is opened, and the app says so.
They are also kept on this computer, a second after they were typed (up to ten
where the text is so long that writing it takes a while): in
`app-unsaved/` in the same SourceControl folder, which only the person can
read. So they are back when the app opens that repository again, also after a
crash, still not saved. They go away there once they are saved. A file that
someone else changed meanwhile asks which version to keep. When two windows of
one repository both ended with text for one file, the second text comes back as
`<file>.unsaved-2`.

Closing the window with files that are not saved asks first: save them and
close, close and save later, or go back. Where the text could not be kept, the
second one says "Close and lose it". The app says so at once, too: when that
folder cannot be written, the disk is full, or one repository has more than 64
million letters that are not saved. "Save and close" saves the files of the
repository that is open, and closes only when what was typed in the others is
kept. Closing waits up to 5 seconds for a save, and as long for a disk that does
not answer; then it asks too.

At its start the app says what waits for other repositories, and the list of
repositories (Ctrl+O) shows it, files, message and tasks: open one to go on,
read what waits and copy it, or delete it, also for a repository that is not
there any more. Deleting asks first. What is damaged can be read as it lies
there.

`app-unsaved/` has the mark by which many backup programs leave a folder out
(`CACHEDIR.TAG`; for example `--exclude-caches` in restic, Borg and tar). A
program that does not know it, or that syncs your home folder, has to be told
to leave out `app-unsaved` itself: its text is in the clear, also that of
private files.

An `sc` that only reads is ended after 2 minutes without an answer, or after an
hour where it reads every changed file or tries every branch (`status`, `diff`,
`conflicts`, `overlap`, `files search`). One that changes something is never
ended half way: after 10 minutes (an hour for a commit or a merge, which may
test the project first) the app stops waiting and says that it may still be
running. An agent's run is waited for until it ends. Another repository can be
opened meanwhile, but not before something that was done, and the look after it,
is over.

What is chosen in a list opens beside it; in a window under 900 px it covers
the list, and Back or Escape returns. F5 or Ctrl+R reads again; so does coming
back to the window. Tab stops at a run or a list of imports that is taller than
its box, and the arrows, Page Up and Down, Home and End scroll it. Ctrl+Enter
commits from the message box and starts the agent from the task box.

Before it changes anything, a screen looks again. A commit stops when the
branch, its last commit or the merge is another one, when a file is new or
changed in another way, or when the lines that are open are others now. New
lines in a file that is listed but not open go along. Undo and leaving a merge
stop when the branch, its last commit or the merge is another one; taking a
side also when the file was edited since. A merge stops when either branch
has another last commit; making a branch when you are on another one; an
update when it would bring something else than was shown. It then does nothing
and says so.
A second press within 0.7 seconds of a change to what is under it is ignored
(event `ignored`). So is a second press on the same row: a double click opens
it, and does not close it again. Opening or closing something is such a change, and so is
anything done or refused on Branches, and an update. Merge also waits that long
after it comes on the screen. Wait, or look for the event.

## The editor
Only the lines in sight are drawn, so a file of 4 MB is written in as easily
as a short one. Each file keeps its cursors, its place and its way back while
it is open. Characters nobody can see are named, as `<U+202E>`.

| Keys (Cmd for Ctrl on macOS) | |
|---|---|
| Ctrl+F, Ctrl+H | Find in this file, with what is chosen; Replace too |
| Enter or F3, with Shift | The next place, the one before |
| Ctrl+D | Choose the word, then the next place that holds it as well |
| Ctrl+Shift+L | Choose every place that holds it |
| Ctrl+Alt+Up or Down, Alt+click | One more cursor (a second Alt+click takes it away) |
| Escape | Back to one cursor, then close Find; in the Find bar, back to the text |
| Tab | Write an indent, or move the chosen lines; Shift+Tab leaves the editor |

Everything typed, pasted or taken out happens at every cursor, and Ctrl+Z
takes it back as one step. A paste of as many lines as there are cursors
gives each its own. **A cursor at each** in the Find bar puts one at every
place found. **Pattern** is a regular expression of Dart's; in Replace, `$1`
and `$&` stand for what it found, `\n` and `\t` for a new line and a tab. One
that takes over 3 seconds is given up.

### Language help
With a language server that you have and turned on for this project
([docs/language.md](../docs/language.md)); before that, a line under the
buttons asks. Errors have a wavy line and stand in a list; one in sight that
the mouse rests on says what it is.

| Keys | |
|---|---|
| F8, Shift+F8 | The next problem, the one before |
| Ctrl+I, or the mouse resting on it | What a name is |
| F12, Ctrl+click | Where it is defined; Alt+Left goes back |
| Ctrl+Space, or writing on | What could come next: up and down, Enter or Tab takes it, Escape closes |

A definition outside the project opens to read only.

### Debugging
With a debugger that you have ([docs/debug.md](../docs/debug.md)). Press
beside the number of a line to stop there: a red disc. Write the command under
the editor and press Debug instead of Run. At a stop the line has an arrow, and
the panel below shows the variables, the calls and what was printed. A press
on a value opens it, one on a call goes to it. A diamond stops only when what
you wrote holds; a ring is a line where the program has nothing to stop at. They
are there when the app opens the repository again (kept in `app-unsaved/`, as
what you wrote there can be of a private file). Nothing starts by that.

| Keys | |
|---|---|
| F9 | Stop at this line, or no more |
| F5, Shift+F5 | Go on, end it (only while a program is debugged) |
| F10, F11, Shift+F11 | Step over, into, out |
| F6 | Pause |

## Build and test
```sh
cargo build -p sc                  # from the repo root
cd app
flutter pub get --enforce-lockfile
dart format --output=none --set-exit-if-changed lib test
flutter analyze
SC_BIN="$PWD/../target/debug/sc" flutter test   # headless, no GPU
```
Without `SC_BIN` the tests against a real `sc` are skipped, and say so. CI sets it:
where `CI` is set and it names no `sc`, a test fails. With
`sc-host` built beside it (`cargo build -p sc-host`), one also lets somebody in
and takes them out on a real host.

To give the app another icon, put your picture in the place of
[icon/icon.png](icon/icon.png) (square, 1024 x 1024) and run `icon/make.sh`: it
makes the files for Windows and Linux. This one is an S out of the three
colours of the strip that shows who sees what.

Not there yet:
- A macOS folder (macOS is paused).
- The scrolling budget in [docs/ui/engine.md](../docs/ui/engine.md) is not
  measured yet.

## The program
Installers for Windows and Linux put the app and `sc` on a computer:
[packaging/README.md](../packaging/README.md). By hand:
```sh
flutter build windows --release    # or linux; needs that system's C++ tools
                                   # (Linux: ninja, GTK 3's development files)
```
The program is in `build/windows/x64/runner/Release/` (`sourcecontrol.exe`)
or `build/linux/x64/release/bundle/` (`sourcecontrol`). Put `sc` in the same
folder, or say where it is with `--sc` or `SC_BIN`. Start it in a repository
or with `--repo DIR`; started anywhere else, as from a menu, it opens the last
one. `--screen branches` opens on another screen (it starts on Code).
`linux/` and `windows/` are what `flutter create` makes; only names changed.
`platforms.yml` builds and starts both.

## For agents
| Need | How |
|---|---|
| Read a control | `Semantics.identifier`: [the list](#controls) |
| Parse the screen | `AppModel.dumpState()` (the screen showing; `--screen NAME` for another), schema `roma.ui-state/1`; in a running app the `ext.roma.state` service extension (with `--agent`), or `--dump-state` to print it once and exit. Each open file has `read`: the `sc` command that prints its lines. |
| Find a row far down | Only rows near the screen exist as controls; the state dump lists all of them. Scroll to one before acting: `tester.scrollUntilVisible(row, 400, scrollable: find.descendant(of: find.byType(CustomScrollView).first, matching: find.byType(Scrollable)).first, maxScrolls: 10000)`; for a row above, make 400 negative. |
| Act | Tap by identifier (`find.bySemanticsIdentifier`), or Tab and Enter. The same reads work without the app: `sc status --json`, `sc diff --json --patch --path=FILE`, `sc log --json`, `sc overlap --json`, `sc agent list --json`, `sc agent show RUN --json`, `sc origins list --json`, `sc files list --json`, `sc env show --json`, `sc jobs list --json`, `sc queue --json`. |
| Write in a file | `editor` is a text field: set its text or its selection (`tester.semantics.setText`, `setSelection`). Of a file over 60,000 letters its value is the lines in sight, or the part in sight of a line that is longer than that. `editor` in the dump has every cursor's line and column, from 1, and under `find` what is looked for and how many there are. |
| Language help | `language` in the dump says how the server stands (`off`, `starting`, `ready`, `asleep`, `ended`), how many errors and warnings there are and where. Their words are not in the dump, since they can hold some of a private file: they are the labels of the `problem:<n>`, `completion:<n>` and `about-text` controls on the screen (tap `problems` for the first). `sc language errors FILE --json` says it without the app. Turning a server on is a person's to do: an agent's app is refused. |
| Debug | `debug` in the dump says how it stands (`state`: `building`, `starting`, `running`, `stopped`, `ended`; `reason`), the calls with their files and lines, and the lines to stop at (`ok` false: no place for it). Names, values, output and commands are not in the dump, since they can hold something private: they are the labels of the `value:` and `frame:` controls on the screen (tap `debugger` first). `sc debug run --json` says it without the app. |
| Watch | `--agent` writes one JSON line per action, state change and error to stderr, `shown` once the first frame is on the screen, `asks` when it waits for an answer before closing, and `broken` when the app itself fails. |
| Start an agent | A person's: `sc` refuses it to an agent. Write in `task`, tap `harness:<name>` unless `harness` in the dump is the one you want, tap `start`. The new run is the first of `runs`; its `outcome` is `running` until it ends. Tap `run:<id>` to fill `reached` (or `unreached`, when that could not be read) and `work`, then `merge` takes it; `stop-run` ends one that is still working. |
| Land a branch | On that branch, tap `add`; read `came_back`, `waiting` and `done` (`stands`, `why`, `clash`). Tap `queue:<number>` of one that came back, then `bring`, mend it, commit, `add`. `first`, `stop` and `resume` are a person's: they are not there when an agent watches or drives the app (`--agent`) or `SC_AGENT` is set. |
| Update an import | Tap `look`, read `newer`, `newer_conflicts` and `newer_warnings` of the import, then tap `update:<record>`. |
| Know what is a person's | Controls with `"person_only": true` in the dump: every change on Private files. They are off when an agent watches or drives the app (`--agent`), or `sc` works for one (`person_can_act` is false). With `--agent` every `sc` the app starts is told so (`SC_AGENT`, `app` unless it is set already): it refuses what is a person's on every screen, puts the agent's name in the history, and opens private files only with a vault that was set for the agent. Who can read, what is missing and what waits is in the dump all the same. |
| Simulate | `FakeScSource`, `FakeAgentsSource`, `FakeCodeSource`, `FakeLandingSource`, `FakePrivateSource`, a `Disk` of made-up folders and an injected clock (see `test/`). |

### Controls
| Where | Identifiers |
|---|---|
| Everywhere | `open-folder`, `branch`, `screen:<name>`, `refresh`, `error`, `notice`, `dismiss`, `back`, `file:<path>`, `diff` |
| Code: files and editor | `find`, `search`, `clear-find`, `create`, `folder:<path>`, `hit:<path>:<line>`, `open:<path>`, `editor`, `save`, `revert`, `overwrite`, `close`, `delete` |
| Code: Find and Replace | `find-here`, `find-text`, `find-previous`, `find-next`, `find-cursors`, `find-case`, `find-words`, `find-pattern`, `find-replace`, `replace-text`, `replace`, `replace-all`, `find-close` |
| Code: language help | `problems`, `next-problem`, `about`, `definition`, `complete`, `go-back`, `language-on`, `language-ask`, `language-later`, `language-again`, `language-off`, `problem:<n>`, `completion:<n>`, `definition:<n>`, `about-text` |
| Code: debugging | `debug`, `debugger`, `debug-this:<n>`, `debug-go`, `debug-over`, `debug-into`, `debug-out`, `debug-pause`, `debug-stop`, `stop-here`, `stop-if`, `stop:<path>:<line>`, `drop-stop:<path>:<line>`, `frame:<n>`, `thread:<id>`, `value:<n>[.<n>...]` (more of a list ends in `.+`), `watch`, `add-watch`, `drop-watch:<n>` |
| Code: commands | `task:<name>`, `command`, `run`, `stop`, `job:<id>`, `place:<path>:<line>` |
| Changes | `change:<path>`, `message`, `commit`, `commit-public`, `filter`, `undo`, `commit:<first 12 of id>`, `older`, `take-ours`, `take-theirs`, `take-both`, `take-asks`, `take-yes`, `take-no`, `merge`, `abort-merge`, `abort-merge-yes`, `keep-merging` |
| Branches | `on:<branch>`, `new-branch`, `create-branch`, `switch`, `merge` |
| Agents | `task`, `harness:<name>`, `start`, `run:<id>`, `stop-run`, `merge` |
| Landing | `add`, `queue:<number>`, `bring`, `first`, `remove`, `remove-now`, `remove-cancel`, `stop`, `reason`, `stop-now`, `stop-cancel`, `resume` |
| Environment | `line:<line>`, `part:<word of .sc-env>`, `line-name`, `line-value` (which of the two there are goes by the part), `put-line`, `drop-line` (takes out the chosen line), `var-name`, `var-value`, `set-var`, `use-var:<name>`, `remove-var:<name>`, `secret:<name>`, `secret-name`, `secret-value`, `set-secret`, `remove-secret:<name>`, `setting:<name>[:<value>]`, `save-setting:<name>`, `reset-setting:<name>`, `undo:<id>` |
| Imports | `look`, `import:<record>`, `update:<record>` |
| Private files | `copy-key`, `recovery-file`, `make-vault`, `close-key`, `recover-file`, `recover-from`, `recover`, `start-again`, `backup-folder`, `back-up`, `check-file`, `check-recovery`, `new-recovery`, `ask-host`, `remove:<name>`, `keep:<name>`, `share-name`, `share-key`, `let-in`, `accept-name`, `accept-key`, `accept`, `begin-list`, `yes`, `no` |
| Folders | `kept:<path>`, `read:<id>`, `copy:<n>` and `read-close` (while something is read, only these), `forget:<id>`, `forget-yes`, `forget-no`, `recent:<path>`, `typed`, `go`, `up`, `folder:<path>`, `open-here`, `make-here`, `keep-folder` |
| Closing the app | while it asks, only `save-and-close`, `close-anyway` and `stay`; `leaving` in the dump says which files are not saved, and whether they are kept (`kept`) |

Rules: every tappable widget has an identifier that is also in the state
dump (a test fails otherwise); the dump holds paths, messages, tasks,
settings and what agents said, never file contents, output or secrets, and of
Private files only which boxes have something in them; only SDK packages, so a new package is named in the PR with why.
