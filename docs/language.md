# Language help

Errors as you write, what a name is, where it is defined and what could come
next. It comes from **language servers**: the programs that the makers of a
language give to editors, and that you may have already. `sc` starts one that
is on your computer, holds it in a sandbox where there is one, and gives what
it says to the app, to agents and to scripts. It installs none.

```sh
sc language                         # which there are, and which are on here
sc language on rust-analyzer        # asks first; `off` turns it off
sc language errors src/main.rs      # exits with 1 when there is an error
sc language hover src/main.rs:12 --at spawn        # or src/main.rs:12:9
sc language definition src/main.rs:12 --at spawn
sc language complete src/main.rs:12:9
```
All take `--json`. In the app: [app/README.md](../app/README.md#language-help).
Agents in an `sc` run have the tool `language`.

| Language | Server | On your PATH |
|---|---|---|
| Rust | rust-analyzer | `rust-analyzer`, also rustup's |
| C, C++ | clangd | `clangd` |
| Go | gopls | `gopls` |
| Python | basedpyright or pyright | `basedpyright-langserver`, `pyright-langserver` |
| TypeScript, JavaScript | TypeScript 7 or later; for an older one typescript-language-server | `tsc`, or `typescript-language-server` with `typescript` beside it |
| Dart | Dart's own, also Flutter's | `dart` |

Another one goes in `~/.sc/language.json`. It wins over one above of the same
name:
```json
[{"name": "zig", "about": "Zig", "programs": ["zls"], "files": {"zig": "zig"}}]
```
`files` gives each file ending the protocol's word for the language; `args`
are its arguments.

## Nothing starts before you say yes
A language server is not only a reader. rust-analyzer builds and runs a
project's build scripts and macros, and others load programs that a project
names. So:
- **Opening a project starts nothing**, also not to ask a server its version.
- **You turn each server on once per project.** The yes is for the program at
  the path you were shown, and is kept on this computer
  ([as secrets are](environment.md#two-halves)): a repository cannot bring
  one. If another program comes first on your PATH, you are asked again.
- **An agent cannot say yes for you.** In its own run it needs none, because
  the server is in its sandbox there. In a run on a
  [host's runner](runs.md#what-a-run-gets) it has those that the runner's owner
  named.

On **Linux with bubblewrap** a server works in
[the sandbox](environment.md#the-sandbox): it reads the system, your tools
and the project, changes the project's build output but not `.sc` or `.git`,
and has no network and none of your other files. If one does not work in it,
`sc language on NAME --outside` starts it without; the question then says so.

On **Windows there is no sandbox yet**. A yes there means that the project's
code can run as you, as it does when you build it, and so can a program that
the project brings. Say it only to a project whose code you would run.

## What a project cannot do with it
`sc` starts only the programs above, from absolute folders on your own PATH,
and none that lies in the project. What a project's files could make a server
start is closed where a way is known:

| Server | Not used, or not run |
|---|---|
| rust-analyzer | a toolchain that is a folder or one somebody named (`rust-toolchain.toml`), the compiler and wrappers of `.cargo/config.toml`, fetching a toolchain |
| gopls | the toolchain that `go.mod` names, C code (cgo), so code that uses it gets fewer answers, module downloads, a packages driver |
| clangd | the compiler that `compile_commands.json` names |
| pyright | the interpreter of a virtual environment in the project; its packages are read |
| TypeScript | the compiler in the project's `node_modules`, plugins of `tsconfig.json`, fetching types with npm |
| all | hooks and monitors of the project's Git settings; variables of `.sc-env` |

**Open, which is why you are asked**: build scripts and macros in Rust, the
linker and `[env]` of `.cargo/config.toml`, the commands in a
`rust-analyzer.toml`, plugins in Dart's `analysis_options.yaml` (the question
names these two when they are there), and what nobody has found yet.

What a server says is taken as the project's word: sizes and waiting times
have limits, text is shown as text without links, and a secret of the
project's in it is hidden. It gets no edit, no window and no command done; it changes text
only by a completion you choose, in the open file, not saved. A definition
outside the project is shown read only.

## For an editor or a tool
`sc language serve` takes one JSON request a line and prints one JSON answer
or event a line, until its input ends. Lines and columns count from 1;
columns in UTF-16 units, as Dart, JavaScript and the protocol have them.

| Request (`id` and `do`, with) | Answer |
|---|---|
| `list` | `servers`: `name`, `path`, `on`, `question`, `outside` (the question without a sandbox) |
| `on`: `name`, `seen` (the path that was shown), `outside` | `on` |
| `off`, `again` (after it gave up): `name` | |
| `open`, `change`: `path`, `text`, `tag` | `server`, or null when there is none for it |
| `saved`, `close`: `path` | |
| `hover`: `path`, `line`, `column` | `parts`: `code`, `text` |
| `definition`: the same | `places`: `path`, `from`, `to`, `outside` |
| `complete`: the same | `items`: `item`, `label`, `kind`, `text`; `all` is false when typing on needs a new question |
| `pick`: `item` | `edits`: `from`, `to`, `text` |
| `read`: `path` of a place that was `outside` | `text` |
| `disk` | looks which files changed on disk, and tells the servers |
| `settle`: `path`, `seconds` | when all is said about that file |

What went wrong is `error`. Events: `server` (`state`, `why`, `triggers`),
`errors` (all of one file; `tag` is that of the text they are about) and
`said` (the server's own words to you).

## Limits
- Files over 1 MB get no help. At most 500 errors a file.
- A server uses its own memory, rust-analyzer several hundred MB. After ten
  minutes without a question it ends; the next one starts it again.
- Renaming, finding references, formatting and quick fixes are not built.
- macOS: not tested.
